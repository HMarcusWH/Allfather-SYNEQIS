#!/usr/bin/env python3
"""Operate a local, receipt-backed Track A evidence feed."""
import argparse
import fcntl
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
from urllib.parse import parse_qs, urlsplit

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
INSTALLED = HERE.name == "bin"
INSTALL = HERE.parent if INSTALLED else Path(os.environ.get("SYNEQIS_INSTALL", ".")).resolve()
SHARE = INSTALL / "share/syneqis"
sys.path.insert(0, str(SHARE / "exchange-api" if INSTALLED else HERE))
sys.path.insert(0, str(SHARE / "ops" if INSTALLED else HERE.parents[2] / "ops/product"))

from install_audit import check_tree, sha256
from contract import encode, decode, digest, validate_receipt
import store
from store import Problem, check


def installation(pin):
    raw = (INSTALL / "install-manifest.json").read_bytes()
    check(sha256(raw) == pin, "Wrong installation manifest")
    check_tree(INSTALL, json.loads(raw))
    return digest(decode((SHARE / "track-a/profile.json").read_bytes()))


def metadata(state):
    with store.transaction(state) as db:
        row, = db.execute("SELECT manifest,profile FROM metadata")
    return tuple(row)


def sync(state, source, inbox):
    """Read and reverify before requesting the separate feed writer lock."""
    store.private(state, True)
    fd = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Keep competing syncs from publishing stale reads. Client receipts
        # and page reads do not need this producer-only lock.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _publish_cut(state, source, inbox)
    finally:
        os.close(fd)


def _publish_cut(state, source, inbox):
    from projection import read_events
    store.slug(source)
    try:
        manifest, profile = metadata(state)
        check(installation(manifest) == profile, "Profile mismatch")
        events = read_events(inbox, INSTALL / "bin/syneqis-track-a-check", profile)
        return store.publish(state, source, events)
    except (OSError, sqlite3.Error, ValueError):
        store.hold(state, source)
        raise


class Exchange(HTTPServer):
    """One bounded local request at a time. Verification runs in a separate process."""
    request_queue_size = 32

    def __init__(self, state, port, rate):
        self.state = state
        self.rate = rate
        self.hits = {}
        super().__init__(("127.0.0.1", port), Handler)

    def admit(self, name):
        now = time.monotonic()
        hits = self.hits.setdefault(name, deque())
        while hits and hits[0] <= now - 60:
            hits.popleft()
        if len(hits) >= self.rate:
            raise Problem(429, "RATE_LIMIT")
        hits.append(now)

    def handle_error(self, request, client_address):
        # Do not log request lines, headers, raw exception values or response bodies.
        print("exchange connection closed", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    server_version = "AllfatherExchange/1"
    sys_version = ""
    timeout = 5

    def log_message(self, *_):
        pass

    def output(self, code, payload, name=None):
        data = encode(payload)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        if name:
            self.send_header("X-Allfather-Connection", name)
        if code == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if code in (429, 503):
            self.send_header("Retry-After", "60" if code == 429 else "5")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_error(self, code, *args):
        self.output(code, {"error":"UNSUPPORTED_REQUEST"})

    def dispatch(self):
        if self.headers.get_all("Host", []) != [f"127.0.0.1:{self.server.server_port}"]:
            raise Problem(400, "INVALID_HOST")
        if (len(self.path)>1024 or self.headers.get_all("Transfer-Encoding") or
                self.headers.get_all("Origin") or self.headers.get_all("Expect")):
            raise Problem(400, "INVALID_REQUEST")
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or not auth[0].startswith("Bearer "):
            raise Problem(401, "INVALID_CONNECTION")
        token = auth[0][7:]
        url = urlsplit(self.path)
        if url.scheme or url.netloc or url.fragment:
            raise Problem(400, "INVALID_REQUEST")
        with store.transaction(self.server.state) as db:
            conn = store.authenticate(db, token)
            name = conn["connection_id"]
            self.server.admit(name)
            if self.command == "GET" and url.path == "/v1/evidence":
                if self.headers.get_all("Content-Length", []) not in ([],["0"]):
                    raise Problem(400, "UNEXPECTED_BODY")
                try:
                    query = parse_qs(url.query,keep_blank_values=True,strict_parsing=True,max_num_fields=2)
                except ValueError:
                    raise Problem(400, "INVALID_QUERY") from None
                if set(query)-{"limit","cursor"} or any(len(v)!=1 for v in query.values()):
                    raise Problem(400, "INVALID_QUERY")
                limit = query.get("limit", ["20"])[0]
                if not re.fullmatch(r"[1-9][0-9]?|100", limit):
                    raise Problem(400, "INVALID_LIMIT")
                return name, store.page(db,conn,query.get("cursor",[None])[0],int(limit))
        match = re.fullmatch("/v1/evidence/("+store.HEX+")/receipt",url.path)
        if self.command!="PUT" or not match:
            raise Problem(404, "NOT_FOUND")
        sizes = self.headers.get_all("Content-Length", [])
        if url.query or len(sizes)!=1 or not re.fullmatch("[0-9]{1,10}", sizes[0]):
            raise Problem(400, "INVALID_REQUEST")
        if len(self.headers.get_all("Content-Type", []))!=1 or self.headers.get_content_type()!="application/json":
            raise Problem(415, "JSON_REQUIRED")
        size = int(sizes[0])
        if not 1<=size<=1024:
            raise Problem(413, "INVALID_SIZE")
        raw = self.rfile.read(size)
        if len(raw)!=size:
            raise Problem(400, "INCOMPLETE")
        try:
            body = validate_receipt(decode(raw))
        except (ValueError,TypeError):
            raise Problem(400, "INVALID_RECEIPT") from None
        # Never wait for the caller while holding the writer lock. Recheck
        # the credential inside the transaction that commits the receipt.
        with store.transaction(self.server.state, True) as db:
            conn = store.authenticate(db,token)
            return name, store.acknowledge(db,conn,match[1],body)

    def handle_exchange(self):
        self.close_connection = True
        try:
            name, result = self.dispatch()
        except Problem as exc:
            self.output(exc.status, {"error":exc.code})
        except (sqlite3.Error,OSError,ValueError,TypeError,KeyError):
            self.output(503, {"error":"STORE_UNAVAILABLE"})
        else:
            self.output(200,result,name)

    do_GET = do_PUT = handle_exchange


def command():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action",required=True)
    for action in ("init","authorize","rotate","revoke","sync","watch","status","audit","report","serve"):
        cmd = sub.add_parser(action)
        cmd.add_argument("--state",required=True,type=Path)
        if action=="init":
            cmd.add_argument("--manifest-sha256",required=True)
        if action in ("authorize","rotate","revoke"):
            cmd.add_argument("--connection",required=True)
        if action in ("authorize","rotate"):
            cmd.add_argument("--ttl",type=int,default=3600,help="Validity in seconds")
            cmd.add_argument("--token-file",type=Path,required=True)
        if action=="authorize":
            cmd.add_argument("--tenant",required=True)
            cmd.add_argument("--workspace",required=True)
            cmd.add_argument("--audience",required=True)
            cmd.add_argument("--source",action="append",required=True)
            cmd.add_argument("--max-age",type=int,default=0,help="Require fresh source checks within this many seconds")
        if action in ("sync","watch"):
            cmd.add_argument("--source",required=True)
            cmd.add_argument("--inbox",type=Path,required=True)
        if action=="watch":
            cmd.add_argument("--cycles",type=int,default=60)
            cmd.add_argument("--interval",type=int,default=10)
        if action in ("audit", "report"):
            cmd.add_argument("--receipt-alert-seconds", type=int, help="Alert on oldest pending delivery at this age")
        if action=="report":
            cmd.add_argument("--connection",required=True)
            cmd.add_argument("--out",type=Path,required=True)
        if action=="serve":
            cmd.add_argument("--port",type=int,default=8787)
            cmd.add_argument("--per-minute",type=int,default=600)
    return parser.parse_args()


def run(args):
    state = args.state
    if args.action=="init":
        pin = args.manifest_sha256
        profile = installation(pin)
        store.create(state,pin,profile)
        return {"manifest":pin,"profile":profile}
    if args.action=="revoke":
        return store.revoke(state,args.connection)
    if args.action in ("authorize","rotate"):
        scope = None
        if args.action=="authorize":
            scope = (args.tenant,args.workspace,args.audience,args.source,args.max_age)
        return store.issue(state,args.connection,args.token_file,args.ttl,scope)
    if args.action in ("status","audit"):
        return store.inspect(state,args.action=="audit",getattr(args,"receipt_alert_seconds",None))
    if args.action=="report":
        from report import render
        return render(state,args.connection,args.out,args.receipt_alert_seconds)
    if args.action=="sync":
        return sync(state,args.source,args.inbox)
    if args.action=="watch":
        check(1<=args.cycles<=86400 and 1<=args.interval<=3600,"Invalid polling bounds")
        for i in range(args.cycles):
            if i:
                time.sleep(args.interval)
            print(json.dumps(sync(state,args.source,args.inbox)),flush=True)
        return None
    check(0<=args.port<=65535 and 2<=args.per_minute<=10000,"Invalid local port or rate")
    pin, profile = metadata(state)
    check(installation(pin)==profile,"Profile mismatch")
    with Exchange(state,args.port,args.per_minute) as http:
        print(json.dumps({"host":"127.0.0.1","port":http.server_port}),flush=True)
        http.serve_forever()


if __name__=="__main__":
    os.umask(0o077)
    try:
        result = run(command())
        if result is not None:
            print(json.dumps(result,sort_keys=True))
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError, sqlite3.Error, KeyError) as error:
        print(f"Exchange stopped ({type(error).__name__}): {error}",file=sys.stderr)
        sys.exit(20)
