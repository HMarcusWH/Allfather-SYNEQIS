#!/usr/bin/env python3
"""Serve one synthetic governed snapshot and reconcile locally authenticated returns."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import sqlite3
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "share/syneqis/exchange-api" if HERE.name == "bin" else HERE))
import pilot_store as store
from pilot_store import Problem, require
from contract import decode, encode, digest

HOST = "127.0.0.1"
HEX = "[0-9a-f]{64}"
RECEIPT = re.compile(r"/v2/evidence/(" + HEX + r")/receipt")
REVIEW = re.compile(r"/v2/reviews/(" + HEX + r")/([a-z][a-z0-9-]{0,47})")


def credentials(paths):
    result = {}
    for name, path in paths.items():
        raw = store.read(path, 65, secret=True).removesuffix(b"\n")
        require(re.fullmatch(rb"[0-9a-f]{64}", raw))
        result[name] = store.sha(raw)
    require(result["intake"] != result["reviewer"])
    return result


class Handler(BaseHTTPRequestHandler):
    timeout = 5
    server_version = "SYNEQISPilot/2"
    sys_version = ""

    def log_message(self, *_):
        pass

    def send_error(self, code, *args):
        self.output(code, encode({"error": "UNSUPPORTED_REQUEST"}))

    def output(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        if status == 200:
            self.send_header("X-Feed-SHA256", self.server.ledger.feed_pin)
            self.send_header("X-Mapping-SHA256", self.server.ledger.snapshot.mapping_pin)
            self.send_header("X-Pilot-Role", self.role)
        elif status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def authorize(self):
        ledger = self.server.ledger
        ledger.unchanged()
        # Removing or replacing either token file stops both roles until
        # restart. Check again after reading a potentially slow request.
        if ledger.credentials != credentials(self.server.tokens):
            raise Problem(401, "ROTATED")
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or not re.fullmatch("Bearer " + HEX, auth[0]):
            raise Problem(401, "TOKEN_REQUIRED")
        fingerprint = store.sha(auth[0][7:].encode("ascii"))
        self.role = next((k for k, v in ledger.credentials.items() if hmac.compare_digest(fingerprint, v)), None)
        if not self.role:
            raise Problem(401, "INVALID_TOKEN")
        ledger.validate_clock(store.now())
        if (self.headers.get_all("X-Feed-SHA256", []) != [ledger.feed_pin] or
                self.headers.get_all("X-Mapping-SHA256", []) != [ledger.snapshot.mapping_pin]):
            raise Problem(412, "SNAPSHOT_MISMATCH")

    def dispatch(self):
        if (self.headers.get_all("Host", []) != [f"{HOST}:{self.server.server_port}"]
                or any(key in self.headers for key in ("Transfer-Encoding", "Origin", "Expect", "Content-Encoding"))
                or len(self.path) > 256 or "?" in self.path or "#" in self.path
                or self.requestline.split()[1] != self.path):
            raise Problem(400, "INVALID_REQUEST")
        self.authorize()
        ledger = self.server.ledger
        sizes = self.headers.get_all("Content-Length", [])
        if self.command == "GET":
            if sizes not in ([], ["0"]):
                raise Problem(400, "UNEXPECTED_BODY")
            if self.path == "/v2/evidence":
                return ledger.snapshot.raw
            if self.path == "/v2/status":
                return encode(ledger.status())
            raise Problem(404, "UNKNOWN_RESOURCE")
        receipt, review = RECEIPT.fullmatch(self.path), REVIEW.fullmatch(self.path)
        if not (receipt or review):
            raise Problem(404, "UNKNOWN_RESOURCE")
        if self.role != ("intake" if receipt else "reviewer"):
            raise Problem(403, "WRONG_ROLE")
        if receipt and receipt[1] not in ledger.snapshot.by_id:
            raise Problem(404, "UNKNOWN_EVENT")
        if len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,10}", sizes[0]):
            raise Problem(400, "INVALID_LENGTH")
        if len(self.headers.get_all("Content-Type", [])) != 1 or self.headers.get_content_type() != "application/json":
            raise Problem(415, "JSON_REQUIRED")
        size = int(sizes[0])
        if not 1 <= size <= (4096 if receipt else 65536):
            raise Problem(413, "INVALID_SIZE")
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise Problem(400, "INCOMPLETE")
        self.authorize()
        try:
            body = decode(raw)
            if receipt:
                require(receipt[1] == body["event_id"])
                ledger.write("receipt", body)
            else:
                row = body["decisions"][0]
                require(review.groups() == (row["execution"], row["target"]))
                ledger.write("review", body)
        except store.INVALID:
            raise Problem(400, "INVALID_RETURN") from None
        return encode(dict(record_sha256=digest(body), **store.LIMITS))

    def handle_exchange(self):
        self.close_connection = True
        try:
            payload = self.dispatch()
        except Problem as exc:
            self.output(exc.status, encode({"error": exc.code}))
        except (OSError, sqlite3.Error, *store.INVALID):
            self.output(503, encode({"error": "UNAVAILABLE"}))
        else:
            self.output(200, payload)

    do_GET = do_PUT = handle_exchange


class Pilot(HTTPServer):
    def handle_error(self, request, client_address):
        print("Pilot connection closed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    audit = sub.add_parser("audit")
    serve = sub.add_parser("serve")
    for cmd in (audit, serve):
        cmd.add_argument("--state", type=Path, required=True)
        cmd.add_argument("--previous-head", help="require a retained audit head before any change")
    serve.add_argument("--port", type=int, default=8788)
    serve.add_argument("--workspace", required=True, choices=store.wire.TARGETS)
    serve.add_argument("--recipient", required=True)
    for name in ("intake-token", "reviewer-token", "feed", "mapping"):
        serve.add_argument("--" + name, type=Path, required=True)
    for name in ("feed-sha256", "mapping-sha256"):
        serve.add_argument("--" + name, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "audit":
            with store.opened(args.state, previous_head=args.previous_head) as ledger:
                sys.stdout.buffer.write(encode(ledger.summary()) + b"\n")
            return
        paths = dict(intake=args.intake_token, reviewer=args.reviewer_token)
        require(0 <= args.port <= 65535)
        for path in paths.values():
            require(not path.resolve().is_relative_to(args.state.resolve()))
        keys = credentials(paths)
        raw = store.read(args.feed, store.wire.MAX_SIZE)
        mapping = store.read(args.mapping, 65536)
        require(store.sha(raw) == args.feed_sha256 and store.sha(mapping) == args.mapping_sha256)
        snapshot = store.Snapshot(raw, mapping, args)
        with Pilot((HOST, args.port), Handler) as server, \
                store.opened(args.state, snapshot, keys, args.previous_head) as ledger:
            server.ledger, server.tokens = ledger, paths
            marker = dict(port=server.server_port, feed_sha256=ledger.feed_pin, mapping_sha256=snapshot.mapping_pin)
            print(encode(marker).decode("ascii"), flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return
    except (Problem, OSError, sqlite3.Error, *store.INVALID):
        parser.exit(20, "Check the private state, pinned snapshot, role files, window and local port.\n")


if __name__ == "__main__":
    main()
