"""Run one fictional scope on loopback. No outbound requests or production credentials."""
import sys
import argparse
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3


sys.dont_write_bytecode = True
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import integration_ops as ops
from integration_profile import load_profile
from reference_contract import PATHS, ROOT, ROUTES, openapi, sample
from reference_journal import Conflict, Journal, Unavailable, migrate_profile
from reference_wire import Feed, PATTERNS, canonical, decode, digest, require


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalReference/1"

    def setup(self):
        self.request.settimeout(4)
        super().setup()

    def log_message(self, *_):
        pass

    def send_json(self, status, data):
        body = canonical(data)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="synthetic"')
        self.end_headers()
        self.wfile.write(body)

    def single(self, name):
        values = self.headers.get_all(name, [])
        return values[0] if len(values) == 1 else None

    def handle_route(self):
        journal = self.server.journal
        if (self.single("Host") != f"127.0.0.1:{self.server.server_port}" or "Origin" in self.headers
                or "Transfer-Encoding" in self.headers or "Content-Encoding" in self.headers):
            return 400, dict(error="INVALID_REQUEST")
        writing = self.command == "POST"
        operation = None
        if not writing:
            if "Content-Length" in self.headers and self.single("Content-Length") != "0":
                return 400, dict(error="UNEXPECTED_BODY")
            if self.path == ROOT + "/openapi.json":
                return 200, self.server.contract
            if self.path == ops.OPS + "/openapi.json":
                return 200, self.server.operations
            if self.path == ops.OPS + "/health":
                return 200, dict(status="UP")
        if self.path.startswith(ops.OPS + "/"):
            operation = self.path.removeprefix(ops.OPS + "/")
            if ops.METHODS.get(operation) != self.command:
                return 404, dict(error="UNKNOWN_ROUTE")
        elif not writing:
            path, _, pin = self.path.rpartition("/")
            if not re.fullmatch(PATTERNS["sha256"], pin):
                return 404, dict(error="UNKNOWN_ROUTE")
        else:
            path = self.path
        if not operation:
            if path not in PATHS:
                return 404, dict(error="UNKNOWN_ROUTE")
            n = PATHS[path]
        auth = self.single("Authorization") or ""
        role = next((key for key, value in self.server.tokens.items()
                     if secrets.compare_digest(auth.encode("latin-1"), ("Bearer " + value).encode())), None)
        if not role:
            return 401, dict(error="LOCAL_TOKEN_REQUIRED")
        if (not operation and role != ROUTES[n][2]) or self.single("X-Pilot-Channel") != journal.feed.channel:
            return 403, dict(error="OUT_OF_SCOPE")
        if self.single("X-Feed-SHA256") != journal.feed.pin:
            return 409, dict(error="SOURCE_PIN_CONFLICT")
        if self.server.data_version != journal.db.execute("PRAGMA data_version").fetchone():
            raise Unavailable("Database changed outside this process")
        if not writing:
            if operation:
                return ops.operate(operation, journal, self.server.offer, role, None)
            try:
                return 200, journal.read(n, pin)
            except LookupError:
                return 404, dict(error="RECEIPT_NOT_FOUND")
        if (self.single("Content-Type") or "").lower() not in ("application/json", "application/json; charset=utf-8"):
            return 415, dict(error="JSON_REQUIRED")
        length = self.single("Content-Length") or ""
        if not re.fullmatch("[1-9][0-9]{0,7}", length):
            return 400, dict(error="INVALID_LENGTH")
        if int(length) > (524288 if operation == "reconcile" else 16384):
            return 413, dict(error="BODY_TOO_LARGE")
        raw = self.rfile.read(int(length))
        try:
            require(len(raw) == int(length))
            entry = decode(raw)
        except (ValueError, RecursionError):
            return 400, dict(error="INVALID_JSON")
        if operation:
            return ops.operate(operation, journal, self.server.offer, role, entry)
        return journal.submit(n, entry)

    def dispatch(self):
        try:
            status, reply = self.handle_route()
        except Conflict:
            status, reply = 409, dict(error="HISTORY_CONFLICT")
        except (ValueError, RecursionError):
            status, reply = 422, dict(error="INVALID_OBSERVATION")
        except (Unavailable, sqlite3.Error):
            status, reply = 503, dict(error="JOURNAL_UNAVAILABLE")
        self.send_json(status, reply)

    do_GET = do_POST = dispatch


class Server(HTTPServer):
    def __init__(self, journal, port=0):
        self.journal, self.contract = journal, openapi()
        self.operations = ops.openapi()
        self.offer = dict(version=self.contract["info"]["version"], contract_sha256=digest(self.contract))
        self.data_version = journal.db.execute("PRAGMA data_version").fetchone()
        self.tokens = {key: secrets.token_hex(32) for key in ("intake", "reviewer")}
        super().__init__(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True, help="Dedicated local directory")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--previous-head", help="Expected prior journal_sha256 on restart")
    parser.add_argument("--profile", type=Path, help="Versioned fictional mapping file")
    parser.add_argument("--profile-sha256", help="Independently expected profile file digest")
    parser.add_argument("--migrate-from", type=Path, help="Copy and upgrade a stopped state into new --state, then exit")
    parser.add_argument("--old-profile", type=Path, help="Current mapping file for a migration from explicit state")
    parser.add_argument("--old-profile-sha256")
    parser.add_argument("--example", choices=("reviewed", "challenged", "corrected"))
    parser.add_argument("--feed", type=Path)
    parser.add_argument("--feed-sha256")
    parser.add_argument("--workspace", choices=("lab-a", "lab-b"))
    parser.add_argument("--recipient")
    args = parser.parse_args()
    custom = args.feed, args.feed_sha256, args.workspace, args.recipient
    if any(custom):
        if args.example or not all(custom):
            parser.error("Specify all feed parameters or use --example")
        with args.feed.open("rb") as source:
            feed = Feed(source.read((4 << 20) + 1), *custom[1:])
    else:
        feed = sample(args.example or "reviewed")
    if (args.profile is None) != (args.profile_sha256 is None) or (
            (args.old_profile is None) != (args.old_profile_sha256 is None)):
        parser.error("Supply each profile together with its expected SHA-256")
    if args.old_profile and not args.migrate_from:
        parser.error("The old profile is only used for migration")
    if args.migrate_from and not (args.previous_head and args.profile):
        parser.error("Migration requires --previous-head and a pinned destination profile")
    profile = load_profile(args.profile, args.profile_sha256, feed) if args.profile else None
    os.umask(0o077)
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.state.is_symlink() or args.state.stat().st_mode & 0o077:
        parser.error("Use a private local directory with mode 0700")
    db = args.state / "observations.sqlite"
    if args.migrate_from:
        if any(args.state.iterdir()):
            parser.error("Migrate into a new or empty private directory")
        old = load_profile(args.old_profile, args.old_profile_sha256, feed) if args.old_profile else None
        head = migrate_profile(args.migrate_from / db.name, db, feed, args.previous_head, old, profile)
        print(json.dumps(dict(result="MIGRATED_OFFLINE", previous_head=args.previous_head,
                              journal_sha256=head, profile_sha256=profile.pin, profile_version=profile.version)))
        return
    with closing(Journal(db, feed, args.previous_head, profile=profile)) as journal, Server(journal, args.port) as server:
        tokens = args.state / ("session-" + secrets.token_hex(6) + ".json")
        with tokens.open("x") as out:
            json.dump(server.tokens, out)
        try:
            print(json.dumps(dict(url=f"http://127.0.0.1:{server.server_port}" + ROOT,
                                  channel=feed.channel, feed_sha256=feed.pin,
                                  profile_sha256=profile.pin if profile else None,
                                  profile_version=profile.version if profile else 0,
                                  journal_sha256=journal.tip, local_role_file=str(tokens))), flush=True)
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            tokens.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        main()
    except (Conflict, Unavailable, OSError, sqlite3.Error, ValueError, RecursionError,
            KeyError, TypeError, OverflowError) as error:
        sys.exit(f"Local reference refused startup ({type(error).__name__}). Check scope, files and checkpoint.")
