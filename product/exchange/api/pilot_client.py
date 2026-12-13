#!/usr/bin/env python3
"""Import a governed v2 feed locally and return explicit decisions to a loopback service."""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
from http.client import HTTPConnection, HTTPException
import os
from pathlib import Path
import runpy
import sqlite3
import sys
from types import SimpleNamespace


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CHECK = HERE / "syneqis-pilot-check" if HERE.name == "bin" else HERE.parent / "pilot/check.py"
pilot = SimpleNamespace(**runpy.run_path(str(CHECK)))
wire = pilot.wire
import connector
from contract import decode, digest, encode, require

LIMITS = dict(authority_granted=False, partner_assessment="NOT_ASSESSED")
APP_ID = 0x50563243
MAX_ARCHIVE = 16 << 20


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Transport:
    """Only direct requests to the local service. Never follow a redirect."""
    def __init__(self, args):
        require(1 <= args.port <= 65535)
        self.port = args.port
        self.token_file = args.token_file
        self.role = "reviewer" if args.action == "review" else "intake"
        self.pins = {"X-Feed-SHA256": args.feed_sha256, "X-Mapping-SHA256": args.mapping_sha256}

    def request(self, route, body=None):
        headers = dict(self.pins, Authorization="Bearer " + connector._token(self.token_file),
                       Host=f"127.0.0.1:{self.port}", Accept="application/json")
        if body is not None:
            headers["Content-Type"] = "application/json"
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=10)) as client:
            client.request("GET" if body is None else "PUT", route, body=body, headers=headers)
            response = client.getresponse()
            if response.status != 200:
                raise connector.Rejected(response.status, None)
            require(response.headers.get_content_type() == "application/json" and
                    response.getheader("Transfer-Encoding") is None and
                    response.getheader("X-Pilot-Role") == self.role and
                    all(response.getheader(k) == v for k, v in self.pins.items()))
            limit = {"/v2/evidence": wire.MAX_SIZE, "/v2/status": 512 << 10}.get(route, 4096)
            raw = response.read(limit + 1)
            require(0 < len(raw) <= limit and response.getheader("Content-Length") == str(len(raw)))
            return raw

    def send(self, route, record):
        raw = self.request(route, encode(record))
        require(encode(decode(raw)) == encode(dict(record_sha256=digest(record), **LIMITS)))


@contextmanager
def inbox(path, create):
    """Use a single cooperating writer across the remote calls. Never lock a live SQL transaction."""
    require(path.absolute() == path.resolve())
    with closing(connector._open(path, existing=not create, readonly=not create)) as db, path.open("rb") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_ARCHIVE + (12 << 20))
        with db:
            db.execute("BEGIN IMMEDIATE" if create else "BEGIN")
            app = db.execute("PRAGMA application_id").fetchone()[0]
            if create and not app and not db.execute("SELECT 1 FROM sqlite_schema").fetchone():
                db.execute(f"PRAGMA application_id={APP_ID}")
                db.execute("""CREATE TABLE inbox(
                    id INTEGER PRIMARY KEY CHECK(id=1), feed BLOB NOT NULL, journal BLOB NOT NULL,
                    confirmed INTEGER NOT NULL, seal TEXT NOT NULL) STRICT""")
            require(db.execute("PRAGMA application_id").fetchone()[0] == APP_ID and
                    db.execute("SELECT name FROM sqlite_schema").fetchall() == [("inbox",)])
            row = db.execute("SELECT feed,journal,confirmed,seal FROM inbox WHERE id=1").fetchone()
        yield db, row


def checkpoint(raw, journal, confirmed):
    return digest(["pilot-client/1", sha(raw), sha(journal), confirmed])


def load(row, args, plan):
    raw, journal, confirmed, seal = row
    require(checkpoint(raw, journal, confirmed) == seal and len(raw) <= wire.MAX_SIZE
            and len(journal) <= MAX_ARCHIVE)
    feed = decode(raw)
    wire.validate(feed, args)
    pilot.validate(plan, feed)
    data = decode(journal)
    wire.fields(data, "mapping_sha256 deliveries declarations")
    require(data["mapping_sha256"] == args.mapping_sha256 and type(data["deliveries"]) is list
            and 0 <= confirmed <= len(data["deliveries"]) == len(feed["events"])
            and all(d in wire.DELIVERIES for d in data["deliveries"])
            and type(data["declarations"]) is list)
    seen = set()
    for entry in data["declarations"]:
        wire.fields(entry, "reply confirmed")
        reply = entry["reply"]
        decision, = reply["decisions"]
        key = (reply["feed_sha256"], decision["execution"], decision["target"])
        require(key not in seen and reply["mapping_sha256"] == args.mapping_sha256 and
                type(entry["confirmed"]) is bool)
        seen.add(key)
    return feed, data, confirmed


def save(db, raw, data, confirmed):
    journal = encode(data)
    require(len(journal) <= MAX_ARCHIVE)
    seal = checkpoint(raw, journal, confirmed)
    with db:
        db.execute("INSERT OR REPLACE INTO inbox VALUES (1,?,?,?,?)", (raw, journal, confirmed, seal))
    return seal


def remote(transport, hashes, confirmed, active, imported, declarations):
    """A peer can be ahead only for a previously committed local intent."""
    status = decode(transport.request("/v2/status"))
    wire.fields(status, "receipts reviews declaration_count declaration_head authority_granted partner_assessment")
    receipts, reviews = status["receipts"], status["reviews"]
    require(status["authority_granted"] is False and status["partner_assessment"] == "NOT_ASSESSED"
            and isinstance(receipts, list) and confirmed <= len(receipts) <= imported
            and receipts == hashes[:len(receipts)] and isinstance(reviews, list)
            and reviews == sorted(set(reviews)))
    # The current view drops superseded reviews. The history commitment must
    # still include them. Resolve at most the last interrupted PUT by its hash.
    count, head = 0, digest([])
    for entry in declarations:
        if entry["confirmed"]:
            count += 1
            head = digest([head, digest(entry["reply"])])
    require(type(status["declaration_count"]) is int)
    if status["declaration_count"] == count + 1:
        require(declarations and not declarations[-1]["confirmed"])
        entry = declarations[-1]
        head = digest([head, digest(entry["reply"])])
        require(status["declaration_head"] == head)
        entry["confirmed"] = True
    else:
        require(status["declaration_count"] == count and status["declaration_head"] == head)
    require({digest(e["reply"]) for e in active if e["confirmed"]} == set(reviews))


def comparison(feed, plan, args, data, confirmed):
    current, evidence, by_id = wire.validate(feed, args)
    instant = now()
    valid = plan["valid_from"] <= instant < min(feed["expires_at"], plan["valid_until"])
    rows = list(pilot.comparisons(plan["controls"], current, evidence, valid))
    declined = {(event["case"], event["revision"]) for event, delivery
                in zip(feed["events"], data["deliveries"], strict=True) if delivery == "REFUSED"}
    for row in rows:
        if confirmed != len(feed["events"]):
            row["holds"].append("PENDING_RECEIPTS")
            row["stage"] = "HELD"
        if any((by_id[r["event_id"]]["case"], r["revision"]) in declined for r in row["records"]):
            row["holds"].append("REFUSED")
            row["stage"] = "HELD"
    return rows, by_id, instant


def declare(args, feed, plan, rows, by_id):
    row, = (r for r in rows if r["execution"] == args.execution and r["target"] == args.target)
    require(not row["holds"])
    receipts = [wire.receipt(feed, by_id[r["event_id"]], "RECEIVED") for r in row["records"]]
    decision = dict(execution=args.execution, target=args.target, disposition=args.disposition, receipts=receipts)
    reply = dict(schema="track-a/pilot-return/1", feed_sha256=args.feed_sha256, mapping_sha256=args.mapping_sha256,
                 reviewer=plan["target"]["reviewer"], decisions=[decision])
    require(len(encode(reply)) <= 65536)
    return reply


def run(args, transport=None):
    wire.label(args.recipient)
    wire.pin(args.feed_sha256)
    plan = wire.read(args.mapping, args.mapping_sha256, 65536)
    require(plan["target"]["interface"] == "loopback-feed-v2")
    if args.action != "inspect":
        require(args.db.resolve() != args.token_file.resolve())
        transport = transport or Transport(args)
    with inbox(args.db, args.action != "inspect") as (db, row):
        if args.checkpoint_sha256 is not None:
            require(row and args.checkpoint_sha256 == row[3])
        old, data, confirmed = load(row, args, plan) if row else (
            None, dict(mapping_sha256=args.mapping_sha256, deliveries=[], declarations=[]), 0)
        imported = len(data["deliveries"])
        if args.action == "inspect":
            require(row is not None)
            raw = row[0]
        else:
            raw = transport.request("/v2/evidence")
        require(sha(raw) == args.feed_sha256)
        feed = decode(raw)
        wire.validate(feed, args)
        pilot.validate(plan, feed)
        events = feed["events"]
        if old:
            require(encode(old) == encode(dict(feed, events=events[:imported])))
            if len(events) == imported:
                require(raw == row[0])
        if args.action == "sync":
            refused = set(args.refuse_event)
            require(len(refused) == len(args.refuse_event) and refused <= {e["event_id"] for e in events})
            for index, item in enumerate(events):
                decline = item["event_id"] in refused
                if index >= imported:
                    data["deliveries"].append("REFUSED" if decline else "RECEIVED")
                elif decline:
                    require(data["deliveries"][index] == "REFUSED")
        else:
            require(row and row[0] == raw)
        receipts = [wire.receipt(feed, e, d) for e, d in zip(events, data["deliveries"], strict=True)]
        hashes = [digest(r) for r in receipts]
        active = [e for e in data["declarations"] if e["reply"]["feed_sha256"] == args.feed_sha256]
        if args.action != "inspect":
            remote(transport, hashes, confirmed, active, imported, data["declarations"])
        if args.action == "sync":
            # All new deliveries and refusals commit together before any PUT.
            save(db, raw, data, confirmed)
            wire.sync(args.db.parent)
            journal_pin = digest(data)
            for record in receipts[confirmed:]:
                transport.send("/v2/evidence/" + record["event_id"] + "/receipt", record)
                confirmed += 1
                seal = digest(["pilot-client/1", args.feed_sha256, journal_pin, confirmed])
                with db:
                    db.execute("UPDATE inbox SET confirmed=?,seal=? WHERE id=1", (confirmed, seal))
        rows, by_id, instant = comparison(feed, plan, args, data, confirmed)
        if args.action == "review":
            require(confirmed == len(events))
            reply = declare(args, feed, plan, rows, by_id)
            require(all(e["confirmed"] or e["reply"] == reply for e in active))
            for entry in active:
                decision, = entry["reply"]["decisions"]
                if decision["execution"] == args.execution and decision["target"] == args.target:
                    require(entry["reply"] == reply)
                    break
            else:
                entry = dict(reply=reply, confirmed=False)
                data["declarations"].append(entry)
                active.append(entry)
                save(db, raw, data, confirmed)
            transport.send(f"/v2/reviews/{args.execution}/{args.target}", reply)
            entry["confirmed"] = True
            save(db, raw, data, confirmed)
        if args.action != "inspect":
            remote(transport, hashes, confirmed, active, len(events), data["declarations"])
        seal = checkpoint(raw, encode(data), confirmed)
        require(db.execute("SELECT seal FROM inbox").fetchall() == [(seal,)])
        for entry in active:
            decision, = entry["reply"]["decisions"]
            selected, = (r for r in rows if r["execution"] == decision["execution"]
                         and r["target"] == decision["target"])
            selected["declaration"] = dict(disposition=decision["disposition"],
                                           confirmed=entry["confirmed"], historical_only=bool(selected["holds"]))
        return dict(schema="track-a/pilot-inbox/1", as_of=instant, checkpoint_sha256=seal,
                    feed_sha256=args.feed_sha256, mapping_sha256=args.mapping_sha256,
                    events=len(events), confirmed=confirmed, pending=len(events)-confirmed,
                    refused=data["deliveries"].count("REFUSED"), comparisons=rows,
                    held=sum(bool(r["holds"]) for r in rows), executions=len({r["execution"] for r in rows}),
                    earlier_declarations=len(data["declarations"])-len(active),
                    unconfirmed_declarations=sum(not e["confirmed"] for e in data["declarations"]),
                    online_check=args.action != "inspect", **LIMITS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("sync", "review", "inspect"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--db", type=Path, required=True)
        cmd.add_argument("--mapping", type=Path, required=True)
        cmd.add_argument("--mapping-sha256", required=True)
        cmd.add_argument("--feed-sha256", required=True)
        cmd.add_argument("--workspace", required=True, choices=wire.TARGETS)
        cmd.add_argument("--recipient", required=True)
        cmd.add_argument("--checkpoint-sha256")
        if name != "inspect":
            cmd.add_argument("--token-file", type=Path, required=True)
            cmd.add_argument("--port", type=int, default=8788)
        if name == "sync":
            cmd.add_argument("--refuse-event", action="append", default=[])
        if name == "review":
            cmd.add_argument("--execution", required=True)
            cmd.add_argument("--target", required=True)
            cmd.add_argument("--disposition", choices=("SUPPORTED", "ADVERSE", "UNKNOWN"), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = run(args)
        sys.stdout.buffer.write(encode(result) + b"\n")
        return 0
    except connector.Rejected as exc:
        print(f"Pilot service declined the exchange (HTTP {exc.status}).", file=sys.stderr)
    except (OSError, sqlite3.Error, HTTPException, ValueError, KeyError, TypeError,
            IndexError, RecursionError, OverflowError, RuntimeError):
        print("Exchange incomplete. Check pinned inputs and reconcile both histories.", file=sys.stderr)
    return 20


if __name__ == "__main__":
    sys.exit(main())
