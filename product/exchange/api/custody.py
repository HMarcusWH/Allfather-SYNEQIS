#!/usr/bin/env python3
"""Back up, verify and restore one closed, synthetic exchange estate."""

import argparse
from contextlib import closing, contextmanager
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if HERE.name == "bin":
    SHARE = HERE.parent / "share/syneqis"
    sys.path[:0] = [str(SHARE / "ops"), str(SHARE / "exchange-api")]
else:
    sys.path[:0] = [str(HERE.parents[2] / "tools"), str(HERE)]
from atomic_publish import publish_directory
import projection
import store

recipient = projection.recipient


SCHEMA = "syneqis-exchange-custody/v1"
FILE_LIMIT = 128 << 20
TOTAL_LIMIT = 256 << 20
MANIFEST_LIMIT = 4 << 20
ENTRY_LIMIT = 8192
DATABASES = {".sqlite", ".sqlite3", ".db"}
TRACK_JSON = {"anchors", "before", "callback", "expected", "initial", "ledger", "manifest",
              "observed", "original", "plan", "policy", "retry"}


def require(ok, message="inconsistent recovery cut"):
    if not ok:
        raise ValueError(message)


def directory(path):
    path = Path(path).absolute()
    require(".." not in path.parts and path.resolve(strict=True) == path and path.is_dir(),
            "use an existing directory without links or parent traversal")
    return path


def fsync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def allowed(path):
    # This utility accepts the lab data layout only. Credentials live outside it.
    if path.suffix in DATABASES:
        return True
    if path.name in {"worker.lock", "review.html"}:
        return True
    return path.suffix == ".json" and (
        path.stem in TRACK_JSON or path.parent.name in {"plans", ".reservations"}
        or re.fullmatch(r"(?:receipt|packet)-[1-9][0-9]?", path.stem)
        or (path.parent.parent.name == "objects" and re.fullmatch(r"[a-f0-9]{56}", path.stem)))


def scan(root, copy=None, *, source=False):
    """Inventory a rooted tree. Never interpret filenames taken from a manifest."""
    entries = {}
    total = 0

    def walk(directory_fd, relative):
        nonlocal total
        with os.scandir(directory_fd) as names:
            for entry in names:
                name = entry.name
                path = relative / name
                key = path.as_posix()
                require(len(entries) < ENTRY_LIMIT and len(path.parts) <= 16 and len(key) <= 320
                        and re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", name), "invalid name or estate limit")
                info = entry.stat(follow_symlinks=False)
                require(info.st_uid == os.geteuid(), "use files owned by the operator")
                if stat.S_ISDIR(info.st_mode):
                    entries[key] = None
                    if copy:
                        (copy / path).mkdir(mode=0o700)
                    child = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=directory_fd)
                    try:
                        walk(child, path)
                    finally:
                        os.close(child)
                    if copy:
                        fsync_directory(copy / path)
                    continue
                if (source and stat.S_ISFIFO(info.st_mode) and info.st_nlink == 1
                        and name in {"ack", "entered"} and path.parent.name in {"initial", "retry"}
                        and (root / path.parent.parent / "source.sqlite").is_file()):
                    continue  # Transient callback endpoints contain no persistent records.
                require(not name.endswith(("-shm", "-wal", "-journal")), "close and checkpoint SQLite first")
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and allowed(path),
                        "unexpected file, hard link or special entry")
                total += info.st_size
                require(info.st_size <= FILE_LIMIT and total <= TOTAL_LIMIT, "estate byte limit")
                sha = hashlib.sha256()
                fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory_fd)
                with os.fdopen(fd, "rb") as stream:
                    require(os.fstat(fd) == info, "file changed before open")
                    if 64 <= info.st_size <= 66:
                        require(not re.fullmatch(rb"[a-f0-9]{64}\s*", stream.read(67)),
                                "bearer files must remain outside the estate")
                        stream.seek(0)
                    out = (copy / path).open("xb") if copy else None
                    try:
                        remaining = info.st_size
                        while remaining:
                            chunk = stream.read(min(remaining, 65536))
                            require(chunk, "file shortened")
                            remaining -= len(chunk)
                            sha.update(chunk)
                            if out:
                                out.write(chunk)
                        require(not stream.read(1), "file grew")
                        if out:
                            os.fchmod(out.fileno(), 0o600)
                            out.flush()
                            os.fsync(out.fileno())
                    finally:
                        if out:
                            out.close()
                entries[key] = sha.hexdigest()

    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        walk(fd, Path())
    finally:
        os.close(fd)
    if copy:
        fsync_directory(copy)
    return entries


@contextmanager
def database(path):
    require(path.is_file() and path.stat().st_size >= 512, "missing or empty database")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        deadline = time.monotonic() + 15
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
        yield db


def check_case(folder, row):
    def read(name):
        path = folder / name
        require(path.stat().st_size <= 8 << 20)
        return json.loads(path.read_bytes())

    content = row["content"]
    saved = read("original.json")
    original, anchors = saved["source"], saved["anchors"]
    packet = content["packet"]
    withheld = packet["withheld"]
    witnesses = original["witnesses"]
    require(anchors == content["anchors"] == read("anchors.json"))
    require(anchors["roots"] == {k: recipient.digest(v) for k, v in witnesses.items()})
    require(anchors["request"] == recipient.digest(original["request"])
            and anchors["journal"] == recipient.digest(original["journal"]))
    require(packet == dict(original, withheld=withheld,
                           witnesses={k: v for k, v in witnesses.items() if k not in withheld}))
    rev = content["revision"]
    require(packet == read(f"packet-{rev}.json") and content["receipt"] == read(f"receipt-{rev}.json"))
    if rev != 1:
        return
    observed = read("observed.json")
    profile = json.loads((projection.TRACK / "profile.json").read_bytes())
    require(observed["label"] == original["id"] == folder.name
            and observed["scenario"] == original["scenario"] in profile["cases"]
            and observed["profile"] == original["profile"] == recipient.digest(profile))
    # Bind the recoverable source inputs to their disclosed commitments. A
    # final grant alone cannot establish the states preceding a revocation.
    lifecycle = observed["lifecycle"]
    require(lifecycle and lifecycle[0]["state"] == witnesses["grant"])
    steps = []
    for entry in lifecycle:
        require(set(entry) == {"position", "boundary", "state"})
        state = entry["state"]
        steps.append({"position": entry["position"], "boundary": entry["boundary"],
                      "grant_id": state["grant_id"], "status": state["grant_state"],
                      "state_sha256": recipient.digest(state)})
    require(recipient.digest(steps) == recipient.digest(witnesses["lifecycle"]))
    facts, owner, grant = observed["facts"], witnesses["owner"], witnesses["grant"]
    require(facts["incoming_request"] == original["request"]
            and facts["synthetic_source_review_id"] == witnesses["review"]["identity"]
            and facts["owner_decision"] == owner["identity"]
            and facts["grant_bound_request"] == owner["request"]
            and facts["grant_status"] == owner["state"]
            and facts["grant_id"] == owner["grant_id"]
            and all(facts[k] == grant[k] for k in ("attempt_cap", "valid_from", "valid_until"))
            and facts["clock"] == profile["clock"])
    require(facts["scope"] == {k: grant[k] for k in ("source_system", "tenant", "workspace")}
            | {"audience": profile["audience"]})
    require(observed["ledger"] == witnesses["ledger"] == read("ledger.json"))
    require(observed["observer"] == witnesses["observer"] == read("callback.json"))
    require(read("before.json") == {"grant": witnesses["grant"], "owner": witnesses["owner"],
                                    "request": original["request"]})
    journal = original["journal"]
    require(read("expected.json") == journal["expected"] and read("wire/manifest.json") == journal["manifest"])
    require(recipient.digest(read("policy.json")) == recipient.digest(profile["disclosure"]))
    members = journal["manifest"]["members"]
    require(len(members) == len(journal["records"]))
    for member, record in zip(members, journal["records"]):
        name = member["path"]
        require(re.fullmatch(r"objects/[a-f0-9]{8}/[a-f0-9]{56}\.json", name))
        raw = (folder / "wire" / name).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == member["digest"]["hex"] and json.loads(raw) == record)
    for name in ("initial.json", "retry.json"):
        require(hashlib.sha256((folder / name).read_bytes()).hexdigest() == observed["snapshot"])
    with database(folder / "source.sqlite") as db:
        db.row_factory = sqlite3.Row
        grant, = db.execute("SELECT * FROM fixture_grants")
        require(dict(grant) == observed["lifecycle"][-1]["state"])
        ledger = []
        previous = None
        for record in db.execute("SELECT * FROM fixture_rows ORDER BY position"):
            event = dict(record, previous=previous)
            event["envelope_sha256"] = hashlib.sha256(event.pop("envelope")).hexdigest()
            previous = recipient.digest(event)
            ledger.append(event)
        require(ledger == observed["ledger"])


def track_cut(work):
    with database(work / "inbox.sqlite") as received, database(work / "outbox.sqlite") as sent:
        require(received.execute("SELECT COUNT(*) FROM timeline").fetchone()[0] <= projection.MAX_EVENTS)
        require(received.execute("SELECT COUNT(*) FROM versions").fetchone()[0] <= projection.MAX_VERSIONS)
        rows, position, head = recipient._snapshot(received)
        require(rows and len(rows) == sent.execute("SELECT count(*) FROM versions").fetchone()[0],
                "finish local delivery before backup")
        for label, in sent.execute("SELECT DISTINCT subject FROM versions"):
            require(re.fullmatch(r"[a-z][a-z0-9-]{0,47}", label))
            for row in recipient.versions(sent, label):
                peer = rows[row["intent"]]
                require(row["content"] == peer["content"] and row["ack"] == peer["ack"])
                check_case(work / label, row)
    events = [entry for row in rows.values() for entry in projection._events(row)]
    require(position == len(events))
    projected = [entry for _, entry in sorted(events, key=lambda x: x[0])]
    return {"versions": len(rows), "position": position, "head": head, "source_head": store.digest(projected)}


def inspect(root, files):
    exchange, tracks, queues = [], {}, []
    for key in sorted(files):
        path = root / key
        if files[key] is None or path.suffix not in DATABASES:
            continue
        with database(path) as db:
            require(db.execute("PRAGMA integrity_check(1)").fetchall() == [("ok",)]
                    and db.execute("SELECT 1 FROM pragma_foreign_key_check LIMIT 1").fetchone() is None,
                    "database integrity failed")
            application = db.execute("PRAGMA application_id").fetchone()[0]
            if path.name == "queue.sqlite":
                (stopped, destination), = db.execute("SELECT stopped, api_state FROM settings")
                require(stopped == 1 and not db.execute("SELECT 1 FROM batches WHERE state='RUNNING'").fetchone(),
                        "stop the scheduler before taking custody")
                if destination:
                    queues.append((path.parent.parent, destination))
                for name, pin in db.execute("SELECT name, pin FROM batches"):
                    require(re.fullmatch(r"[a-z][a-z0-9-]{0,47}", name))
                    plan = path.parent / "plans" / (name + ".json")
                    require(files.get(plan.relative_to(root).as_posix()) == pin, "scheduler plan differs")
            if path.name == "exchange.sqlite" or application == store.APP_ID:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
                require(path.name == "exchange.sqlite" and application == store.APP_ID
                        and {"connections", "sources", "grants", "events", "receipts", "audit", "metadata"} <= tables
                        and not db.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger'").fetchone(),
                        "unknown exchange database")
                require(not db.execute("SELECT 1 FROM connections WHERE revoked IS NULL OR revoked NOT IN(0,1)").fetchone())
                exchange.append(key)
        if path.name == "outbox.sqlite":
            tracks[key] = track_cut(path.parent)
    require(len(exchange) == 1 and tracks, "expected one exchange and at least one complete Track A delivery")
    state = (root / exchange[0]).parent
    require(all(base == state.parent and dest == "../" + state.name for base, dest in queues),
            "keep scheduler and API state in sibling directories")
    report = store.inspect(state, verify=True)
    native = {(track["position"], track["source_head"]) for track in tracks.values()}
    require(report["sources"] and all((s["size"], s["head"]) in native and not s["held"]
                                      for s in report["sources"]), "sync all API sources before backup")
    return {"exchange": exchange[0], "tracks": tracks}


def manifest(root, files):
    cut = inspect(root, files)
    data = recipient.encode({"schema": SCHEMA, "files": files, "cut": cut})
    require(len(data) <= MANIFEST_LIMIT, "manifest limit")
    return data, cut


def invalidate(path):
    # Only the private restoration copy may be changed after full verification.
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        count = db.execute("UPDATE connections SET revoked=1 WHERE revoked=0").rowcount
        store.log(db, "restore", "exchange", [count])
    with path.open("rb") as handle:
        os.fsync(handle.fileno())
    fsync_directory(path.parent)
    return count


def transfer(root, target, *, pin=None):
    """An external pin is mandatory on restore. Both operations publish to new paths."""
    root = directory(root)
    target = Path(target).absolute()
    parent = directory(target.parent)
    require(not parent.is_relative_to(root) and not os.path.lexists(target),
            "use a fresh destination outside the source")
    restoring = pin is not None
    if restoring:
        require(re.fullmatch("[0-9a-f]{64}", pin), "expected detached SHA-256")
        with os.scandir(root) as items:
            require({it.name for it in islice(items, 3)} == {"manifest.json", "estate"},
                    "unexpected archive entries")
        entry = root / "manifest.json"
        info = entry.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MANIFEST_LIMIT)
        with os.fdopen(os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fp:
            trusted = fp.read(MANIFEST_LIMIT + 1)
        require(hashlib.sha256(trusted).hexdigest() == pin, "manifest commitment mismatch")
        root = directory(root / "estate")

    with tempfile.TemporaryDirectory(dir=parent) as temp:
        stage = Path(temp) / "stage"
        stage.mkdir(mode=0o700)
        tree = stage if restoring else stage / "estate"
        if not restoring:
            tree.mkdir(mode=0o700)
        files = scan(root, tree, source=not restoring)
        require(scan(tree) == files, "staging copy differs")
        if restoring:
            require(json.loads(trusted)["files"] == files, "archive inventory mismatch")
        data, cut = manifest(tree, files)
        revoked = 0
        if restoring:
            require(trusted == data, "logical recovery cut differs")
            exchange = cut["exchange"]
            revoked = invalidate(tree / exchange)
            recovered = scan(tree)
            require({**recovered, exchange: files[exchange]} == files and inspect(tree, recovered) == cut)
        else:
            with (stage / "manifest.json").open("xb") as fp:
                fp.write(data)
                fp.flush()
                os.fsync(fp.fileno())
        require(scan(root, source=not restoring) == files, "source changed during copy")
        fsync_directory(stage)
        publish_directory(stage, target)
        fsync_directory(parent)
    return {"schema": SCHEMA, "manifest_sha256": hashlib.sha256(data).hexdigest(),
            "track_stores": len(cut["tracks"]), "active_connections_revoked": revoked,
            "restored_exchange_sha256": recovered[exchange] if restoring else None,
            "authority_granted": False, "partner_assessment": "NOT_ASSESSED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    for action in ("backup", "restore"):
        mode = modes.add_parser(action)
        mode.add_argument("--closed", action="store_true", required=True,
                          help="operator confirms all writers and readers stopped")
        mode.add_argument("--out", type=Path, required=True)
        if action == "backup":
            mode.add_argument("--root", type=Path, required=True)
        else:
            mode.add_argument("--archive", type=Path, required=True)
            mode.add_argument("--sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "backup":
            result = transfer(args.root, args.out)
        else:
            result = transfer(args.archive, args.out, pin=args.sha256)
        print(json.dumps(result, sort_keys=True))
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(20, "Closed exchange custody check failed. Verify the input, detached digest and destination.\n")


if __name__ == "__main__":
    main()
