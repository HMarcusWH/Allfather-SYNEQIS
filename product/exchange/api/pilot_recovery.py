#!/usr/bin/env python3
"""Archive or reconstruct a stopped, fully reconciled synthetic v2 exchange."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import runpy
import sqlite3
import sys
import tempfile
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "share/syneqis/exchange-api" if HERE.name == "bin" else HERE))
import pilot_store as store
from contract import decode, encode, require

client = SimpleNamespace(**runpy.run_path(str(HERE / ("syneqis-pilot-client" if HERE.name == "bin"
                                                      else "pilot_client.py"))))
LIMITS = {"feed.json": store.wire.MAX_SIZE, "mapping.json": 65536, "history.json": 32 << 20}


def recipient(snapshot, history):
    """A complete client has exactly one deterministic journal for this history."""
    data = dict(mapping_sha256=snapshot.mapping_pin, deliveries=[], declarations=[])
    for _, kind, body in history:
        if kind == "receipt":
            data["deliveries"].append(body["delivery"])
        elif kind == "review":
            data["declarations"].append(dict(reply=body, confirmed=True))
    require(len(data["deliveries"]) == len(snapshot.events))
    require(len(encode(data)) <= client.MAX_ARCHIVE)
    return data


def capture(state, db, args):
    """Hold the same exclusive locks as the normal service and client throughout replay."""
    require(set(state.iterdir()) == {state / store.DATABASE})
    require(not any(os.path.lexists(str(db) + suffix) for suffix in ("-wal", "-shm", "-journal")))
    with store.opened(state) as ledger, client.inbox(db, False) as (connection, row):
        snap = ledger.snapshot
        require(ledger.head == args.server_head and snap.feed_pin == args.feed_sha256 and
                snap.mapping_pin == args.mapping_sha256 and row and row[3] == args.checkpoint_sha256)
        require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)] and
                connection.execute("SELECT count(*) FROM inbox").fetchone() == (1,))
        scope = SimpleNamespace(workspace=snap.feed["workspace"], recipient=snap.feed["recipient"],
                                mapping_sha256=snap.mapping_pin)
        _, _, confirmed = client.load(row, scope, snap.plan)
        require(confirmed == ledger.count and row[0] == snap.raw and ledger.position <= 65536)
        history = []
        size = 0
        for at, kind, body in ledger.db.execute("SELECT at,kind,body FROM history ORDER BY position"):
            size += len(body)
            require(size <= LIMITS["history.json"])
            history.append([at, kind, decode(body)])
        # This compares every confirmed action in order, including declarations
        # on superseded cuts. A lost reply must be resolved before backup.
        require(row[1] == encode(recipient(snap, history)))
        files = {"history.json": encode(history), "feed.json": snap.raw, "mapping.json": snap.mapping}
        require(all(len(raw) <= LIMITS[name] for name, raw in files.items()))
        ledger.unchanged()
        manifest = dict(schema="track-a/pilot-archive/1", audit=ledger.summary(),
                        checkpoint_sha256=row[3], files={k: store.sha(v) for k, v in files.items()})
        return files, encode(manifest)


def persist(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def restore(stage, args):
    root = args.archive
    require(set(p.name for p in root.iterdir()) == set(LIMITS) | {"manifest.json"})
    manifest = store.read(root / "manifest.json", 8192, secret=True)
    require(store.sha(manifest) == args.sha256)
    files = {k: store.read(root / k, limit, secret=True) for k, limit in LIMITS.items()}
    require(decode(manifest)["files"] == {k: store.sha(v) for k, v in files.items()})
    snap = store.Snapshot(files["feed.json"], files["mapping.json"])
    require(snap.mapping_pin == args.mapping_sha256 and snap.feed_pin == args.feed_sha256)
    history = decode(files["history.json"])
    require(type(history) is list and 1 <= len(history) <= 65536)
    state, db = stage / "server", stage / "client.sqlite"
    state.mkdir(mode=0o700)
    with closing(sqlite3.connect(state / store.DATABASE)) as service, service:
        service.executescript(store.SCHEMA)
        ledger = store.Ledger(service, snap)
        for at, kind, body in history:
            require(ledger.advance(at, kind, body))
            service.execute("INSERT INTO history VALUES(?,?,?,?,?)",
                            (ledger.position, at, kind, encode(body), ledger.head))
        require(ledger.head == args.server_head)
        service.execute("INSERT INTO checkpoint VALUES(1,?,?,?,?)",
                        (snap.raw, snap.mapping, ledger.position, ledger.head))
    with client.inbox(db, True) as (connection, _):
        seal = client.save(connection, snap.raw, recipient(snap, history), len(snap.events))
        require(seal == args.checkpoint_sha256)
    store.wire.sync(state)
    for name in ("feed.json", "mapping.json"):
        persist(stage / name, files[name])
    require(capture(state, db, args) == (files, manifest))
    return manifest


def transfer(args):
    out = args.out.absolute()
    require(out.parent.resolve(strict=True) == out.parent and not os.path.lexists(out))
    restoring = args.action == "restore"
    source = args.archive if restoring else args.state
    require(source.resolve(strict=True) == source.absolute() and not out.is_relative_to(source.absolute()))
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp) / "stage"
        stage.mkdir(mode=0o700)
        if restoring:
            manifest = restore(stage, args)
        else:
            files, manifest = capture(args.state, args.db, args)
            for name, data in files.items():
                persist(stage / name, data)
            persist(stage / "manifest.json", manifest)
        store.wire.sync(stage)
        store.publish_directory(stage, out)
        store.wire.sync(out.parent)
    return dict(schema="track-a/pilot-recovery/1", action=args.action, manifest_sha256=store.sha(manifest),
                audit=decode(manifest)["audit"], checkpoint_sha256=args.checkpoint_sha256,
                service_started=False, tokens_copied=False, **store.LIMITS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("backup", "restore"):
        mode = commands.add_parser(action)
        mode.add_argument("--closed", action="store_true", required=True)
        mode.add_argument("--out", type=Path, required=True)
        for pin in ("server-head", "checkpoint-sha256", "mapping-sha256", "feed-sha256"):
            mode.add_argument("--" + pin, required=True)
        if action == "backup":
            mode.add_argument("--state", type=Path, required=True)
            mode.add_argument("--db", type=Path, required=True)
        else:
            mode.add_argument("--archive", type=Path, required=True)
            mode.add_argument("--sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        sys.stdout.buffer.write(encode(transfer(args)) + b"\n")
    except (OSError, sqlite3.Error, RuntimeError, store.Problem, *store.INVALID):
        parser.exit(20, "Verify the stopped pair, detached pins, archive and fresh destination.\n")


if __name__ == "__main__":
    main()
