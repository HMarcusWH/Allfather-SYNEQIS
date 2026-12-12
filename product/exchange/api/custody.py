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
import runpy
import sqlite3
import stat
import subprocess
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
import connector
import projection
import store

recipient = projection.recipient


INSTALL = HERE.parent if HERE.name == "bin" else Path(os.environ.get("SYNEQIS_INSTALL", ".")).resolve()
WORKER = HERE / ("syneqis-exchange-worker" if HERE.name == "bin" else "schedule.py")
SCHEMA = "syneqis-exchange-custody/v2"
LEGACY = "syneqis-exchange-custody/v1"
AUTHORITY_FILES = {"authority-snapshot-receipt.json", "authority-snapshot.sqlite3", "checkpoint.json"}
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
    if path.parent == Path("authority") and path.name in AUTHORITY_FILES:
        return True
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


def track_cut(work, histories):
    with database(work / "inbox.sqlite") as received, database(work / "outbox.sqlite") as sent:
        require(received.execute("SELECT COUNT(*) FROM timeline").fetchone()[0] <= projection.MAX_EVENTS)
        require(received.execute("SELECT COUNT(*) FROM versions").fetchone()[0] <= projection.MAX_VERSIONS)
        rows, position, head = recipient._snapshot(received)
        require(rows and len(rows) == sent.execute("SELECT count(*) FROM versions").fetchone()[0],
                "finish local delivery before backup")
        subjects = {label for label, in sent.execute("SELECT DISTINCT subject FROM versions")}
        require({p.name for p in work.iterdir() if p.is_dir() and p.name != ".reservations"} == subjects,
                "source and delivery subjects differ")
        for label in subjects:
            require(re.fullmatch(r"[a-z][a-z0-9-]{0,47}", label))
            for row in recipient.versions(sent, label):
                peer = rows[row["intent"]]
                require(row["content"] == peer["content"] and row["ack"] == peer["ack"])
                check_case(work / label, row)
    events = [entry for row in rows.values() for entry in projection._events(row)]
    require(position == len(events))
    projected = [entry for _, entry in sorted(events, key=lambda x: x[0])]
    source_head = store.digest(projected)
    histories[source_head] = projected
    return {"versions": len(rows), "position": position, "head": head, "source_head": source_head}


def check_attempts(db, config, row):
    """A successful capture precedes every sync. Only a finished last claim may be OK."""
    name, state, phase, number = (row[k] for k in ("name", "state", "phase", "attempt"))
    require(state in {"READY", "RETRY", "EXHAUSTED", "DONE", "CLOSED"}
            and row["held"] in (0, 1) and phase in ("CAPTURE", "SYNC")
            and (phase != "SYNC" or config["api_state"])
            and (state != "DONE" or (phase == "SYNC") == bool(config["api_state"]))
            and (state != "CLOSED" or (phase == "CAPTURE" and row["held"]))
            and (state not in ("EXHAUSTED", "DONE") or not row["held"])
            and (number == 0) == (state == "READY")
            and 0 <= number <= config["max_attempts"]
            and (state != "RETRY" or number < config["max_attempts"])
            and (state != "EXHAUSTED" or number == config["max_attempts"]),
            "unresolved or inconsistent batch state")
    counts = {"CAPTURE": 0, "SYNC": 0}
    completed = set()
    for attempt in db.execute("SELECT * FROM attempts WHERE batch=? ORDER BY rowid", (name,)):
        step = attempt["phase"]
        require(step == ("SYNC" if "CAPTURE" in completed else "CAPTURE")
                and step not in completed and attempt["started"] is not None
                and attempt["finished"] is not None and attempt["result"] in {
                    "OK", "INTERRUPTED", "COMMAND_FAILED", "RECONCILE", "TIMEOUT", "UNAVAILABLE"},
                "unfinished or invalid attempt")
        counts[step] += 1
        require(attempt["number"] == counts[step] <= config["max_attempts"], "attempt gap")
        if attempt["result"] == "OK":
            completed.add(step)
    expected = {"CAPTURE"} if phase == "SYNC" else set()
    if state == "DONE":
        expected.add(phase)
    require(counts[phase] == number and completed == expected, "attempt history differs")
    return counts


def queue_cut(path, state, sources):
    """Reconcile a stopped queue with its own retained plans and named API sources."""
    worker = runpy.run_path(str(WORKER))
    parse = runpy.run_path(str(worker["TRACK"]))["read_plan"]
    root = path.parent
    records, closed, works = {}, set(), set()
    with database(path) as db:
        db.row_factory = sqlite3.Row
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        require(tables - {"closures"} == {"settings", "batches", "jobs", "attempts"}
                and not db.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger'").fetchone(),
                "unknown queue")
        config = worker["settings"](db)
        require(config["stopped"] == 1 and all(1 <= config[k] <= cap for k, (_, cap) in worker["LIMITS"].items()),
                "stop the scheduler before taking custody")
        if config["api_state"] is not None:
            require(root.parent == state.parent and config["api_state"] == "../" + state.name,
                    "keep scheduler and API state in sibling directories")
        for row in db.execute("SELECT * FROM batches ORDER BY name"):
            name, pin = row["name"], row["pin"]
            require(worker["NAME"].fullmatch(name) and name != "pilot" and len(records) < config["capacity"])
            jobs = parse(root / "plans" / (name + ".json"), pin)
            labels = {job["id"] for job in jobs}
            require(labels == {r[0] for r in db.execute("SELECT id FROM jobs WHERE batch=?", (name,))},
                    "queue job membership differs")
            attempts = check_attempts(db, config, row)
            records[name] = dict(plan_sha256=pin, phase=row["phase"], state=row["state"],
                                 held=bool(row["held"]), attempts=attempts, jobs=len(jobs))
            work = root / "batches" / name
            unstarted = row["phase"] == "CAPTURE" and row["attempt"] == 0
            if config["api_state"] and (unstarted or row["state"] == "CLOSED"):
                require(name not in sources, "unexpected source for unstarted or closed batch")
            if unstarted:
                require(not work.exists(), "work exists before first claim")
                continue
            if row["state"] == "CLOSED":
                require("closures" in tables)
                closure, = db.execute("SELECT * FROM closures WHERE batch=?", (name,))
                require(closure["pin"] == pin and closure["attempt"] == row["attempt"]
                        and json.loads(closure["decisions"]) == worker["dispositions"](root, row, jobs),
                        "closed disposition differs")
                closed.add(work)
                if work.exists():
                    works.add(name)
                continue
            works.add(name)
            worker["checked_plan"](root, row, True)
            require({p.name for p in (work / ".reservations").iterdir()} == {i + ".json" for i in labels}
                    and {p.name for p in work.iterdir() if p.is_dir()} == labels | {".reservations"},
                    "batch membership differs")
            with database(work / "outbox.sqlite") as sent:
                first = {i: json.loads(data)["packet"] for i, data in sent.execute(
                    "SELECT subject,content FROM versions WHERE revision=1")}
            require(first.keys() == labels and all(
                first[j["id"]]["scenario"] == j["scenario"] and
                first[j["id"]]["withheld"] == sorted(j["withhold"]) for j in jobs),
                "plan and publication differ")
        if "closures" in tables:
            require({r[0] for r in db.execute("SELECT batch FROM closures")} == {w.name for w in closed})
        require(db.execute("SELECT count(*) FROM jobs").fetchone()[0] == sum(r["jobs"] for r in records.values()))
        require(db.execute("SELECT count(*) FROM attempts").fetchone()[0] ==
                sum(sum(r["attempts"].values()) for r in records.values()))
    require({p.name for p in (root / "plans").iterdir()} == {n + ".json" for n in records}
            and {p.name for p in (root / "batches").iterdir()} == works,
            "orphaned scheduler plan or work")
    return {"api": bool(config["api_state"]), "batches": records}, closed


def client_cut(path, service, seen):
    """Both ends must agree on every imported event, decision and saved cursor."""
    result = {}
    with database(path) as db:
        require(not db.execute("SELECT 1 FROM receipt_replay").fetchone(), "finish receipt recovery first")
        for name, in db.execute("SELECT connection FROM cuts UNION SELECT connection FROM inbox "
                                "UNION SELECT connection FROM progress"):
            require(name not in seen, "multiple active client copies")
            seen.add(name)
            cut = connector.verify_history(db, name)
            conn, = service.execute("SELECT * FROM connections WHERE connection_id=?", (name,))
            require(cut.confirmed == conn["acked"] and cut.imported <= conn["published"],
                    "compare server and consumer before taking custody")
            if not cut.consumed and cut.cursor:
                require(cut.cursor == store.keyed(conn, "cursor", 0), "wrong initial cursor")
            events = service.execute("""SELECT e.*,r.receipt_id,r.body AS decision
                FROM events e LEFT JOIN receipts r USING(connection_id,event_id)
                WHERE e.connection_id=? ORDER BY e.position LIMIT ?""", (name, cut.imported))
            local = db.execute("""SELECT event_id,evidence,ack,receipt,case_id,revision FROM inbox
                                  WHERE connection=? ORDER BY seq""", (name,))
            for event, (event_id, evidence, ack, receipt, case, rev) in zip(events, local, strict=True):
                item = store._item(conn, event)
                body = item["evidence"]
                require(event_id == item["event_id"] and store.encode(body) == evidence
                        and case == body["case_id"] and rev == body["revision"], "consumer feed differs")
                if event["position"] == cut.consumed:
                    require(cut.cursor == event["cursor"])
                if event["position"] == cut.imported and cut.pending_cursor:
                    require(cut.pending_cursor == event["cursor"])
                decision = store.validate_receipt(store.decode(receipt))
                require(decision["source_receipt_sha256"] == body["source_receipt_sha256"])
                if ack is None:
                    require(event["decision"] is None, "finish pending acknowledgement first")
                else:
                    require(event["decision"] == receipt and ack == store.encode({
                        "event_id": event_id, "receipt_id": event["receipt_id"],
                        "delivery": decision["delivery"], "partner_assessment": "NOT_ASSESSED",
                        "authority_granted": False}), "receipt custody differs")
            result[name] = {"confirmed": cut.confirmed, "imported": cut.imported, "consumed": cut.consumed,
                            "checkpoint_sha256": store.digest([name, cut])}
    require(result, "unidentified client database")
    return result


def authority_cut(root, pin, install_pin):
    """Exercise N22's independently pinned checkpoint without activating a copy."""
    folder = root / "authority"
    require(pin and re.fullmatch(store.HEX, pin) and folder.is_dir()
            and {p.name for p in folder.iterdir()} == AUTHORITY_FILES,
            "supply the exact authority snapshot and its detached receipt digest")
    with tempfile.TemporaryDirectory() as tmp:
        reply = subprocess.run([INSTALL / "bin/syneqis-authority-recovery", "restore", "--install", INSTALL,
            "--manifest-sha256", install_pin, "--prepared", folder, "--snapshot-receipt-sha256", pin,
            "--out", Path(tmp) / "trial"], capture_output=True, stdin=subprocess.DEVNULL, timeout=90)
        require(reply.returncode == 0 and not reply.stderr, "authority recovery check failed")
        data = json.loads(reply.stdout)
        require(data["snapshot_receipt_sha256"] == pin and data["install"]["manifest_sha256"] == install_pin)
        return {"snapshot_receipt_sha256": pin, "snapshot_sha256": data["restored_database_sha256"],
                "checkpoint_sha256": data["checkpoint_sha256"],
                "observation_sha256": store.digest(data["native_observation"])}


def inspect(root, files, *, authority_pin=None, required_clients=()):
    exchange, tracks, queues, clients = [], {}, {}, {}
    track_paths, source_paths, histories = set(), set(), {}
    for key in sorted(files):
        path = root / key
        if files[key] is None or path.suffix not in DATABASES:
            continue
        with database(path) as db:
            require(db.execute("PRAGMA integrity_check(1)").fetchall() == [("ok",)]
                    and db.execute("SELECT 1 FROM pragma_foreign_key_check LIMIT 1").fetchone() is None,
                    "database integrity failed")
            application = db.execute("PRAGMA application_id").fetchone()[0]
            if path.name == "exchange.sqlite" or application == store.APP_ID:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
                require(path.name == "exchange.sqlite" and application == store.APP_ID
                        and {"connections", "sources", "grants", "events", "receipts", "audit", "metadata"} <= tables
                        and not db.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger'").fetchone(),
                        "unknown exchange database")
                require(not db.execute("SELECT 1 FROM connections WHERE revoked IS NULL OR revoked NOT IN(0,1)").fetchone())
                exchange.append(key)
            elif application == 0x53594331:
                clients[key] = None
            elif path.name == "queue.sqlite":
                queues[key] = None
            elif path.name in {"inbox.sqlite", "outbox.sqlite"}:
                track_paths.add(path.parent)
            elif path.name == "source.sqlite":
                source_paths.add(path.parent)
            else:
                require(key == "authority/authority-snapshot.sqlite3", "unsupported database in exchange")
    require(len(exchange) == 1, "expected one exchange")
    state = (root / exchange[0]).parent
    report = store.inspect(state, verify=True)
    sources = {s["name"]: (s["size"], s["head"]) for s in report["sources"]}
    closed, scheduled = set(), set()
    for key in queues:
        queues[key], retired = queue_cut(root / key, state, sources)
        closed.update(retired)
        if queues[key]["api"]:
            require(scheduled.isdisjoint(queues[key]["batches"]), "duplicate scheduled source")
            scheduled.update(queues[key]["batches"])
    # Closed captures are explicitly retained as incomplete, never treated as
    # healthy deliveries or granted a new attempt during recovery.
    for work in sorted(track_paths - closed):
        key = (work / "outbox.sqlite").relative_to(root).as_posix()
        tracks[key] = track_cut(work, histories)
    for key, queue in queues.items():
        for name, batch in queue["batches"].items():
            if batch["state"] != "DONE":
                continue
            path = (Path(key).parent / "batches" / name / "outbox.sqlite").as_posix()
            require(path in tracks, "completed batch has no history")
            track = tracks[path]
            if queue["api"]:
                require(sources.get(name) == (track["position"], track["source_head"]),
                        "completed batch source differs")
    require(all(p.parent in (track_paths | closed) for p in source_paths), "source has no delivery history")
    require(tracks or any(q["batches"] for q in queues.values()), "missing exchange work")
    require(all(s["head"] in histories and s["size"] == len(histories[s["head"]]) and not s["held"]
                for s in report["sources"]), "sync all API sources before backup")
    seen = set()
    with database(root / exchange[0]) as service:
        service.row_factory = sqlite3.Row
        (install_pin, profile), = service.execute("SELECT manifest,profile FROM metadata")
        initial, = service.execute("SELECT detail FROM audit WHERE seq=1 AND action='initialize' AND subject='exchange'")
        require(initial[0] == store.digest([install_pin, profile])
                and profile == recipient.digest(json.loads((projection.TRACK / "profile.json").read_bytes())),
                "installation or profile binding differs")
        for conn in service.execute("SELECT c.*, g.source,g.processed FROM connections c JOIN grants g USING(connection_id)"):
            source = conn["source"]
            expected = store._events(conn, source, histories[sources[source][1]]) if source in sources else ()
            actual = service.execute("""SELECT ordinal, body FROM events WHERE connection_id=? AND source=?
                                        ORDER BY ordinal""", (conn["connection_id"], source))
            require([tuple(r) for r in actual] == [(i, store.encode(item)) for i, item in expected if i <= conn["processed"]],
                    "projection differs from source")
        for key in clients:
            clients[key] = client_cut(root / key, service, seen)
    require(set(required_clients) <= seen, "missing required consumer")
    authority = authority_cut(root, authority_pin, install_pin) if "authority" in files or authority_pin is not None else None
    return {"exchange": exchange[0], "tracks": tracks, "queues": queues, "clients": clients,
            "authority": authority, "install_sha256": install_pin}


def manifest(root, files, **checks):
    cut = inspect(root, files, **checks)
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


def transfer(root, target, *, pin=None, authority_pin=None, required_clients=()):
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
        checks = dict(authority_pin=authority_pin, required_clients=required_clients)
        data, cut = manifest(tree, files, **checks)
        schema = SCHEMA
        if restoring and json.loads(trusted)["schema"] == LEGACY:
            schema = LEGACY
            data = recipient.encode({"schema": LEGACY, "files": files,
                                     "cut": {k: cut[k] for k in ("exchange", "tracks")}})
        revoked = 0
        if restoring:
            require(trusted == data, "logical recovery cut differs")
            exchange = cut["exchange"]
            revoked = invalidate(tree / exchange)
            recovered = scan(tree)
            require({**recovered, exchange: files[exchange]} == files and inspect(tree, recovered, **checks) == cut)
        else:
            with (stage / "manifest.json").open("xb") as fp:
                fp.write(data)
                fp.flush()
                os.fsync(fp.fileno())
        require(scan(root, source=not restoring) == files, "source changed during copy")
        fsync_directory(stage)
        publish_directory(stage, target)
        fsync_directory(parent)
    return {"schema": schema, "manifest_sha256": hashlib.sha256(data).hexdigest(),
            "authority": cut["authority"], "client_stores": len(cut["clients"]),
            "queue_stores": len(cut["queues"]), "install_sha256": cut["install_sha256"],
            "closed_batches": sum(b["state"] == "CLOSED" for q in cut["queues"].values()
                                  for b in q["batches"].values()),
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
        mode.add_argument("--authority-receipt-sha256", help="detached N22 snapshot pin for estate/authority")
        mode.add_argument("--require-client", action="append", default=[], help="expected local consumer connection")
        if action == "backup":
            mode.add_argument("--root", type=Path, required=True)
        else:
            mode.add_argument("--archive", type=Path, required=True)
            mode.add_argument("--sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        checks = dict(authority_pin=args.authority_receipt_sha256, required_clients=args.require_client)
        if args.action == "backup":
            result = transfer(args.root, args.out, **checks)
        else:
            result = transfer(args.archive, args.out, pin=args.sha256, **checks)
        print(json.dumps(result, sort_keys=True))
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError, AttributeError,
            RecursionError, OverflowError, subprocess.SubprocessError):
        parser.exit(20, "Closed exchange custody check failed. Verify the input, detached digest and destination.\n")


if __name__ == "__main__":
    main()
