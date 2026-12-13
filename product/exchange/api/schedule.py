#!/usr/bin/env python3
"""Schedule pinned synthetic Track A batches and optional local API projections."""
import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import signal
import sqlite3
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
BIN = HERE if HERE.name == "bin" else Path(os.environ.get("SYNEQIS_BIN_DIR", "bin")).resolve()
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "share/syneqis/ops" if HERE.name == "bin" else HERE.parents[2] / "tools"))
from atomic_publish import publish_directory as publish_plan

TRACK = BIN / "syneqis-track-a" if HERE.name == "bin" else HERE.parent / "native_evidence/track_a.py"
API = BIN / "syneqis-exchange-api"
NAME = re.compile("[a-z][a-z0-9-]{0,47}")
LIMITS = {"capacity": (128, 4096), "max_attempts": (4, 10), "retry_seconds": (5, 3600),
          "alert_after": (300, 86400), "timeout": (300, 3600)}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def now():
    return int(time.time())


@contextmanager
def transaction(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        yield


def private_dir(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_mode & 0o077 == 0, "private local directory required")


def bounded_file(path, limit=32768):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "ordinary file required")
        data = f.read(limit + 1)
        require(len(data) <= limit, "file too large")
        return data


def init(root, api_state, **settings):
    for key, (_, maximum) in LIMITS.items():
        require(1 <= settings[key] <= maximum, "invalid " + key)
    destination = None
    if api_state is not None:
        private_dir(api_state)
        destination = api_state.resolve()
        if destination.parent == root.parent.resolve():
            # A sibling state store can move with the queue in a closed estate.
            destination = Path("..") / destination.name
        destination = str(destination)
    root.mkdir(mode=0o700)
    for folder in ("plans", "batches"):
        (root / folder).mkdir(mode=0o700)
    with closing(sqlite3.connect(root / "queue.sqlite")) as db, db:
        db.executescript("""
            CREATE TABLE settings(
                capacity INTEGER, max_attempts INTEGER, retry_seconds INTEGER,
                alert_after INTEGER, timeout INTEGER, api_state TEXT, stopped INTEGER
            ) STRICT;
            CREATE TABLE batches(
                name TEXT PRIMARY KEY, pin TEXT UNIQUE, phase TEXT, state TEXT,
                attempt INTEGER, scheduled INTEGER, due INTEGER, held INTEGER
            ) STRICT;
            CREATE TABLE jobs(id TEXT PRIMARY KEY, batch TEXT REFERENCES batches(name)) STRICT;
            CREATE TABLE attempts(
                batch TEXT REFERENCES batches(name), phase TEXT, number INTEGER,
                started INTEGER, finished INTEGER, result TEXT, PRIMARY KEY(batch,phase,number)
            ) STRICT;
        """)
        db.execute("INSERT INTO settings VALUES (?,?,?,?,?,?,0)",
                   (*[settings[k] for k in LIMITS], destination))


def settings(db):
    row, = db.execute("SELECT * FROM settings")
    return row


def recovery_budget(root, db, extra_jobs=0):
    """Reserve the fixed synthetic first publication, plus room for the API."""
    # Keep these limits in step with custody.scan. Count actual retained bytes
    # so late reviews and corrected versions reduce available capacity too.
    entries, size, largest = 0, 0, 0
    config = settings(db)
    folders = [root]
    if config["api_state"]:
        folders.append(root / config["api_state"])
    def onerror(err):
        raise err

    for folder in folders:
        private_dir(folder)
        for base, _, files in os.walk(folder, onerror=onerror):
            entries += 1
            for leaf in files:
                info = (Path(base) / leaf).lstat()
                if stat.S_ISFIFO(info.st_mode):
                    continue
                entries += 1
                size += info.st_size
                largest = max(largest, info.st_size)
            require(entries <= 8192, "closed recovery entry limit exceeded")
    # Conservatively charge another complete pass for unfinished batches.
    batches, jobs = db.execute("""
        SELECT count(distinct batch),count(*) FROM jobs JOIN batches ON batch=name
        WHERE state NOT IN ('DONE','CLOSED')""").fetchone()
    jobs += extra_jobs
    batches += int(extra_jobs > 0)
    entries += 256 + 8 * batches + 48 * jobs
    size += (16 << 20) + (256 << 10) * batches + (1536 << 10) * jobs
    largest += (768 << 10) * jobs
    return {"projected_entries": entries, "entries_remaining": 8192 - entries,
            "projected_bytes": size, "bytes_remaining": (256 << 20) - size,
            "single_file_bytes_remaining": (128 << 20) - largest}


def budget_status(root, db):
    # An unavailable sibling should not prevent reporting an operator stop.
    try:
        return recovery_budget(root, db)
    except (OSError, ValueError):
        return {"unavailable": True}


def retained_file(path, raw):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and info.st_mode & 0o077 == 0 and bounded_file(path) == raw, "conflicting retained bytes")


def submit(root, db, name, plan, pin, delay):
    require(NAME.fullmatch(name) and name != "pilot", "invalid or reserved batch name")
    require(0 <= delay <= 31536000, "invalid delay")
    raw = bounded_file(plan)
    require(hashlib.sha256(raw).hexdigest() == pin, "plan digest mismatch")
    retained = root / "plans" / (name + ".json")
    with transaction(db):
        old = db.execute("SELECT pin FROM batches WHERE name=?", (name,)).fetchone()
        if old is not None:
            require(old["pin"] == pin, "conflicting plan")
            retained_file(retained, raw)
            return
        count, = db.execute("SELECT count(*) FROM batches").fetchone()
        require(count < settings(db)["capacity"], "queue capacity reached")
        require(not os.path.lexists(root / "batches" / name), "unexpected batch directory")
        track = runpy.run_path(str(TRACK))
        # BEGIN IMMEDIATE serializes publishers. An exact retry recognizes its
        # own incomplete write. Atomic rename never leaves a second hard link.
        stage = retained.with_name(f".{name}.{pin}.pending")
        require(all(p == stage for p in retained.parent.glob(f".{name}.*.pending")),
                "retry the original interrupted submission first")
        if os.path.lexists(stage):
            previous = bounded_file(stage)
            retained_file(stage, previous)
            require(raw.startswith(previous), "conflicting unfinished plan")
            stage.unlink()
        with os.fdopen(os.open(stage, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as pending:
            try:
                pending.write(raw)
                pending.flush()
                os.fsync(pending.fileno())
                jobs = track["read_plan"](stage, pin)
                budget = recovery_budget(root, db, len(jobs))
                require(all(value >= 0 for value in budget.values()),
                        "closed recovery capacity exceeded " + json.dumps(budget, sort_keys=True))
                due = now() + delay
                db.execute("INSERT INTO batches VALUES (?,?,'CAPTURE','READY',0,?,?,0)",
                           (name, pin, due, due))
                db.executemany("INSERT INTO jobs VALUES (?,?)", [(job["id"], name) for job in jobs])
                try:
                    publish_plan(stage, retained)
                except FileExistsError:  # Publication preceded an interrupted queue commit.
                    retained_file(retained, raw)
            finally:
                stage.unlink(missing_ok=True)
        track["sync_directory"](retained.parent)


def batch(db, name):
    require(NAME.fullmatch(name), "invalid batch name")
    row = db.execute("SELECT * FROM batches WHERE name=?", (name,)).fetchone()
    require(row is not None, "unknown batch")
    return row


def checked_plan(root, row, replay):
    """Only reconnect to prior executions when every reserved observation survived."""
    name = row["name"]
    require(NAME.fullmatch(name), "invalid batch name")
    plan = root / "plans" / (name + ".json")
    raw = bounded_file(plan)
    require(hashlib.sha256(raw).hexdigest() == row["pin"] and plan.lstat().st_nlink == 1,
            "retained plan changed")
    work = root / "batches" / name
    if not replay:
        require(not os.path.lexists(work), "unexpected batch contents")
        return plan, work
    private_dir(work)
    private_dir(work / ".reservations")
    jobs = json.loads(raw)["jobs"]
    require(json.loads(bounded_file(work / "plan.json", 65536)) ==
            {"jobs": jobs, "plan_sha256": row["pin"]}, "missing plan binding")
    for item in jobs:
        label = item["id"]
        require(NAME.fullmatch(label), "invalid job ID")
        ticket = work / ".reservations" / (label + ".json")
        require(json.loads(bounded_file(ticket)) == item, "missing job reservation")
        private_dir(work / label)
        require(stat.S_ISREG((work / label / "observed.json").lstat().st_mode),
                "missing observation")
    return plan, work


def dispositions(root, row, jobs):
    """Record only present facts. A missing ticket is never proof of zero calls."""
    work = root / "batches" / row["name"]
    tickets = work / ".reservations"
    if os.path.lexists(work):
        private_dir(work)
        if os.path.lexists(work / "plan.json"):
            require(json.loads(bounded_file(work / "plan.json", 65536)) ==
                    {"jobs": jobs, "plan_sha256": row["pin"]}, "changed interrupted binding")
        else:
            require(all(p.name == "worker.lock" for p in work.iterdir()), "missing interrupted binding")
    if os.path.lexists(tickets):
        private_dir(tickets)
        require({p.name for p in tickets.iterdir()} <= {j["id"] + ".json" for j in jobs},
                "unexpected reservation")
    result = []
    for job in jobs:
        label = job["id"]
        folder, ticket = work / label, tickets / (label + ".json")
        state, observation = "NO_RESERVATION_HELD", None
        if os.path.lexists(ticket):
            require(json.loads(bounded_file(ticket)) == job, "reservation differs")
            state = "UNCERTAIN_HELD"
        if os.path.lexists(folder):
            private_dir(folder)
            require(state == "UNCERTAIN_HELD", "unbound work directory")
            if os.path.lexists(folder / "observed.json"):
                raw = bounded_file(folder / "observed.json", 1 << 20)
                record = json.loads(raw)
                require(record["label"] == label and record["scenario"] == job["scenario"],
                        "observation differs")
                state, observation = "OBSERVATION_RETAINED", hashlib.sha256(raw).hexdigest()
        result.append({"id": label, "status": state, "observation_sha256": observation})
    return result


def close_batch(root, db, row, pin):
    """Retire an interrupted capture, retaining every claim and reservation."""
    require(settings(db)["stopped"] and row["phase"] == "CAPTURE" and row["pin"] == pin
            and row["state"] == "RECONCILE", "stop and identify an interrupted capture")
    name = row["name"]
    plan = root / "plans" / (name + ".json")
    retained_file(plan, bounded_file(plan))
    jobs = runpy.run_path(str(TRACK))["read_plan"](plan, pin)
    members = {r[0] for r in db.execute("SELECT id FROM jobs WHERE batch=?", (name,))}
    require(members == {j["id"] for j in jobs}, "queue membership differs")
    decisions = dispositions(root, row, jobs)
    db.execute("""CREATE TABLE IF NOT EXISTS closures(
        batch TEXT PRIMARY KEY REFERENCES batches(name), pin TEXT NOT NULL,
        attempt INTEGER NOT NULL, at INTEGER NOT NULL, decisions TEXT NOT NULL) STRICT""")
    db.execute("INSERT INTO closures VALUES (?,?,?,?,?)",
               (name, pin, row["attempt"], now(), json.dumps(decisions, sort_keys=True)))
    db.execute("UPDATE batches SET state='CLOSED',held=1 WHERE name=?", (name,))


def finish(root, db, row, result):
    config = settings(db)
    name, phase, number = row["name"], row["phase"], row["attempt"]
    ended = now()
    db.execute("UPDATE attempts SET finished=?,result=? WHERE batch=? AND phase=? AND number=?",
               (ended, result, name, phase, number))
    due = ended
    if result == "OK":
        if phase == "CAPTURE" and config["api_state"]:
            phase, number, state = "SYNC", 0, "READY"
        else:
            state = "DONE"
    else:
        state = "EXHAUSTED" if number >= config["max_attempts"] else "RETRY"
        if phase == "CAPTURE":
            try:
                checked_plan(root, row, True)
            except (OSError, ValueError, TypeError, KeyError):
                state = "RECONCILE"
        if result == "RECONCILE":
            state = "RECONCILE"
        if state == "RETRY":
            due += min(3600, config["retry_seconds"] * 2 ** (number - 1))
    db.execute("UPDATE batches SET phase=?,attempt=?,state=?,due=? WHERE name=?",
               (phase, number, state, due, name))


def claim(root, db):
    with transaction(db):
        if settings(db)["stopped"]:
            return None
        # The previous worker and child both released the lock. A lost
        # completion record is not evidence that the callback did not run.
        for row in db.execute("SELECT * FROM batches WHERE state='RUNNING'").fetchall():
            finish(root, db, row, "INTERRUPTED")
        row = db.execute("""SELECT name FROM batches WHERE state IN ('READY','RETRY')
                            AND held=0 AND due<=? ORDER BY due,rowid LIMIT 1""", (now(),)).fetchone()
        if row is None:
            return None
        db.execute("UPDATE batches SET state='RUNNING',attempt=attempt+1 WHERE name=?", tuple(row))
        item = batch(db, row["name"])
        db.execute("INSERT INTO attempts VALUES (?,?,?,?,NULL,NULL)",
                   (item["name"], item["phase"], item["attempt"], now()))
        return item


def invoke(command, timeout, lock):
    # The direct child keeps the exclusive claim if its scheduler dies.
    with subprocess.Popen([sys.executable, "-IB", *command], start_new_session=True, pass_fds=(lock,),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            output, _ = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            return "TIMEOUT"
        if child.returncode:
            return "RECONCILE" if child.returncode == 10 else "COMMAND_FAILED"
        reply = json.loads(output)
        require(type(reply) is dict, "malformed command reply")
        return reply


def execute(root, config, row, lock):
    try:
        capture = row["phase"] == "CAPTURE"
        plan, work = checked_plan(root, row, not capture or row["attempt"] > 1)
        if capture:
            command = [BIN / "syneqis-track-a", "run", "--work", work, "--plan", plan, "--plan-sha256", row["pin"]]
        else:
            require(row["phase"] == "SYNC", "bad phase")
            destination = root / config["api_state"]
            private_dir(destination)
            command = [API, "sync", "--state", destination.resolve(),
                       "--inbox", work / "inbox.sqlite", "--source", row["name"]]
        result = invoke(command, config["timeout"], lock)
        if isinstance(result, str):
            return result
        if capture:
            require(result["complete"] is True and result["authority_granted"] is False
                    and result["partner_assessment"] == "NOT_ASSESSED"
                    and result["plan_sha256"] == row["pin"]
                    and [r["id"] for r in result["jobs"]] ==
                    [j["id"] for j in json.loads(bounded_file(plan))["jobs"]]
                    and all(item["state"] == "ACKNOWLEDGED" for item in result["jobs"]),
                    "unexpected capture result")
        else:
            require(all(type(result[k]) is int and result[k] >= 0 for k in ("added", "sources", "events")),
                    "unexpected projection result")
        return "OK"
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return "UNAVAILABLE"


def run(root, db, limit, cycles, poll_seconds):
    require(1 <= limit <= 256 and 1 <= cycles <= 86400 and 1 <= poll_seconds <= 3600,
            "invalid worker limits")
    lock = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for cycle in range(cycles):
            if cycle:
                time.sleep(poll_seconds)
            for _ in range(limit):
                row = claim(root, db)
                if row is None:
                    break
                result = execute(root, settings(db), row, lock)
                with transaction(db):
                    finish(root, db, row, result)
            if settings(db)["stopped"]:
                break
    finally:
        os.close(lock)


def report(db, name=None):
    db.execute("BEGIN")
    config = settings(db)
    current = now()
    selected = [batch(db, name)] if name else db.execute("SELECT * FROM batches ORDER BY rowid")
    batches, alerts = [], []
    for row in selected:
        item = dict(row)
        lag = max(0, current - row["scheduled"]) if row["state"] != "DONE" else 0
        item["lag_seconds"] = lag
        if name:
            item["history"] = list(map(dict, db.execute(
                "SELECT * FROM attempts WHERE batch=? ORDER BY rowid", (name,))))
        if row["state"] == "CLOSED":
            record, = db.execute("SELECT * FROM closures WHERE batch=?", (row["name"],))
            item["closure"] = dict(record, decisions=json.loads(record["decisions"]))
        if row["state"] in ("RECONCILE", "EXHAUSTED", "CLOSED") or lag >= config["alert_after"]:
            alerts.append(row["name"])
        batches.append(item)
    root = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent
    return dict(stopped=bool(config["stopped"]), batches=batches, alerts=alerts,
                recovery=budget_status(root, db),
                partner_assessment="NOT_ASSESSED", authority_granted=False)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("init", "preflight", "submit", "run", "status", "stop", "resume",
                   "hold", "release", "reconcile", "close"):
        cmd = commands.add_parser(action)
        cmd.add_argument("--queue", type=Path, required=True)
        if action == "init":
            cmd.add_argument("--api-state", type=Path)
            for key, (default, _) in LIMITS.items():
                cmd.add_argument("--" + key.replace("_", "-"), type=int, default=default)
        if action in ("submit", "status", "hold", "release", "reconcile", "close"):
            cmd.add_argument("--name", required=action != "status")
        if action in ("preflight", "submit"):
            cmd.add_argument("--plan", type=Path, required=True)
        if action == "submit":
            cmd.add_argument("--delay-seconds", type=int, default=0)
        if action in ("preflight", "submit", "reconcile", "close"):
            cmd.add_argument("--plan-sha256", required=True)
        if action == "run":
            cmd.add_argument("--limit", type=int, default=8)
            cmd.add_argument("--cycles", type=int, default=1)
            cmd.add_argument("--poll-seconds", type=int, default=5)
    args = parser.parse_args()
    root = args.queue.absolute()
    if args.action == "init":
        init(root, args.api_state, **{k: getattr(args,k) for k in LIMITS})
    for folder in (root, root / "plans", root / "batches"):
        private_dir(folder)
    path = root / "queue.sqlite"
    require(stat.S_ISREG(path.lstat().st_mode), "queue database required")
    with closing(sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, timeout=3)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        if args.action == "submit":
            submit(root, db, args.name, args.plan, args.plan_sha256, args.delay_seconds)
        elif args.action == "run":
            run(root, db, args.limit, args.cycles, args.poll_seconds)
        elif args.action in ("stop", "resume"):
            with transaction(db):
                db.execute("UPDATE settings SET stopped=?", (int(args.action == "stop"),))
        elif args.action in ("hold", "release", "reconcile", "close"):
            with transaction(db):
                row = batch(db, args.name)
                if args.action == "close":
                    close_batch(root, db, row, args.plan_sha256)
                elif args.action == "reconcile":
                    require(row["state"] == "RECONCILE" and row["pin"] == args.plan_sha256
                            and row["attempt"] < settings(db)["max_attempts"], "cannot reconcile")
                    checked_plan(root, row, True)
                    db.execute("UPDATE batches SET state='RETRY',due=? WHERE name=?", (now(),args.name))
                else:
                    require(row["state"] in ("READY", "RETRY"), "cannot change active or terminal batch")
                    db.execute("UPDATE batches SET held=? WHERE name=?", (int(args.action=="hold"),args.name))
        result = report(db, getattr(args, "name", None))
        if args.action == "preflight":
            raw = bounded_file(args.plan)
            require(hashlib.sha256(raw).hexdigest() == args.plan_sha256, "plan digest mismatch")
            jobs = runpy.run_path(str(TRACK))["read_plan"](args.plan, args.plan_sha256)
            budget = recovery_budget(root, db, len(jobs))
            result["proposal"] = dict(budget, jobs=len(jobs),
                                      within_recovery_budget=all(v >= 0 for v in budget.values()))
    print(json.dumps(result, sort_keys=True))
    return 10 if args.action == "run" and result["alerts"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as error:
        sys.exit("Local queue unavailable or conflicting input. " + str(error))
