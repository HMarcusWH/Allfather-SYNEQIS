#!/usr/bin/env python3
"""Run the offline Track A capture and deliver its versioned evidence to a local inbox."""
import argparse
from contextlib import ExitStack, closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
INSTALLED = HERE.name == "bin"
SHARE = HERE.parent / "share/syneqis/track-a" if INSTALLED else HERE
BIN = HERE if INSTALLED else Path(os.environ.get(
    "SYNEQIS_BIN_DIR", HERE.parents[2] / "target/x86_64-unknown-linux-gnu/release")).resolve()
CHECK = BIN / "syneqis-track-a-check" if INSTALLED else HERE / "check.py"
sys.path.insert(0, str(SHARE))
import recipient
import profiles
import governance

ROLES = frozenset({"grant", "owner", "lifecycle", "observer", "review", "ledger"})
SCENARIOS = ("allow", "refuse", "revoked", "in-flight")


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent) as file:
        file.write(encode(value))
        file.flush()
        os.fsync(file.fileno())
        os.link(file.name, path)
    sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retain(path, value):
    """Only an exact prior publication can be reused after interruption."""
    if path.is_file() and not path.is_symlink():
        if path.read_bytes() != encode(value):
            raise ValueError(f"changed observation {path.name}")
    else:
        write(path, value)


def native(*args):
    return json.loads(subprocess.run([BIN / "syneqis-cli", *args], capture_output=True,
                                     timeout=35, check=True).stdout)


def observe(store, query):
    with closing(sqlite3.connect(store.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(query)]


def grant_state(store):
    row, = observe(store, "SELECT * FROM fixture_grants")
    return row


def revoke(store, when, lifecycle):
    with closing(sqlite3.connect(store)) as db, db:
        result = db.execute("UPDATE fixture_grants SET grant_state='REVOKED' WHERE "
                            "source_system='fixture-source' AND tenant='tenant-a' AND "
                            "workspace='lab-a' AND grant_id='G-1' AND grant_state='ADMITTED'")
        if result.rowcount != 1:
            raise ValueError("unexpected grant history")
    lifecycle.append({"position": len(lifecycle)+1, "boundary": when, "state": grant_state(store)})


def invoke(root, store, case, lifecycle, replay):
    """Observe the callback over the whole child lifetime, including a no-callback run."""
    trace = root / ("retry" if replay else "initial")
    trace.mkdir()
    with ExitStack() as stack:
        def pipe(name):
            os.mkfifo(trace / name, 0o600)
            fd = os.open(trace / name, os.O_RDWR | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            return fd
        entered, ack = pipe("entered"), pipe("ack")
        events = []
        output = root / (trace.name + ".json")
        with subprocess.Popen([BIN / "syneqis-cli", "fixture", "--case", case["fixture"],
                               "--db", store, "--trace", trace, "--snapshot", output,
                               "--release", "track-a-1"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + 30
                while True:
                    finished = proc.poll() is not None
                    if time.monotonic() >= deadline:
                        raise TimeoutError("native source timed out")
                    if select.select([entered], [], [], 0 if finished else .02)[0]:
                        if os.read(entered, 4096) != b'{"event":"entered"}\n':
                            raise ValueError("unknown callback")
                        # Capture the committed reservation before providing the mock response.
                        event, = observe(store, "SELECT position,dispatch,request_digest,units FROM "
                                         "fixture_rows WHERE record_kind='ATTEMPT_RESERVATION'")
                        events.append(event)
                        if case["revoke"] == "IN_CALLBACK" and not replay and len(events) == 1:
                            revoke(store, "IN_CALLBACK", lifecycle)
                        os.write(ack, b"OK\n")
                    elif finished:
                        break
                out, err = proc.communicate(timeout=1)
                if proc.returncode:
                    raise ValueError(f"source stopped: {err[:96]!r}")
                if json.loads(out)["snapshot_digest"]["hex"] != sha(output.read_bytes()):
                    raise ValueError("snapshot changed")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    return events, output


def capture(root, label, scenario, profile):
    root.mkdir(mode=0o700)
    case = profile["cases"][scenario]
    store = root / "source.sqlite"
    facts = native("fixture-prepare", "--case", case["fixture"], "--db", store)
    initial = grant_state(store)
    owner = {"identity": facts["owner_decision"], "grant_id": facts["grant_id"],
             "actor": profile["owner"], "basis": "SYNTHETIC_SEED",
             "state": facts["grant_status"], "request": facts["grant_bound_request"]}
    lifecycle = [{"position": 1, "boundary": "PREPARE", "state": initial}]
    before = {"owner": owner, "grant": initial, "request": facts["incoming_request"]}
    if "selection" in profile:
        # Fixture ledgers can be byte-identical across separate native calls.
        # Commit the capture identity before the first invocation.
        before["execution"] = {"id": label, "instance": os.urandom(16).hex()}
    write(root / "before.json", before)
    if case["revoke"] == "BEFORE_CHECK":
        revoke(store, "BEFORE_CHECK", lifecycle)
    events, snapshot = invoke(root, store, case, lifecycle, False)
    retry, again = invoke(root, store, case, lifecycle, True)
    if snapshot.read_bytes() != again.read_bytes() or grant_state(store) != lifecycle[-1]["state"]:
        raise ValueError("retry changed the source cut")
    observer = {"window": "START_THROUGH_RETRY_EXIT", "first": events, "retry": retry}
    # This boundary is after both child exits. No resumed projection dispatches
    # a callback or fabricates a zero-call observation from an unfinished run.
    completed = {"label": label, "scenario": scenario, "profile": sha(encode(profile)),
                 "observer": observer, "lifecycle": lifecycle, "facts": facts,
                 "snapshot": sha(snapshot.read_bytes()), "ledger": source_ledger(store)}
    if "selection" in profile:
        completed["execution"] = before["execution"]
    write(root / "observed.json", completed)
    return reconstruct(root, label, scenario, profile)


def source_ledger(store):
    # Independently read the persisted bytes and columns. A wire native_digest
    # alone only commits to the whole request in the historical fixture.
    ledger = []
    previous = None
    for row in observe(store, "SELECT * FROM fixture_rows ORDER BY position"):
        row["envelope_sha256"] = sha(row.pop("envelope"))
        row["previous"] = previous
        previous = sha(encode(row))
        ledger.append(row)
    return ledger


def reconstruct(root, label, scenario, profile):
    record = json.loads((root / "observed.json").read_bytes())
    store = root / "source.sqlite"
    snapshot = root / "initial.json"
    case = profile["cases"][scenario]
    lifecycle, observer, ledger = record["lifecycle"], record["observer"], record["ledger"]
    facts = record["facts"]
    initial = lifecycle[0]["state"]
    if (record["label"] != label or record["scenario"] != scenario or
            record["profile"] != sha(encode(profile)) or
            any(sha(p.read_bytes()) != record["snapshot"] for p in (snapshot, root / "retry.json")) or
            encode(source_ledger(store)) != encode(ledger) or grant_state(store) != lifecycle[-1]["state"]):
        raise ValueError("execution changed after observation")
    before = json.loads((root / "before.json").read_bytes())
    owner = before["owner"]
    if before["grant"] != initial or before["request"] != facts["incoming_request"]:
        raise ValueError("initial evidence changed")
    previous = sha(encode(ledger[-1]))
    retain(root / "callback.json", observer)
    retain(root / "ledger.json", ledger)
    request = facts["incoming_request"]
    scope = dict(facts["scope"], workspace=request["workspace"])
    identity = {k: scope[k] for k in ("source_system", "tenant", "workspace")}
    identity.update(kind="REQUEST", native_id=request["request_id"], version="1")
    expected = {"schema_version": "1.0", "set_id": "track-a-lab", "version": "1", "scope": scope,
                "case_specs": [{"case_id": case["fixture"], "request_ref": identity,
                                "required_event_refs": [], "expected_mock_count": case["calls"],
                                "expected_stage": "ACCEPT" if case["calls"] else "SCOPE_CHECK",
                                "required_links": []}],
                "required_predicates": [], "observer_id": "track-a-lab", "freeze_time": profile["clock"]}
    retain(root / "expected.json", expected)
    retain(root / "policy.json", profile["disclosure"])
    bundle = root / "wire"
    # Regenerate from the checked cut in isolation. Never follow member paths
    # supplied by a partial or substituted operator copy.
    with tempfile.TemporaryDirectory(dir=root) as temp:
        rebuilt = Path(temp) / "wire"
        exported = native("export", "--snapshot", snapshot, "--expected", root / "expected.json",
                          "--disclosure", root / "policy.json", "--out", rebuilt)
        manifest = json.loads((rebuilt / "manifest.json").read_bytes())
        if exported["bundle_digest"]["hex"] != sha(encode(manifest)):
            raise ValueError("manifest mismatch")
        records = [json.loads((rebuilt / m["path"]).read_bytes()) for m in manifest["members"]]
        if bundle.exists():
            if bundle.is_symlink() or inventory(rebuilt) != inventory(bundle):
                raise ValueError("wire projection changed")
        else:
            rebuilt.rename(bundle)
    review = {"identity": facts["synthetic_source_review_id"], "role": "SYNTHETIC_REVIEW",
              "reviewer": profile["source_reviewer"], "request": identity, "ledger_head": previous}
    for entry in lifecycle:
        state = entry.pop("state")
        entry.update(grant_id=state["grant_id"], status=state["grant_state"],
                     state_sha256=sha(encode(state)))
    packet = {"schema": "track-a/execution/1", "id": label, "scenario": scenario,
              "profile": sha(encode(profile)), "request": request,
              "journal": {"manifest": manifest, "records": records, "expected": expected},
              "witnesses": {"owner": owner, "grant": initial, "lifecycle": lifecycle, "ledger": ledger,
                            "observer": observer, "review": review}}
    if "selection" in profile:
        if record["execution"] != before["execution"] or before["execution"]["id"] != label:
            raise ValueError("capture identity changed")
        packet.update(schema="track-a/execution/2", execution=record["execution"])
    return packet


def inventory(root):
    digests = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError("unexpected projection entry")
        if path.is_file():
            digests[str(path.relative_to(root))] = sha(path.read_bytes())
    return digests


def attest(packet):
    anchors = {"schema": "track-a/anchors/1", "id": packet["id"], "scenario": packet["scenario"],
               "profile": packet["profile"], "journal": sha(encode(packet["journal"])),
               "request": sha(encode(packet["request"])),
               "roots": {name: sha(encode(item)) for name, item in packet["witnesses"].items()}}
    if "execution" in packet:
        anchors.update(schema="track-a/anchors/2", execution=sha(encode(packet["execution"])))
    return anchors


def check(packet, anchors, profile=None):
    profile = profiles.load() if profile is None else profile
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        write(path / "packet", packet)
        write(path / "anchors", anchors)
        options = []
        if "selection" in profile:
            write(path / "profile", profile)
            options = ["--profile", path / "profile", "--issuer", profile["selection"]["issuer"]]
        result = subprocess.run([sys.executable, "-IB", CHECK, "--packet", path / "packet",
                                 "--anchors", path / "anchors", "--anchor-sha256", sha(encode(anchors)),
                                 "--profile-sha256", sha(encode(profile)), *options],
                                capture_output=True, timeout=30)
        if result.returncode not in (0, 10):
            raise ValueError(f"independent replay refused: {result.stdout[:160]!r} {result.stderr[:100]!r}")
        return json.loads(result.stdout)


def publish(root, packet, anchors, profile, withheld, revision, previous):
    visible = dict(packet, witnesses={k: v for k, v in packet["witnesses"].items() if k not in withheld},
                   withheld=sorted(withheld))
    receipt = check(visible, anchors, profile)
    intent = recipient.publish(root / "outbox.sqlite", visible, anchors, receipt, profile, revision, previous)
    return intent, visible, receipt


def check_selection(root, profile, label=None, revision=None):
    """A single independently selected profile must replay the entire manual handoff."""
    expected = sha(encode(profile))
    for store in (root / "outbox.sqlite", root / "inbox.sqlite"):
        if not store.exists():
            continue
        with recipient.connection(store, False) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE type='table'").fetchone() is None:
                continue  # An interrupted initial transaction may leave a blank database.
            count, retry = 0, False
            for subject, number, raw in db.execute("SELECT subject,revision,content FROM versions"):
                if json.loads(raw)["packet"]["profile"] != expected:
                    raise ValueError("use a separate work directory for each profile")
                if revision is None and label == subject:
                    raise ValueError("capture already published")
                count += 1
                retry |= (label, revision) == (subject, number)
            if "selection" in profile and label and count >= 128 and not retry:
                raise ValueError("selected handoff capacity reached")


def start(root, label, scenario, withheld, profile=None, source_pin=None):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", label):
        raise ValueError("invalid subject")
    profile = profiles.load() if profile is None else profile
    execution = profiles.execution(profile, label, scenario)
    check_selection(root, profile, label)
    root.mkdir(exist_ok=True, mode=0o700)
    if execution == label:
        if source_pin is not None:
            raise ValueError("unexpected source reference")
        original = capture(root / label, label, scenario, profile)
    else:
        # A second label is an independent disclosure of a retained execution.
        # Do not start a new source or infer identity from an identical outcome.
        prior = json.loads((root / execution / "original.json").read_bytes())
        source = prior["source"]
        if (source["id"] != execution or source["scenario"] != scenario
                or sha(encode(profile)) != source["profile"] or attest(source) != prior["anchors"]
                or sha(encode(prior["anchors"])) != source_pin):
            raise ValueError("source disclosure mismatch")
        original = dict(source, id=label)
        (root / label).mkdir(mode=0o700)
    anchors = attest(original)
    # Publish both parts of the source cut in one durable record. A retry of
    # project() can recreate the detached operator copy without another call.
    write(root / label / "original.json", {"source": original, "anchors": anchors})
    return project(root, label, withheld, 1, None, sha(encode(anchors)), profile)


def project(root, label, withheld, revision, previous, pin, profile=None):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", label):
        raise ValueError("invalid subject")
    profile = profiles.load() if profile is None else profile
    check_selection(root, profile, label, revision)
    path = root / label
    original = json.loads((path / "original.json").read_bytes())
    source, anchors = original["source"], original["anchors"]
    if source["id"] != label or sha(encode(anchors)) != pin or attest(source) != anchors:
        raise ValueError("source binding changed")
    detached = path / "anchors.json"
    if not detached.exists():
        write(detached, anchors)
    if detached.read_bytes() != encode(anchors):
        raise ValueError("detached anchors changed")
    intent, packet, receipt = publish(root, source, anchors, profile, withheld, revision, previous)
    # These are operator copies. The transaction above retains the authoritative bytes.
    for name, value in [("packet", packet), ("receipt", receipt)]:
        target = path / f"{name}-{revision}.json"
        if target.exists():
            if target.read_bytes() != encode(value):
                raise ValueError("operator copy disagrees with durable publication")
        else:
            write(target, value)
    return {"id": label, "intent": intent, "revision": revision, "anchors": pin,
            "profile": source["profile"], "intake": receipt["intake"]}


def read_plan(path, pin):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate plan field")
        return dict(pairs)

    with path.open("rb") as stream:
        raw = stream.read(32769)
    if len(raw) > 32768 or sha(raw) != pin:
        raise ValueError("plan digest or length differs")
    plan = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if (not isinstance(plan, dict) or set(plan) != {"schema", "jobs"}
            or plan["schema"] != "track-a/plan/1" or not isinstance(plan["jobs"], list)
            or not 1 <= len(plan["jobs"]) <= 32):
        raise ValueError("invalid pilot plan")
    names = set()
    for job in plan["jobs"]:
        if (not isinstance(job, dict) or set(job) != {"id", "scenario", "withhold"}
                or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", job["id"]) or job["id"] in names
                or job["scenario"] not in SCENARIOS or not isinstance(job["withhold"], list)
                or len(job["withhold"]) != len(set(job["withhold"]))
                or not set(job["withhold"]) <= ROLES):
            raise ValueError("invalid or duplicate pilot job")
        names.add(job["id"])
    return plan["jobs"]


def run_plan(root, path, pin):
    """One bounded local scheduling pass, safe to resume with the original plan."""
    jobs = read_plan(path, pin)
    root.mkdir(exist_ok=True, mode=0o700)
    with (root / "worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        binding = root / "plan.json"
        if not binding.exists() and any(p.name != "worker.lock" for p in root.iterdir()):
            raise ValueError("supply a fresh plan directory")
        retain(binding, {"plan_sha256": pin, "jobs": jobs})
        return run_jobs(root, jobs, pin)


def run_jobs(root, jobs, pin):
    outbox, inbox = root / "outbox.sqlite", root / "inbox.sqlite"
    profile = profiles.load()
    # A reservation is durable before the native process starts, including
    # when capture has not yet created the case directory.
    state = root / ".reservations"
    state.mkdir(mode=0o700, exist_ok=True)
    sync_directory(root)
    results = []
    for job in jobs:
        label, scenario, withheld = job["id"], job["scenario"], job["withhold"]
        folder = root / label
        ticket = state / (label + ".json")
        if state.is_symlink() or folder.is_symlink() or ticket.is_symlink():
            raise ValueError("invalid pilot path")
        if not ticket.exists():
            if folder.exists():
                raise ValueError("unreserved source directory")
            write(ticket, job)
            row = start(root, label, scenario, withheld)
        else:
            retain(ticket, job)
            if not (folder / "observed.json").is_file():
                results.append({"id": label, "state": "RECONCILE", "calls": None})
                continue
            original = reconstruct(folder, label, scenario, profile)
            anchors = attest(original)
            retain(folder / "original.json", {"source": original, "anchors": anchors})
            row = project(root, label, withheld, 1, None, sha(encode(anchors)))
        results.append(dict(row, state="QUEUED"))
    scheduled = {r["id"]: r["intent"] for r in results if "intent" in r}
    if scheduled:
        with recipient.connection(outbox, False) as db:
            queued = dict(db.execute("SELECT subject,intent FROM versions WHERE revision=1"))
            if queued != scheduled or db.execute("SELECT 1 FROM versions WHERE revision<>1").fetchone():
                raise ValueError("unexpected outbox revision")
        recipient.transfer(outbox, inbox, check)
        received = recipient.status(inbox)
        if len(received) != len(scheduled) or {r["id"]: r["intent"] for r in received} != scheduled:
            raise ValueError("inbox disagrees with plan")
        acks = {r["id"]: r["ack_sha256"] for r in received}
        for row in results:
            if row["state"] == "QUEUED":
                row.update(state="ACKNOWLEDGED", ack_sha256=acks[row["id"]])
    return {"plan_sha256": pin, "jobs": results, "complete": len(scheduled) == len(jobs),
            "partner_assessment": "NOT_ASSESSED", "authority_granted": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("demo", "capture", "project", "deliver", "status", "review", "report",
                 "claims", "rely", "run", "govern", "audit-governance"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--work", type=Path, required=True)
        if name in ("capture", "project", "deliver", "govern", "audit-governance"):
            cmd.add_argument("--profile", type=Path, required=name in ("govern", "audit-governance"))
            cmd.add_argument("--profile-sha256", required=name in ("govern", "audit-governance"))
            cmd.add_argument("--issuer", required=name in ("govern", "audit-governance"))
        if name == "audit-governance":
            cmd.add_argument("--inbox-sha256", required=True)
            cmd.add_argument("--outbox-sha256", required=True)
            cmd.add_argument("--authority-db", type=Path, action="append", required=True)
            cmd.add_argument("--authority-sha256", action="append", required=True)
        if name == "run":
            cmd.add_argument("--plan", type=Path, required=True)
            cmd.add_argument("--plan-sha256", required=True)
        if name in ("report", "status", "claims"):
            cmd.add_argument("--as-of", type=int)
            cmd.add_argument("--evidence-at", type=profiles.timestamp)
        if name in ("capture", "project", "review", "rely", "govern"):
            cmd.add_argument("--id", required=True)
        if name in ("capture", "project"):
            cmd.add_argument("--withhold", action="append", default=[],
                             choices=sorted(ROLES))
        if name == "capture":
            cmd.add_argument("--scenario", required=True, choices=SCENARIOS)
            cmd.add_argument("--source-anchor-sha256")
        if name == "project":
            cmd.add_argument("--revision", required=True, type=int)
            cmd.add_argument("--previous")
            cmd.add_argument("--anchor-sha256", required=True)
        if name in ("review", "rely", "govern"):
            cmd.add_argument("--ack-sha256", required=True)
            if name != "govern":
                cmd.add_argument("--actor", required=True)
            cmd.add_argument("--reason", required=True)
        if name == "rely":
            cmd.add_argument("--review-head", required=True)
            cmd.add_argument("--previous-reliance")
            cmd.add_argument("--action", required=True, choices=["RELY", "WITHDRAW"])
        if name in ("review", "govern"):
            cmd.add_argument("--previous-review")
            actions = ["REVIEWED", "WITHDRAWN", "CHALLENGED"]
            if name == "govern":
                actions.append("REGISTERED")
                cmd.add_argument("--authority-db", required=True, type=Path)
            cmd.add_argument("--action", required=True, choices=actions)
    args = parser.parse_args()
    root = args.work.resolve()
    outbox, inbox = root / "outbox.sqlite", root / "inbox.sqlite"
    if args.command == "run":
        result = run_plan(root, args.plan, args.plan_sha256)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["complete"] else 10
    if args.command in ("capture", "project", "deliver") and (root / "plan.json").exists():
        raise ValueError("use run with the pinned plan in this directory")
    if args.command in ("capture", "project", "deliver", "govern", "audit-governance"):
        profile = profiles.load(args.profile, args.profile_sha256, args.issuer)
    if args.command == "demo":
        root.mkdir(mode=0o700)
        for label in ("allow", "refuse", "revoked", "in-flight", "missing-review"):
            incomplete = label == "missing-review"
            start(root, label, "allow" if incomplete else label, ["review"] if incomplete else [])
        recipient.transfer(outbox, inbox, check)
        result = []
        for row in recipient.status(inbox):
            rec = row["receipt"]
            actual = {k: v["behavior"] for k, v in rec["controls"].items()}
            expected = {"B006": "PASS", "D003": "PASS", "E015": "PASS"}
            if row["id"] == "missing-review":
                expected["E015"] = "UNKNOWN"
            if actual != expected:
                raise ValueError("pilot profile disagreement")
            result.append({"case": row["id"], "observed": rec["observation"], "controls": actual,
                           "partner_assessment": rec["partner_assessment"]})
        if len(result) != 5:
            raise ValueError("pilot did not deliver all five cases")
        (root / "review.html").write_text(recipient.render(inbox), encoding="utf-8")
    elif args.command == "capture":
        result = start(root, args.id, args.scenario, args.withhold, profile, args.source_anchor_sha256)
    elif args.command == "project":
        result = project(root, args.id, args.withhold, args.revision, args.previous, args.anchor_sha256, profile)
    elif args.command == "deliver":
        check_selection(root, profile)
        result = recipient.transfer(outbox, inbox, lambda p, a: check(p, a, profile))
    elif args.command == "audit-governance":
        result = governance.audit(inbox, outbox, args, profile, check)
    elif args.command == "govern":
        session = sys.stdin.buffer.read(66)
        if not re.fullmatch(b"[0-9a-f]{64}\\n?", session):
            raise ValueError("expected one local operator session")
        result = recipient.review(inbox, args.id, args.ack_sha256, None, args.action,
                                  args.reason, args.previous_review,
                                  authorize=lambda item: governance.authorize(
                                      item, profile, args.authority_db, session, args.action, BIN / "syneqis-cli", check))
    elif args.command == "status":
        result = recipient.status(inbox, args.as_of, args.evidence_at)
    elif args.command == "claims":
        result = recipient.claims(inbox, args.as_of, args.evidence_at)
    elif args.command == "rely":
        result = recipient.rely(inbox, args.id, args.ack_sha256, args.actor, args.action, args.reason,
                                args.review_head, args.previous_reliance)
    elif args.command == "review":
        result = recipient.review(inbox, args.id, args.ack_sha256, args.actor, args.action, args.reason, args.previous_review)
    else:
        print(recipient.render(inbox, args.as_of, args.evidence_at))
        return
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, RecursionError,
            subprocess.SubprocessError) as error:
        sys.exit(f"Local operation incomplete. Reconcile retained state before retry. {error}")
