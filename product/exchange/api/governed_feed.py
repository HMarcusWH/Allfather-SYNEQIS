#!/usr/bin/env python3
"""Exchange scoped local Track A observations and detached, synthetic recipient records."""
import argparse
from datetime import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
INSTALLED = HERE.name == "bin"
SHARE = HERE.parent / "share/syneqis"
sys.path.insert(0, str(SHARE / "exchange-api" if INSTALLED else HERE))
sys.path.insert(0, str(SHARE / "ops" if INSTALLED else HERE.parents[2] / "tools"))
from atomic_publish import publish_directory
from contract import TESTS, REASONS, decode, encode, digest

MAX_SIZE = 4 << 20
TARGETS = ("lab-a", "lab-b")
VIEWS = ("CONTROLS", "OBSERVATION")
ROLES = {"owner", "grant", "lifecycle", "ledger", "observer", "review"}
ACTIONS = ("REVIEWED", "CHALLENGED", "WITHDRAWN")
DELIVERIES = ("RECEIVED", "REFUSED")


def require(ok):
    if not ok:
        raise ValueError("invalid governed exchange")


def fields(item, names):
    require(isinstance(item, dict) and item.keys() == set(names.split()))


def label(value):
    require(isinstance(value, str) and re.fullmatch("[a-z][a-z0-9-]{0,47}", value))


def pin(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value))
    datetime.fromisoformat(value)
    return value


def read(path, expected, limit=MAX_SIZE, *, key=False):
    pin(expected)
    require(path.absolute() == path.resolve(strict=True))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        if key:
            require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
        raw = stream.read(limit+1)
    require(0 < len(raw) <= limit and hashlib.sha256(raw).hexdigest() == expected)
    return raw if key else decode(raw)


def retain(directory, record):
    """Only one complete decision can occupy the event's slot in this custody root."""
    raw = encode(record)
    require(len(raw) <= MAX_SIZE)
    expected = digest(record)
    require(directory.parent.absolute() == directory.parent.resolve(strict=True))
    if not os.path.lexists(directory):
        with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
            pending = Path(tmp) / "pending"
            pending.mkdir(mode=0o700)
            with (pending / "record.json").open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            sync(pending)
            try:
                publish_directory(pending, directory)
            except FileExistsError:
                pass
    require(directory.resolve(strict=True) == directory.absolute()
            and set(directory.iterdir()) == {directory / "record.json"})
    read(directory / "record.json", expected)
    sync(directory.parent)
    return expected


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def source(args):
    """Use the existing complete governance audit, then reopen the exact pinned inbox."""
    sys.path.insert(0, str(SHARE / "track-a" if INSTALLED else HERE.parent / "native_evidence"))
    import governance
    import profiles
    import recipient

    grant = read(args.grant, args.grant_sha256, 4096)
    fields(grant, "schema profile_sha256 seed_sha256 recipient tenant workspace audience purpose view")
    require(grant["schema"] == "track-a/sharing/2" and grant["profile_sha256"] == args.profile_sha256
            and grant["recipient"] == args.recipient and grant["workspace"] == args.workspace
            and grant["tenant"] == "tenant-a" and grant["audience"] == "review-lab"
            and grant["purpose"] == "execution-review" and grant["view"] in VIEWS)
    seed = read(args.seed, grant["seed_sha256"], 32, key=True)
    require(len(seed) == 32)
    profile = profiles.load(args.profile, args.profile_sha256, args.issuer)
    require(len(args.authority_db) == len(args.authority_sha256) <= 2)
    track = HERE / "syneqis-track-a" if INSTALLED else HERE.parent / "native_evidence/track_a.py"
    command = [sys.executable, "-IB", track, "audit-governance", "--work", args.work,
               "--profile", args.profile, "--profile-sha256", args.profile_sha256, "--issuer", args.issuer,
               "--inbox-sha256", args.inbox_sha256, "--outbox-sha256", args.outbox_sha256]
    for db, db_pin in zip(args.authority_db, args.authority_sha256, strict=True):
        command.extend(["--authority-db", db, "--authority-sha256", db_pin])
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=240)
    audit = decode(result.stdout)
    require(audit["inbox"] == args.inbox_sha256 and audit["profile"] == args.profile_sha256)
    with governance.closed(args.work / "inbox.sqlite", args.inbox_sha256) as db:
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 << 20)
        rows, position, head = recipient._snapshot(db)
    require(position == audit["timeline_position"] and head == audit["timeline_head"])

    def alias(kind, value):
        return hmac.digest(seed, encode(["governed-feed/2", digest(grant), kind, value]), "sha256").hex()

    header = dict(schema="track-a/governed-feed/2", channel=alias("channel", "v2"),
                  recipient=args.recipient, workspace=args.workspace, audience=grant["audience"],
                  purpose=grant["purpose"], view=grant["view"], edition=profile["edition"],
                  version=profile["selection"]["version"], expires_at=profile["selection"]["evidence_expires_at"],
                  tests={k: v["test"] for k, v in profile["controls"].items()},
                  required_witnesses={k: sorted(v["requires"]) for k, v in profile["controls"].items()},
                  authority_granted=False, partner_assessment="NOT_ASSESSED", retention="UNOBSERVED")
    header_id = digest(header)
    timeline = []
    for row in rows.values():
        receipt = row["content"]["receipt"]
        scope = receipt["controls"]["B006"]["binding"]["scope"]
        if all(scope[k] == grant[k] for k in ("tenant", "workspace", "audience")):
            timeline.extend((t["position"], t, row) for t in row["timeline"])
    events, latest = [], {}
    for _, event, row in sorted(timeline, key=lambda entry: entry[0]):
        receipt = row["content"]["receipt"]
        case = alias("case", receipt["id"])
        delivery = event["source"] == "delivery"
        require(delivery or event["source"] == "review")
        change = "DELIVERY" if delivery else event["record"]["action"]
        payload = dict(case=case, revision=row["ack"]["revision"], previous=latest.get(case),
                       change=change, basis=alias("basis", [row["intent"], event["record"]]))
        if delivery:
            binding = receipt["controls"]["B006"]["binding"]
            evidence = dict(execution=alias("execution", binding["instance"]), intake=receipt["intake"],
                            controls={k: {f: c[f] for f in ("behavior", "sufficiency", "gaps")}
                                      for k, c in receipt["controls"].items()})
            if grant["view"] == "OBSERVATION":
                evidence["observed"] = {k: receipt["observation"][k] for k in ("calls", "outcome", "reason")}
                if evidence["observed"]["reason"] not in REASONS:
                    evidence["observed"]["reason"] = "UNMAPPED_REASON"
            payload["evidence"] = evidence
        event_id = digest([header_id, len(events)+1, payload])
        latest[case] = event_id
        events.append(dict(event_id=event_id, **payload))
    return dict(header, events=events)


def evidence_check(data, feed):
    observed = feed["view"] == "OBSERVATION"
    fields(data, "execution intake controls" + (" observed" if observed else ""))
    pin(data["execution"])
    fields(data["controls"], "B006 D003 E015")
    gaps = {}
    for key, row in data["controls"].items():
        fields(row, "behavior sufficiency gaps")
        missing = row["gaps"]
        require(isinstance(missing, dict) and missing.keys() <= set(feed["required_witnesses"][key]))
        for role, kind in missing.items():
            require(kind in ("WITHHELD", "MISSING", "UNVERIFIED") and gaps.setdefault(role, kind) == kind)
        if missing:
            require(row["behavior"] == "UNKNOWN" and row["sufficiency"] == "INCOMPLETE")
        else:
            require(row["behavior"] in ("PASS", "FAIL") and row["sufficiency"] == "SUFFICIENT")
    for key, required in feed["required_witnesses"].items():
        require(set(required).intersection(gaps) == data["controls"][key]["gaps"].keys())
    require(data["intake"] == ("PENDING" if gaps else "RECEIVED"))
    if observed:
        obs = data["observed"]
        fields(obs, "calls outcome reason")
        calls = obs["calls"]
        require(obs["outcome"] in ("ACCEPTED", "REFUSED", "UNKNOWN", "FAILED") and obs["reason"] in REASONS)
        require(calls is None if "observer" in gaps else type(calls) is int and 0 <= calls <= 64)


def validate(feed, args):
    fields(feed, "schema channel recipient workspace audience purpose view edition version expires_at events "
                 "tests required_witnesses authority_granted partner_assessment retention")
    pin(feed["channel"])
    require(feed["recipient"] == args.recipient and feed["workspace"] == args.workspace
            and feed["schema"] == "track-a/governed-feed/2" and feed["audience"] == "review-lab"
            and feed["purpose"] == "execution-review" and feed["view"] in VIEWS
            and feed["edition"] == "AIUC-1-LOCAL-PILOT-1" and timestamp(feed["expires_at"])
            and type(feed["version"]) is int and 1 <= feed["version"] <= 2147483647
            and feed["tests"] == {k: v[0] for k, v in TESTS.items()}
            and feed["authority_granted"] is False and feed["retention"] == "UNOBSERVED"
            and feed["partner_assessment"] == "NOT_ASSESSED")
    fields(feed["required_witnesses"], "B006 D003 E015")
    for key, roles in feed["required_witnesses"].items():
        require(isinstance(roles, list) and TESTS[key][1] <= set(roles) <= ROLES and roles == sorted(set(roles)))
    require(isinstance(feed["events"], list) and 1 <= len(feed["events"]) <= 4096)
    header_id = digest({k: v for k, v in feed.items() if k != "events"})
    deliveries = 0
    current, evidence, by_id, bases = {}, {}, {}, set()
    for index, item in enumerate(feed["events"], 1):
        action = item["change"]
        new = action == "DELIVERY"
        fields(item, "event_id case revision previous change basis" + (" evidence" if new else ""))
        case, revision = item["case"], item["revision"]
        pin(case)
        pin(item["basis"])
        require(item["basis"] not in bases and type(revision) is int and 1 <= revision <= 64)
        bases.add(item["basis"])
        prior = current.get(case)
        require(item["previous"] == (prior and prior["event_id"]))
        target = dict(item)
        identity = target.pop("event_id")
        require(identity == digest([header_id, index, target]) and identity not in by_id)
        if new:
            deliveries += 1
            require(deliveries <= 128)
            require(revision == (prior["revision"] + 1 if prior else 1))
            data = item["evidence"]
            evidence_check(data, feed)
            require(not prior or data["execution"] == evidence[case]["execution"])
            evidence[case] = data
        else:
            require(prior and revision == prior["revision"] and prior["change"] != "WITHDRAWN")
            require(action == "REGISTERED" if prior["change"] == "DELIVERY" else action in ACTIONS)
            require(action != "REVIEWED" or evidence[case]["intake"] == "RECEIVED")
        current[case] = by_id[identity] = item
    return current, evidence, by_id


def read_feed(args):
    feed = read(args.feed, args.feed_sha256)
    current, cases, by_id = validate(feed, args)
    require(bool(args.previous) == (args.previous_sha256 is not None))
    if args.previous:
        old = read(args.previous, args.previous_sha256)
        validate(old, args)
        require(old == dict(feed, events=feed["events"][:len(old["events"])]))
    return feed, current, cases, by_id


def receipt(feed, item, delivery):
    require(delivery in DELIVERIES)
    return dict(schema="track-a/delivery-return/2", channel=feed["channel"], event_id=item["event_id"],
                delivery=delivery, authority_granted=False, partner_assessment="NOT_ASSESSED")


def execute(args):
    label(args.recipient)
    if args.command == "publish":
        feed = source(args)
        validate(feed, args)
        return dict(feed_sha256=retain(args.out, feed), events=len(feed["events"]), authority_granted=False)
    feed, current, cases, by_id = read_feed(args)
    summary = dict(channel=feed["channel"], authority_granted=False,
                   partner_assessment="NOT_ASSESSED", expires_at=feed["expires_at"],
                   validity="EXPIRED" if timestamp(args.at) >= feed["expires_at"] else "UNEXPIRED")
    if args.command == "read":
        return dict(summary, events=len(by_id), current=[dict(case=k, event_id=v["event_id"],
                    revision=v["revision"], local_state=v["change"], evidence=cases[k])
                    for k, v in current.items()], distinct_executions=len({v["execution"] for v in cases.values()}))
    item = by_id[args.event_id]
    if args.command == "respond":
        response = receipt(feed, item, args.delivery)
        return dict(summary, event_id=args.event_id, delivery=args.delivery,
                    receipt_sha256=retain(args.receipts / args.event_id, response))
    response = read(args.receipt, args.receipt_sha256, 4096)
    require(encode(response) == encode(receipt(feed, item, response["delivery"])))
    latest = item == current[item["case"]]
    assessment = None
    require(bool(args.assessment) == (args.assessment_sha256 is not None))
    if args.assessment:
        record = read(args.assessment, args.assessment_sha256, 4096)
        fields(record, "schema event_id receipt_sha256 reviewer control disposition")
        label(record["reviewer"])
        require(response["delivery"] == "RECEIVED" and item["change"] == "REVIEWED"
                and record["schema"] == "track-a/declared-disposition/2"
                and record["event_id"] == args.event_id and record["receipt_sha256"] == args.receipt_sha256
                and record["control"] in TESTS and record["disposition"] in ("SUPPORTED", "ADVERSE", "UNKNOWN"))
        assessment = dict(record, assurance="PINNED_ONLY", reviewer_authenticated=False,
                          historical_only=not latest or summary["validity"] == "EXPIRED")
    return dict(summary, delivery=response["delivery"], event_id=args.event_id,
                latest_for_case=latest, recipient_declaration=assessment)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("publish", "read", "respond", "reconcile"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--recipient", required=True)
        cmd.add_argument("--workspace", choices=TARGETS, required=True)
        if name == "publish":
            for key in ("grant", "profile", "work", "seed", "out"):
                cmd.add_argument("--" + key, required=True, type=Path)
            for key in ("grant-sha256", "profile-sha256", "issuer", "inbox-sha256", "outbox-sha256"):
                cmd.add_argument("--" + key, required=True)
            cmd.add_argument("--authority-db", required=True, action="append", type=Path)
            cmd.add_argument("--authority-sha256", required=True, action="append")
            continue
        cmd.add_argument("--feed", required=True, type=Path)
        cmd.add_argument("--feed-sha256", required=True)
        cmd.add_argument("--at", required=True)
        cmd.add_argument("--previous", type=Path)
        cmd.add_argument("--previous-sha256")
        if name in ("respond", "reconcile"):
            cmd.add_argument("--event-id", required=True)
        if name == "respond":
            cmd.add_argument("--receipts", required=True, type=Path)
            cmd.add_argument("--delivery", required=True, choices=DELIVERIES)
        if name == "reconcile":
            cmd.add_argument("--receipt", required=True, type=Path)
            cmd.add_argument("--receipt-sha256", required=True)
            cmd.add_argument("--assessment", type=Path)
            cmd.add_argument("--assessment-sha256")
    args = parser.parse_args()
    try:
        print(json.dumps(execute(args), sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, IndexError, RecursionError, OverflowError,
            AttributeError, sqlite3.Error, subprocess.SubprocessError):
        parser.exit(20, "Governed exchange refused. Check the supplied scope, history and retained pins.\n")


if __name__ == "__main__":
    main()
