#!/usr/bin/env python3
"""Retain a stopped synthetic N10 inbox and review ledger for historical inspection only."""
import argparse
from contextlib import closing, contextmanager
import hashlib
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
sys.path.insert(0, str(HERE.parent / "share/syneqis/ops" if HERE.name == "bin" else HERE.parents[1] / "tools"))
from atomic_publish import publish_directory

INBOX = "inbox.snapshot"
REVIEWS = "reviews.snapshot"
RECEIPT = "retirement.json"
SCHEMA = "syneqis-review-retirement/v1"
DECISION = "syneqis-review-retirement-decision/v1"
CEILING = {"authority_granted": False, "current_reliance": "NOT_GRANTED",
           "partner_assessment": "NOT_ASSESSED", "rebind_supported": False}


def require(value):
    if not value:
        raise ValueError("Retirement evidence differs")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def identity(path):
    info = path.lstat()
    require(path.absolute() == path.resolve(strict=True) and stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid() and info.st_nlink == 1)
    return [str(path.absolute()), str(info.st_dev), str(info.st_ino)]


def checked_file(path, pin, output=None):
    before = identity(path)
    require(all(not os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")))
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        remaining = 128 << 20
        while chunk := stream.read(min(65536, remaining + 1)):
            remaining -= len(chunk)
            require(remaining >= 0)
            digest.update(chunk)
            if output is not None:
                output.write(chunk)
    require(digest.hexdigest() == pin and before == identity(path))
    return before


def metadata(path, pin):
    identity(path)
    with path.open("rb") as stream:
        data = stream.read((1 << 20) + 1)
    require(len(data) <= 1 << 20 and sha(data) == pin)
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs))
        return dict(pairs)
    return json.loads(data, object_pairs_hook=unique), data


@contextmanager
def database(path, app, version):
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        deadline = time.monotonic() + 15
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
        require(db.execute("PRAGMA application_id").fetchone() == (app,)
                and db.execute("PRAGMA user_version").fetchone() == (version,)
                and db.execute("PRAGMA integrity_check(1)").fetchall() == [("ok",)]
                and not db.execute("PRAGMA foreign_key_check").fetchone())
        db.row_factory = sqlite3.Row
        yield db


def history(inbox, ledger, original):
    """Reconcile cross-store references, preserving prior events without activating any."""
    config, = ledger.execute("SELECT inbox_path,inbox_device,inbox_inode FROM recipient_review_config")
    require(list(config) == original)
    intents = {r["intent_id"]: r for r in inbox.execute("SELECT * FROM intake_intents")}
    require(1 <= len(intents) <= 4 and all(k == "intent-" + sha(i["key_json"]) for k, i in intents.items()))
    require(not inbox.execute("SELECT 1 FROM review_records").fetchone()
            and not inbox.execute("SELECT 1 FROM reliance_events").fetchone())
    acks = {}
    for row in inbox.execute("SELECT * FROM acknowledgements"):
        key = row["intent_id"]
        ack = json.loads(row["ack_json"])
        require(ack["intake_key"] == key and ack["receipt_digest"]["hex"] == intents[key]["receipt_digest"]
                and ack["bundle_digest"]["hex"] == intents[key]["bundle_digest"]
                and ack["ack_id"] == row["ack_id"] and ack["state"] == "ACKNOWLEDGED")
        acks[key] = sha(row["ack_json"])
    timeline, references, heads, selections, activations = {}, {}, {}, {}, {}

    def record(row, kind, permission, actor, key, digest, **extra):
        pos = row["authority_position"]
        auth, = ledger.execute("""SELECT e.actor,e.permission,e.policy_digest,p.payload
            FROM authority_evaluations e JOIN authority_policies p USING(generation)
            JOIN authority_sessions s ON s.session_id=e.session_id AND s.actor=e.actor
                AND s.generation=e.generation AND s.issued_at<=e.evaluated_at AND e.evaluated_at<s.expires_at
            WHERE e.position=? AND e.reason='GRANTED' AND e.source_system='fixture-source'
              AND e.tenant='tenant-a' AND e.workspace='lab-b' AND e.policy_digest=p.digest""", (pos,))
        require(pos not in timeline and auth["permission"] == permission and actor == auth["actor"]
                and sha(auth["payload"]) == auth["policy_digest"].hex())
        timeline[pos] = dict(position=pos, event=kind, intent=key, sha256=digest, **extra)

    for table, kind in (("recipient_initial_reviews", "REVIEW"), ("recipient_review_corrections", "CORRECTION")):
        for row in ledger.execute("SELECT * FROM " + table + " ORDER BY authority_position"):
            review = json.loads(row["review_json"])
            digest = sha(row["review_json"])
            rid = row["review_id"]
            require(review["review_id"] == rid and row["review_digest"].hex() == digest and rid not in references)
            if kind == "REVIEW":
                key = row["intent_id"]
                source = intents[key]
                require(json.loads(source["key_json"])["audience"] == row["audience"]
                        and source["key_json"] == row["key_json"] and source["state"] == row["intake_state"]
                        and source["receipt_digest"] == row["receipt_digest"].hex() == sha(row["receipt_json"])
                        and source["envelope_digest"] == row["envelope_digest"].hex()
                        and review["predecessor"] is None and key not in heads)
                permission = "recipient.review."
            else:
                key, _, _ = references[row["root_review_id"]]
                prior = row["predecessor_id"]
                require(prior == review["predecessor"] == heads[key]
                        and references[prior][1] == row["predecessor_digest"].hex()
                        and references[prior][2] < row["authority_position"])
                permission = "recipient.correct."
            audience = json.loads(intents[key]["key_json"])["audience"]
            require(audience in ("review-full", "review-limited")
                    and review["receipt_digest"]["hex"] == intents[key]["receipt_digest"])
            record(row, kind, permission + audience[7:], review["reviewer_id"], key, digest,
                   disposition=review["disposition"])
            references[rid] = key, digest, row["authority_position"]
            heads[key] = rid
    for row in ledger.execute("SELECT * FROM recipient_release_supersessions"):
        doc = json.loads(row["event_json"])
        digest = sha(row["event_json"])
        require(digest == row["event_digest"].hex() and doc["authority_position"] == row["authority_position"])
        for side in ("predecessor", "successor"):
            ref = doc[side]
            key, pin, position = references[ref["review_id"]]
            require(position < row["authority_position"] and key == row[side + "_intent"] == ref["intent_id"]
                    and ref["receipt_sha256"] == intents[key]["receipt_digest"]
                    and ref["review_id"] == row[side + "_review"]
                    and pin == row[side + "_review_digest"].hex() == ref["review_sha256"])
        record(row, "SUPERSESSION", "recipient.supersede." + row["audience"][7:], doc["actor"],
               row["successor_intent"], digest, previous=row["predecessor_intent"])
        selections[digest] = row["successor_intent"], row["authority_position"]
    for row in ledger.execute("SELECT * FROM recipient_reliance_events ORDER BY authority_position"):
        doc, basis = json.loads(row["event_json"]), json.loads(row["basis_json"])
        key, pin, position = references[row["review_id"]]
        command = row["command"]
        pos = row["authority_position"]
        require(key == doc["intent_id"] == basis["intent_id"] == row["intent_id"]
                and pos == doc["authority_position"] and position < pos
                and doc["command"] == command and doc["review_id"] == row["review_id"] == basis["review_id"]
                and pin == doc["review_pin"] == row["review_digest"].hex() == basis["review_digest"]["hex"]
                and acks[key] == basis["acknowledgement_digest"]["hex"]
                and intents[key]["receipt_digest"] == basis["receipt_digest"]["hex"]
                and intents[key]["trust_digest"] == basis["trust_digest"]["hex"] == sha(row["trust_json"])
                and sha(row["event_json"]) == row["event_digest"].hex()
                and sha(row["basis_json"]) == row["basis_digest"].hex() == doc["basis_pin"]
                and sha(row["request_json"]) == row["request_digest"].hex() == doc["request_pin"])
        if doc["selection_pin"]:
            selected, when = selections[doc["selection_pin"]]
            require(selected == key and when < pos and doc["selection_pin"] == row["selection_digest"].hex())
        else:
            require(row["selection_digest"] is None)
        require(doc["target_position"] == row["target_position"])
        if command == "ACTIVATE":
            activations[pos] = key, doc["basis_pin"]
        elif command == "WITHDRAW":
            require(activations.pop(doc["target_position"]) == (key, doc["target_basis_pin"])
                    and doc["basis_pin"] == doc["target_basis_pin"])
        else:
            require(command == "PROTECT")
        permission = "recipient.reliance." + ("activate" if command == "ACTIVATE" else "withdraw") + ".full"
        record(row, command, permission, doc["actor"], key, row["event_digest"].hex(),
               target_position=doc["target_position"], basis_sha256=doc["basis_pin"])
    require(len(timeline) <= 2048)
    return {"events": [timeline[pos] for pos in sorted(timeline)], "intents": len(intents),
            "acknowledgements": len(acks), "historical_unwithdrawn_positions": sorted(activations),
            "evaluations": ledger.execute("SELECT count(*) FROM authority_evaluations").fetchone()[0]}


def preflight(inbox, ledger, pins, original=None):
    captured = [checked_file(p, pin) for p, pin in zip((inbox, ledger), pins, strict=True)]
    binding = original or captured
    with database(inbox, 1398361682, 2) as received, database(ledger, 0x53595256, 4) as reviews:
        summary = history(received, reviews, binding[0])
    require(captured == [checked_file(p, pin) for p, pin in zip((inbox, ledger), pins, strict=True)])
    return {"source_identity": binding, "pins": pins, "history": summary, **CEILING}


def verify_decision(doc, cut):
    require(set(doc) == {"schema", "action", "owner", "custodian", "custodian_policy_sha256", "cut_sha256"}
            and doc["schema"] == DECISION and doc["action"] == "ARCHIVE_ONLY"
            and doc["owner"] != doc["custodian"] and doc["cut_sha256"] == sha(canonical(cut))
            and re.fullmatch("[0-9a-f]{64}", doc["custodian_policy_sha256"])
            and all(re.fullmatch("[a-z][a-z0-9-]{0,47}", doc[k]) for k in ("owner", "custodian")))


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, raw):
    with path.open("xb") as out:
        os.fchmod(out.fileno(), 0o400)
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def archive(args, inbox, ledger, cut):
    decision, raw = metadata(args.decision, args.decision_sha256)
    verify_decision(decision, cut)
    require(args.custodian_policy_sha256 == decision["custodian_policy_sha256"])
    destination = args.out.absolute()
    require(destination.parent.resolve(strict=True) == destination.parent and not os.path.lexists(destination))
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp) / "publish"
        stage.mkdir(mode=0o700)
        copies = []
        for source, name, pin in zip((inbox, ledger), (INBOX, REVIEWS), cut["pins"], strict=True):
            with (stage / name).open("xb") as output:
                os.fchmod(output.fileno(), 0o400)
                checked_file(source, pin, output)
                output.flush()
                os.fsync(output.fileno())
            copies.append([str(destination / name), *identity(stage / name)[1:]])
        require(preflight(stage / INBOX, stage / REVIEWS, cut["pins"], cut["source_identity"]) == cut)
        write(stage / "decision.json", raw)
        receipt = {"schema": SCHEMA, "cut": cut, "decision_sha256": args.decision_sha256,
                   "archive_identity": copies}
        data = canonical(receipt)
        require(len(data) <= 1 << 20)
        write(stage / RECEIPT, data)
        require(preflight(inbox, ledger, cut["pins"]) == cut)
        fsync_dir(stage)
        publish_directory(stage, destination)
        fsync_dir(destination.parent)
    return {"receipt_sha256": sha(data), "archive_only": True, **CEILING}


def inspect(root, pin):
    require(root.absolute() == root.resolve(strict=True) and
            {p.name for p in root.iterdir()} == {INBOX, REVIEWS, RECEIPT, "decision.json"})
    receipt, _ = metadata(root / RECEIPT, pin)
    require(receipt["schema"] == SCHEMA)
    cut = receipt["cut"]
    decision, _ = metadata(root / "decision.json", receipt["decision_sha256"])
    verify_decision(decision, cut)
    require(preflight(root / INBOX, root / REVIEWS, cut["pins"], cut["source_identity"]) == cut)
    return {"history": cut["history"], "archive_only": True, "receipt_sha256": pin, **CEILING}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("preflight", "archive"):
        sub = commands.add_parser(action)
        sub.add_argument("--closed", action="store_true", required=True)
        sub.add_argument("--inbox", type=Path, required=True)
        sub.add_argument("--inbox-sha256", required=True)
        sub.add_argument("--review-sha256", required=True)
        if action == "archive":
            sub.add_argument("--decision", type=Path, required=True)
            sub.add_argument("--decision-sha256", required=True)
            sub.add_argument("--custodian-policy-sha256", required=True)
            sub.add_argument("--out", type=Path, required=True)
    sub = commands.add_parser("inspect")
    sub.add_argument("--archive", type=Path, required=True)
    sub.add_argument("--receipt-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.command == "inspect":
            result = inspect(args.archive, args.receipt_sha256)
        else:
            inbox = args.inbox.absolute()
            ledger = Path(str(inbox) + ".n10-review.sqlite3")
            cut = preflight(inbox, ledger, [args.inbox_sha256, args.review_sha256])
            result = (archive(args, inbox, ledger, cut) if args.command == "archive"
                      else {"cut_sha256": sha(canonical(cut)), **cut})
        print(json.dumps(result, sort_keys=True))
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        parser.exit(20, "Cannot reconcile the closed review pair or detached retirement evidence.\n")


if __name__ == "__main__":
    main()
