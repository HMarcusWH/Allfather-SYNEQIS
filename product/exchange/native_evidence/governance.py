"""Local N03 observations and closed-copy audit for selected Track A profiles."""
from contextlib import ExitStack, closing, contextmanager
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import time

import profiles
import recipient
from recipient import encode


def require(value):
    if not value:
        raise ValueError("inconsistent governed review cut")


def authorize(item, profile, authority, session, action, cli, check):
    """Observe fresh N03 permissions under the same policy and replay this exact receipt."""
    receipt = item["receipt"]
    if ("governance" not in receipt or "selection" not in profile
            or encode(check(item["packet"], item["anchors"], profile)) != encode(receipt)):
        raise ValueError("unsupported review basis")
    scope = item["packet"]["journal"]["manifest"]["scope"]
    permission = "evidence.submit" if action == "REGISTERED" else "evidence.annotate"

    def evaluate(required):
        result = subprocess.run([cli, "authority-local", "check-session",
                                 "--db", authority, "--source-system", scope["source_system"],
                                 "--tenant", scope["tenant"], "--workspace", scope["workspace"],
                                 "--permission", required], input=session, capture_output=True, timeout=30)
        if result.returncode:
            raise ValueError("review authorization refused")
        return json.loads(result.stdout)

    audience = evaluate("recipient.review.full")
    decision = evaluate(permission)
    if (any(audience[k] != decision[k] for k in ("actor", "generation", "policy_sha256"))
            or decision["policy_sha256"] != receipt["governance"]["authority"]):
        raise ValueError("review policy mismatch")
    # Read both durable rows. The timestamp comes from the authority clock,
    # never the fixture clock, profile author or session holder.
    with closing(sqlite3.connect(authority.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        for result, required in ((audience, "recipient.review.full"), (decision, permission)):
            row = db.execute("""SELECT evaluated_at FROM authority_evaluations WHERE position=?
                AND actor=? AND generation=? AND policy_digest=? AND source_system=? AND tenant=?
                AND workspace=? AND permission=? AND reason='GRANTED'""",
                (result["authority_position"], result["actor"], result["generation"],
                 bytes.fromhex(result["policy_sha256"]), scope["source_system"], scope["tenant"],
                 scope["workspace"], required)).fetchone()
            if not row:
                raise ValueError("review authority observation missing")
    return dict(decision, evaluated_at=profiles.timestamp(row[0]), permission=permission,
                audience_position=audience["authority_position"])


def file_hash(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path)
    require(not any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                and 512 <= info.st_size <= 128 << 20)
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextmanager
def closed(path, pin):
    require(file_hash(path) == pin)
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        deadline = time.monotonic() + 30
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
        require(db.execute("PRAGMA integrity_check(1)").fetchall() == [("ok",)])
        require(db.execute("PRAGMA foreign_key_check").fetchone() is None)
        yield db
    require(file_hash(path) == pin)


def historical_authority(db, scope, event):
    """Match each observation against the original N03 positions and policy."""
    auth = event["authorization"]
    session = None
    for position, permission in ((auth["audience_position"], "recipient.review.full"),
                                 (auth["authority_position"], auth["permission"])):
        result = db.execute("""SELECT e.evaluated_at, e.session_id, p.payload
            FROM authority_evaluations e
            JOIN authority_policies p ON e.generation=p.generation AND p.digest=e.policy_digest
            JOIN authority_sessions s ON e.session_id=s.session_id
                 AND e.generation=s.generation AND e.actor=s.actor
            WHERE e.position=? AND e.actor=? AND e.generation=? AND e.policy_digest=?
              AND e.source_system=? AND e.tenant=? AND e.workspace=?
              AND e.permission=? AND e.reason='GRANTED'
              AND e.evaluated_at>=s.issued_at AND e.evaluated_at<s.expires_at""",
            (position, event["actor"], auth["generation"], bytes.fromhex(auth["policy_sha256"]),
             scope["source_system"], scope["tenant"], scope["workspace"], permission)).fetchall()
        require(len(result) == 1)
        at, observed, policy = result[0]
        require(hashlib.sha256(policy).hexdigest() == auth["policy_sha256"])
        if session is None:
            require(at <= auth["evaluated_at"])
            session = observed
        else:
            require(session == observed and at == auth["evaluated_at"])


def audit(inbox, outbox, args, profile, check):
    """Read an already stopped and pinned handoff without creating any new decisions."""
    require(1 <= len(args.authority_db) == len(args.authority_sha256) <= 2)
    policies = profile["selection"]["authorities"]
    with ExitStack() as stack:
        received = stack.enter_context(closed(inbox, args.inbox_sha256))
        sent = stack.enter_context(closed(outbox, args.outbox_sha256))
        for db in (received, sent):
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 << 20)
            require(1 <= db.execute("SELECT count(*) FROM versions").fetchone()[0] <= 128)
        require(1 <= received.execute("SELECT count(*) FROM timeline").fetchone()[0] <= 4096)
        require(not sent.execute("SELECT 1 FROM reviews LIMIT 1").fetchone())
        require(set(sent.execute("SELECT name FROM sqlite_schema WHERE type='table'")) == recipient.BASE_TABLES)
        authorities = {}
        for path, pin in zip(args.authority_db, args.authority_sha256, strict=True):
            db = stack.enter_context(closed(path, pin))
            require(db.execute("PRAGMA application_id").fetchone() == (0x53594E41,))
            matched = [digest for digest in policies.values() if db.execute(
                "SELECT 1 FROM authority_policies WHERE digest=? LIMIT 1", (bytes.fromhex(digest),)).fetchone()]
            require(len(matched) == 1 and matched[0] not in authorities)
            authorities[matched[0]] = db
        rows, position, head = recipient._snapshot(received)
        require(position == received.execute("SELECT count(*) FROM timeline").fetchone()[0])
        sent_rows = {row["intent"]: row for label, in sent.execute("SELECT DISTINCT subject FROM versions")
                     for row in recipient.versions(sent, label)}
        require(sent_rows.keys() == rows.keys())
        reviews = 0
        for key, row in rows.items():
            prior, item = sent_rows[key], row["content"]
            require(prior["attempts"] > 0 and row["attempts"] == 0
                    and prior["ack"] == row["ack"] and prior["content"] == item)
            require(encode(check(item["packet"], item["anchors"], profile)) == encode(item["receipt"]))
            policy = item["receipt"]["governance"]["authority"]
            require(policy in authorities)
            for event in row["reviews"]:
                historical_authority(authorities[policy], item["packet"]["journal"]["manifest"]["scope"], event)
                reviews += 1
        return {"schema": "track-a/closed-governance/1", "profile": profiles.digest(profile),
                "inbox": args.inbox_sha256, "outbox": args.outbox_sha256,
                "authority_databases": args.authority_sha256, "versions": len(rows),
                "timeline_position": position, "timeline_head": head,
                "governance_events": reviews, "authority_granted": False,
                "partner_assessment": "NOT_ASSESSED"}
