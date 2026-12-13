#!/usr/bin/env python3
"""Read a verified v1 delivery snapshot under an operator-pinned service policy."""
import argparse
import hashlib
from pathlib import Path
import re
import sqlite3
import sys
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / ("share/syneqis/exchange-api" if HERE.name == "bin" else "api")))
from contract import decode, digest, encode
import store


OBSERVATION_LIMIT = 12 << 20


def require(test):
    if not test:
        raise ValueError("inconsistent observation")


def pinned(path, pin, limit=1 << 20):
    require(path.is_file() and not path.is_symlink())
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    require(len(raw) <= limit and hashlib.sha256(raw).hexdigest() == pin)
    return decode(raw)


def rules(policy):
    require(type(policy) is dict and set(policy) == {"schema", "manifest_sha256", "connections", "limits",
                                                     "on_call", "recovery_owner", "valid_from", "valid_until"})
    require(policy["schema"] == "exchange/service-plan/1" and re.fullmatch(store.HEX, policy["manifest_sha256"]))
    for field in ("on_call", "recovery_owner"):
        store.slug(policy[field])
    start, end = policy["valid_from"], policy["valid_until"]
    require(type(start) is int and type(end) is int and 0 <= start < end <= 253402300799)
    limits = policy["limits"]
    require(type(limits) is dict and set(limits) == {"pending_count", "pending_seconds", "source_seconds",
                                                    "rotate_before_seconds", "positions_remaining"})
    for key, value in limits.items():
        cap = {"pending_count": store.MAX_FEED, "positions_remaining": store.MAX_FEED-1}.get(key, 31536000)
        require(type(value) is int and (0 if key == "positions_remaining" else 1) <= value <= cap)
    peers = policy["connections"]
    require(type(peers) is dict and 1 <= len(peers) <= 128)
    for name, peer in peers.items():
        store.slug(name)
        require(type(peer) is dict and set(peer) == {"workspace", "sources"} and
                peer["workspace"] in ("lab-a", "lab-b"))
        sources = peer["sources"]
        require(type(sources) is list and 1 <= len(sources) <= 128 and sources == sorted(set(sources)))
        for source in sources:
            store.slug(source)
    return limits


def observe(state, policy, plan_pin, previous=None, previous_pin=None):
    limits = rules(policy)
    with store.transaction(state) as db:
        now = int(time.time())
        require(policy["valid_from"] <= now < policy["valid_until"])
        manifest, profile = db.execute("SELECT manifest,profile FROM metadata").fetchone()
        require(manifest == policy["manifest_sha256"])
        init, = db.execute("SELECT detail FROM audit WHERE seq=1 AND action='initialize'").fetchone()
        require(init == digest([manifest, profile]))
        snapshot = store.snapshot(db, True, now, limits["pending_seconds"])
        position, latest_time = db.execute("SELECT max(seq),max(at) FROM audit").fetchone()
        require(latest_time <= now and db.execute(
            "SELECT 1 FROM events WHERE created>? UNION ALL SELECT 1 FROM receipts WHERE created>? LIMIT 1",
            (now, now)).fetchone() is None)
        require((previous is None) == (previous_pin is None))
        if previous is not None:
            require(previous["schema"] == "exchange/service-observation/1" and
                    previous["plan_sha256"] == plan_pin and previous["manifest_sha256"] == manifest and
                    type(previous["observed_at"]) is int and previous["observed_at"] <= now and
                    type(previous["position"]) is int and 1 <= previous["position"] <= position)
            old, = db.execute("SELECT head FROM audit WHERE seq=?", (previous["position"],)).fetchone()
            require(previous["audit_head"] == old)
            # An identical publication can refresh the source without
            # advancing the audit chain. Retain that progress as well.
            checked = {s["name"]: s["checked"] for s in snapshot["sources"]}
            for peer in previous["connections"].values():
                for source, age in peer["source_age_seconds"].items():
                    require(type(age) is int and 0 <= age <= previous["observed_at"] and
                            checked[source] >= previous["observed_at"] - age)
        alerts, observations = [], {}

        def alert(code, name=None, source=None, owner="on_call"):
            alerts.append(dict(code=code, connection=name, source=source, route=policy[owner]))

        connections = {c["connection"]: c for c in snapshot["connections"]}
        sources = {s["name"]: s for s in snapshot["sources"]}
        if set(connections) != set(policy["connections"]):
            alert("ROSTER_MISMATCH", owner="recovery_owner")
        for name, expected in sorted(policy["connections"].items()):
            if name not in connections:
                alert("CONNECTION_MISSING", name, owner="recovery_owner")
                continue
            peer = connections[name]
            scope = db.execute("SELECT tenant,workspace,audience,max_age FROM connections WHERE connection_id=?",
                               (name,)).fetchone()
            if (tuple(scope)[:3] != ("tenant-a", expected["workspace"], "review-lab")
                    or [s["source"] for s in peer["sources"]] != expected["sources"]):
                alert("SCOPE_MISMATCH", name, owner="recovery_owner")
                continue
            if not peer["active"]:
                alert("INACTIVE", name)
            elif peer["expires_at"]-now <= limits["rotate_before_seconds"]:
                alert("ROTATION_DUE", name)
            if peer["receipt_alert"]:
                alert("RECEIPT_LATE", name)
            if peer["pending"] >= limits["pending_count"]:
                alert("BACKLOG_LIMIT", name)
            if peer["remaining_capacity"] <= limits["positions_remaining"]:
                alert("FEED_LIMIT", name, owner="recovery_owner")
            times = {}
            for grant in peer["sources"]:
                source = grant["source"]
                if grant["status"] != "CURRENT":
                    alert(grant["status"], name, source)
                if source in sources:
                    age = now - sources[source]["checked"]
                    require(age >= 0)
                    times[source] = age
                    if age >= min(limits["source_seconds"], scope["max_age"] or limits["source_seconds"]):
                        alert("SOURCE_STALE", name, source)
            observations[name] = dict(pending=peer["pending"], received=peer["received"], refused=peer["refused"],
                                      oldest_pending_seconds=peer["oldest_pending_seconds"], source_age_seconds=times,
                                      remaining_capacity=peer["remaining_capacity"], active=peer["active"])
        record = dict(schema="exchange/service-observation/1", manifest_sha256=manifest, plan_sha256=plan_pin,
                      prior_observation_sha256=previous_pin, observed_at=now, audit_head=snapshot["audit_head"],
                      position=position, connections=observations, alerts=alerts, status="ALERT" if alerts else "CLEAR",
                      authority_granted=False, partner_assessment="NOT_ASSESSED")
        require(len(encode(record)) < OBSERVATION_LIMIT)
        return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--previous-sha256")
    args = parser.parse_args()
    try:
        require((args.previous is None) == (args.previous_sha256 is None))
        previous = pinned(args.previous, args.previous_sha256, OBSERVATION_LIMIT) if args.previous else None
        result = observe(args.state, pinned(args.plan, args.plan_sha256), args.plan_sha256,
                         previous, args.previous_sha256)
        sys.stdout.buffer.write(encode(result)+b"\n")
        return 10 if result["alerts"] else 0
    except (OSError, ValueError, TypeError, sqlite3.Error, KeyError, OverflowError, IndexError, AttributeError, RecursionError):
        print("Cannot verify the service plan or exchange history.", file=sys.stderr)
        return 20


if __name__ == "__main__":
    sys.exit(main())
