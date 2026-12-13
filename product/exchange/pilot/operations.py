#!/usr/bin/env python3
"""Rehearse incident response and a stopped exchange restore in a private local journal."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
installed = HERE.name == "bin"
monitor = SimpleNamespace(**runpy.run_path(str(HERE / ("syneqis-exchange-monitor" if installed else "monitor.py"))))
from contract import decode, digest, encode, require
import store

RECORD_LIMIT = monitor.OBSERVATION_LIMIT + 4096
JOURNAL_LIMIT = 128 << 20
ENTRY_LIMIT = 4096
INCIDENT_LIMIT = 4096
FAILURES = (OSError, ValueError, TypeError, sqlite3.Error, KeyError, OverflowError, IndexError, AttributeError,
            RecursionError, RuntimeError, subprocess.SubprocessError)
OBJECTIVES = ("poll", "acknowledge", "close", "restore")


def observation_pin(sample):
    # Match the exact bytes the monitor would have written.
    return hashlib.sha256(encode(sample) + b"\n").hexdigest()


class Exercise:
    def __init__(self, plan, pin):
        monitor.rules(plan)
        require(plan["on_call"] != plan["recovery_owner"])
        self.plan, self.pin = plan, pin
        self.sample = self.sample_pin = self.recovery = None
        self.samples = self.max_gap = self.at = self.rehearsals = 0
        self.incidents, self.open = {}, {}
        self.failed_recoveries = 0
        self.latest_failure = self.slowest_ms = None
        self.head = "START"

    def apply(self, entry):
        at, action = entry["at"], entry["action"]
        require(entry["schema"] == "exchange/operations-entry/1" and
                entry["previous"] == self.head and entry["plan_sha256"] == self.pin and
                type(at) is int and self.plan["valid_from"] <= at < self.plan["valid_until"] and at >= self.at)
        require((action == "start") == (self.head == "START"))
        if action == "start":
            self.limits = entry["objectives_seconds"]
            require(set(self.limits) == set(OBJECTIVES) and
                    all(type(n) is int and 1 <= n <= 31536000 for n in self.limits.values()) and
                    self.limits["acknowledge"] <= self.limits["close"])
        if action in ("start", "poll"):
            sample = entry["sample"]
            require(sample["schema"] == "exchange/service-observation/1" and sample["observed_at"] == at and
                    sample["prior_observation_sha256"] == self.sample_pin and sample["plan_sha256"] == self.pin and
                    sample["manifest_sha256"] == self.plan["manifest_sha256"] and
                    sample["authority_granted"] is False and sample["partner_assessment"] == "NOT_ASSESSED")
            if self.sample:
                self.max_gap = max(self.max_gap, at - self.sample["observed_at"])
            self.samples += 1
            self.sample, self.sample_pin = sample, observation_pin(sample)
            for alert in sample["alerts"]:
                route = alert["route"]
                require(route in (self.plan["on_call"], self.plan["recovery_owner"]))
                key = digest(alert)
                if key not in self.open:
                    require(len(self.incidents) < INCIDENT_LIMIT)
                    ticket = digest([self.pin, self.sample_pin, alert])
                    self.open[key] = ticket
                    self.incidents[ticket] = dict(**alert, opened_at=at, observations=0,
                                                  acknowledged_at=None, closed_at=None)
                incident = self.incidents[self.open[key]]
                incident["observations"] += 1
                incident["last_seen"] = at
        elif action in ("acknowledge", "close"):
            ticket = entry["incident"]
            incident = self.incidents[ticket]
            require(entry["owner"] == incident["route"] and incident["closed_at"] is None)
            reference = store.slug(entry["reference"])
            if action == "acknowledge":
                require(incident["acknowledged_at"] is None)
                incident.update(acknowledged_at=at, acknowledgement=reference)
            else:
                # Missing peers or scope changes can mask earlier alerts. A
                # wholly clear, recent poll must precede any manual closure.
                require(incident["acknowledged_at"] is not None and not self.sample["alerts"] and
                        at - self.sample["observed_at"] <= self.limits["poll"])
                incident.update(closed_at=at, resolution=reference)
                key = digest({k: incident[k] for k in ("code", "connection", "source", "route")})
                require(self.open.pop(key) == ticket)
        else:
            require(action == "recovery" and entry["owner"] == self.plan["recovery_owner"])
            result = entry["recovery"]
            require(result["sample_sha256"] == self.sample_pin and result["audit_head"] == self.sample["audit_head"])
            if result["status"] == "VERIFIED":
                self.rehearsals += 1
                self.recovery = result
                self.slowest_ms = max(self.slowest_ms or 0, result["elapsed_ms"])
            else:
                require(result["status"] == "CHECK_FAILED")
                self.failed_recoveries += 1
                self.latest_failure = dict(result, route=entry["owner"], at=at)
                self.recovery = None
        self.at, self.head = at, digest(entry)

    def report(self, now):
        require(self.sample and now >= self.at)
        age = now - self.sample["observed_at"]
        pending = sum(peer["pending"] for peer in self.sample["connections"].values())
        holds, tickets, worst = [], {}, {"acknowledge": None, "close": None}
        if now >= self.plan["valid_until"]:
            holds.append("PLAN_EXPIRED")
        if self.samples < 2:
            holds.append("NEED_ANOTHER_POLL")
        if max(age, self.max_gap) > self.limits["poll"]:
            holds.append("POLL_GAP")
        if pending:
            holds.append("PENDING_DELIVERY")
        if not self.incidents:
            holds.append("RESPONSE_UNOBSERVED")
        if self.open:
            holds.append("OPEN_INCIDENTS")
        for name, incident in self.incidents.items():
            late = []
            for key, field in (("acknowledge", "acknowledged_at"), ("close", "closed_at")):
                end = incident[field] if incident[field] is not None else now
                elapsed = end - incident["opened_at"]
                worst[key] = max(worst[key] or 0, elapsed)
                if elapsed > self.limits[key]:
                    late.append(key)
            other = "recovery_owner" if incident["route"] == self.plan["on_call"] else "on_call"
            escalate = self.plan[other] if late and incident["closed_at"] is None else None
            tickets[name] = dict(**incident, late=late, escalate_to=escalate)
        if any(item["late"] for item in tickets.values()):
            holds.append("RESPONSE_LATE")
        if not self.recovery or self.recovery["sample_sha256"] != self.sample_pin:
            holds.append("RESTORE_CURRENT_SAMPLE")
        if self.failed_recoveries:
            holds.append("RESTORE_FAILED")
        if self.rehearsals and self.slowest_ms > self.limits["restore"] * 1000:
            holds.append("RESTORE_LATE")
        return dict(schema="exchange/operations-rehearsal/1", head=self.head, plan_sha256=self.pin,
                    manifest_sha256=self.plan["manifest_sha256"], evaluated_at=now,
                    sample_sha256=self.sample_pin, observed_at=self.sample["observed_at"],
                    samples=self.samples, longest_poll_gap_seconds=self.max_gap, sample_age_seconds=age,
                    pending=pending, incidents=tickets, longest_response_or_wait_seconds=worst,
                    objectives_seconds=self.limits, rehearsals=self.rehearsals, recovery=self.recovery,
                    slowest_restore_ms=self.slowest_ms, failed_recoveries=self.failed_recoveries,
                    latest_failure=self.latest_failure, holds=holds,
                    status="HOLD" if holds else "EXERCISED", notifications_sent=0,
                    identities_verified=False, operational_acceptance="UNASSESSED",
                    authority_granted=False, partner_assessment="NOT_ASSESSED")


def rehearse(exercise, args):
    """Restore into an isolated tree and reconcile with the last observed cut."""
    source = HERE / "syneqis-exchange-custody" if installed else HERE.parent / "api/custody.py"
    custody = SimpleNamespace(**runpy.run_path(str(source)))
    previous = exercise.sample
    with tempfile.TemporaryDirectory() as temp:
        target = Path(temp) / "rehearsal"
        began = time.monotonic_ns()
        receipt = custody.transfer(args.archive, target, pin=args.sha256,
                                   authority_pin=args.authority_receipt_sha256,
                                   required_clients=args.require_client,
                                   handoff_pin=args.handoff_plan_sha256,
                                   retirement_pin=args.retirement_receipt_sha256)
        require(receipt["install_sha256"] == exercise.plan["manifest_sha256"])
        manifest = monitor.pinned(args.archive / "manifest.json", args.sha256, custody.MANIFEST_LIMIT)
        database = (target / manifest["cut"]["exchange"]).resolve(strict=True)
        require(database.is_relative_to(target.resolve()) and database.name == "exchange.sqlite")
        # The restore itself adds exactly one audit event for revocation.
        recovered = monitor.observe(database.parent, exercise.plan, exercise.pin, previous, exercise.sample_pin)
        require(recovered["position"] == previous["position"] + 1 and
                set(recovered["connections"]) == set(previous["connections"]) == set(exercise.plan["connections"]))
        for name, peer in recovered["connections"].items():
            before = previous["connections"][name]
            require(not peer["active"] and all(peer[k] == before[k] for k in
                                              ("received", "refused", "pending", "remaining_capacity")))
        elapsed = (time.monotonic_ns() - began + 999999) // 1000000
        return dict(status="VERIFIED", sample_sha256=exercise.sample_pin, audit_head=previous["audit_head"],
                    restored_audit_head=recovered["audit_head"], elapsed_ms=elapsed, receipt=receipt)


def record(exercise, args):
    entry = dict(schema="exchange/operations-entry/1", previous=exercise.head,
                 plan_sha256=exercise.pin, action=args.action)
    if args.action in ("start", "poll"):
        if args.action == "start":
            entry["objectives_seconds"] = {name: getattr(args, name + "_seconds") for name in OBJECTIVES}
        sample = monitor.observe(args.state, exercise.plan, exercise.pin, exercise.sample, exercise.sample_pin)
        return dict(entry, sample=sample, at=sample["observed_at"])
    if args.action == "recovery":
        require(args.owner == exercise.plan["recovery_owner"] and re.fullmatch(store.HEX, args.sha256))
        try:
            entry["recovery"] = rehearse(exercise, args)
        except FAILURES:
            # Retain failed drills, including an unavailable or stale archive.
            entry["recovery"] = dict(status="CHECK_FAILED", archive_sha256=args.sha256,
                                     sample_sha256=exercise.sample_pin, audit_head=exercise.sample["audit_head"])
    else:
        entry.update(incident=args.incident, reference=args.reference)
    return dict(entry, owner=args.owner, at=int(time.time()))


def execute(args):
    exercise = Exercise(monitor.pinned(args.plan, args.plan_sha256), args.plan_sha256)
    root = args.journal.absolute()
    require(root.resolve(strict=True) == root)
    store.private(root, directory=True)
    store.private(root.parent, directory=True)
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        count = size = 0
        with os.scandir(fd) as files:
            for _ in files:
                count += 1
                require(count <= ENTRY_LIMIT)
        for i in range(count):
            path = root / f"{i+1:04d}.json"
            store.private(path)
            with path.open("rb") as stream:
                raw = stream.read(RECORD_LIMIT+1)
            size += len(raw)
            require(len(raw) <= RECORD_LIMIT and size <= JOURNAL_LIMIT)
            entry = decode(raw)
            require(raw == encode(entry))
            exercise.apply(entry)
        if args.action == "start":
            require(count == 0)
        elif args.action == "inspect-next":
            # A lost reply may leave exactly one unretained entry. Surface
            # its contents without allowing that suffix to authorize writes.
            require(count and entry["previous"] == args.head)
            return dict(exercise.report(int(time.time())), status="RECONCILE", unconfirmed=entry)
        else:
            require(count and exercise.head == args.head)
        if args.action == "report":
            return exercise.report(int(time.time()))
        require(max(exercise.at, exercise.plan["valid_from"]) <= int(time.time()) < exercise.plan["valid_until"])
        require(count < ENTRY_LIMIT)
        entry = record(exercise, args)
        exercise.apply(entry)
        report = exercise.report(int(time.time()))
        raw = encode(entry)
        require(len(raw) <= RECORD_LIMIT and size + len(raw) <= JOURNAL_LIMIT)
        # Stage outside the journal so an interrupted write never becomes
        # a partial record. All writers share the journal directory lock.
        with tempfile.TemporaryDirectory(dir=root.parent) as temp:
            pending = Path(temp) / "event"
            with pending.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            target = root / f"{count+1:04d}.json"
            require(not os.path.lexists(target))
            os.rename(pending, target)
            os.fsync(fd)
        return report
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--journal", type=Path, required=True)
    modes = parser.add_subparsers(dest="action", required=True)
    for action in ("start", "poll", "acknowledge", "close", "recovery", "report", "inspect-next"):
        mode = modes.add_parser(action)
        if action == "start":
            for name in OBJECTIVES:
                mode.add_argument("--" + name + "-seconds", type=int, required=True)
        else:
            mode.add_argument("--head", required=True)
        if action in ("start", "poll"):
            mode.add_argument("--state", type=Path, required=True)
        if action in ("acknowledge", "close", "recovery"):
            mode.add_argument("--owner", required=True)
        if action in ("acknowledge", "close"):
            mode.add_argument("--incident", required=True)
            mode.add_argument("--reference", required=True)
        if action == "recovery":
            mode.add_argument("--closed", action="store_true", required=True)
            mode.add_argument("--archive", type=Path, required=True)
            mode.add_argument("--sha256", required=True)
            mode.add_argument("--require-client", action="append", default=[])
            for pin in ("handoff-plan", "retirement-receipt", "authority-receipt"):
                mode.add_argument("--" + pin + "-sha256")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        report = execute(args)
        sys.stdout.buffer.write(encode(report) + b"\n")
        return 0 if report["status"] == "EXERCISED" else 10
    except FAILURES:
        print("Cannot verify the exercise, owner action, journal or recovery cut.", file=sys.stderr)
        return 20


if __name__ == "__main__":
    sys.exit(main())
