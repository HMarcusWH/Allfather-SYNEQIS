"""Read one committed Track A cut and disclose a narrow event stream."""
from collections import OrderedDict
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading


HERE = Path(__file__).resolve().parent
TRACK = HERE.parent / ("native_evidence" if HERE.name == "api" else "track-a")
# Resolve only our sibling module, regardless of the invoking program's import path.
_spec = importlib.util.spec_from_file_location("exchange_recipient", TRACK / "recipient.py")
recipient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(recipient)

MAX_VERSIONS = 2048
MAX_EVENTS = 4096
MAX_BYTES = 64 * 1024 * 1024
_verified = OrderedDict()
_lock = threading.Lock()


def _require(ok):
    if not ok:
        raise ValueError("Invalid exchange source")


def _bounded(path, limit):
    _require(path.is_file() and not path.is_symlink())
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    _require(0 < len(data) <= limit)
    return data


def _dependencies(checker, profile_sha256):
    """The API launcher pins the installation manifest independently."""
    install = checker.parent.parent
    _require(checker == install / "bin/syneqis-track-a-check")
    files = json.loads(_bounded(install / "install-manifest.json", 1 << 20))["files"]

    def checked(name, limit):
        raw = _bounded(install / name, limit)
        pin = hashlib.sha256(raw).hexdigest()
        _require(pin == files[name]["sha256"])
        return raw, pin

    _, checker_pin = checked("bin/syneqis-track-a-check", 1 << 20)
    _, verifier_pin = checked("bin/syneqis-verifier", 32 << 20)
    checked("share/syneqis/track-a/recipient.py", 1 << 20)
    _, loader_pin = checked("share/syneqis/track-a/profiles.py", 1 << 20)
    profile, _ = checked("share/syneqis/track-a/profile.json", 32768)
    _require(recipient.digest(json.loads(profile)) == profile_sha256)
    return checker_pin, verifier_pin, profile_sha256, loader_pin


def _snapshot(inbox):
    """Release the read transaction before starting any checker processes."""
    _require(inbox.is_file() and not inbox.is_symlink())
    with recipient.connection(inbox, False) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 << 20)
        _require(set(db.execute("SELECT name FROM sqlite_schema WHERE type='table'")) == recipient.HISTORY_TABLES)
        _require(db.execute("PRAGMA page_count").fetchone()[0] *
                 db.execute("PRAGMA page_size").fetchone()[0] <= 2 * MAX_BYTES)
        versions, size = db.execute(
            "SELECT count(*), coalesce(sum(length(content)+length(ack)),0) FROM versions").fetchone()
        _require(0 < versions <= MAX_VERSIONS)
        reviews, review_bytes = db.execute(
            "SELECT count(*), coalesce(sum(length(event)),0) FROM reviews").fetchone()
        events, event_bytes = db.execute(
            "SELECT count(*), coalesce(sum(length(event)),0) FROM timeline").fetchone()
        _require(versions + reviews <= events <= MAX_EVENTS and size + review_bytes + event_bytes <= MAX_BYTES)
        rows, position, _ = recipient._snapshot(db)
        # Position zero is a migrated baseline whose internal ordering is unknown.
        _require(len(rows) == versions and position == events
                 and all(row["attempts"] == 0 for row in rows.values()))
        return rows


def _verify(row, checker, dependencies):
    # _snapshot has revalidated every intent digest from its canonical bytes,
    # including packet, anchors, receipt and predecessor. Cache only digests.
    key = (*dependencies, row["intent"])
    with _lock:
        if key in _verified:
            _verified.move_to_end(key)
            return
    checker_pin, _, profile_pin, _ = dependencies
    item = row["content"]
    receipt = item["receipt"]
    _require(receipt["checker"] == checker_pin and
             receipt["integrity"] == "VERIFIED" and receipt["intake"] in ("RECEIVED", "PENDING")
             and receipt["partner_assessment"] == "NOT_ASSESSED" and receipt["authority_granted"] is False)
    with tempfile.TemporaryDirectory() as work:
        packet, anchors = Path(work) / "packet", Path(work) / "anchors"
        packet.write_bytes(recipient.encode(item["packet"]))
        anchors.write_bytes(recipient.encode(item["anchors"]))
        result = subprocess.run([sys.executable, "-IB", checker, "--packet", packet,
                                 "--anchors", anchors, "--anchor-sha256", receipt["anchors"],
                                 "--profile-sha256", profile_pin], capture_output=True, timeout=35)
    _require(result.returncode == (10 if receipt["intake"] == "PENDING" else 0)
             and result.stdout == recipient.encode(receipt) + b"\n")
    with _lock:
        _verified[key] = None
        if len(_verified) > MAX_VERSIONS:
            _verified.popitem(last=False)


def _events(row):
    receipt = row["content"]["receipt"]
    tests = receipt["controls"]
    binding = tests["B006"]["binding"]
    scope = binding["scope"]
    _require(set(tests) == set(recipient.CONTROL_LABELS)
             and all(c["binding"]["scope"] == scope for c in tests.values())
             and scope["audience"] == row["ack"]["audience"])
    observation = receipt["observation"]
    reason = observation["reason"]
    if reason not in ("EXECUTION_ADMITTED", "EXECUTION_GRANT_NOT_FOUND", "EXECUTION_GRANT_REVOKED"):
        reason = "UNMAPPED_REASON"
    _require(observation["outcome"] in ("ACCEPTED", "REFUSED", "FAILED", "UNKNOWN"))
    base = dict(schema="allfather.evidence.v1", revision=row["ack"]["revision"],
                catalogue=binding["edition"], source_receipt_sha256=row["ack"]["receipt"],
                intake=receipt["intake"], retention=receipt["retention"],
                partner_assessment="NOT_ASSESSED", authority_granted=False,
                observed=dict(calls=observation["calls"], outcome=observation["outcome"], reason=reason),
                controls={k: dict(test=c["binding"]["test"], behavior=c["behavior"],
                                  sufficiency=c["sufficiency"], gaps=c["gaps"])
                          for k, c in tests.items()})
    reviews, decisions = [], []
    for event in row["timeline"]:
        source = event["source"]
        if source == "review":
            reviews.append(event["record"])
        elif source == "reliance":
            decisions.append(event["record"])
        # A later challenge or correction may not rewrite an earlier projection.
        evidence = dict(base, change=source.upper(),
                        review=reviews[-1]["action"] if reviews else "OPEN",
                        reliance=recipient._reliance(False, reviews, decisions))
        yield event["position"], dict(workspace=scope["workspace"], tenant=scope["tenant"],
                                      audience=scope["audience"], source_id=receipt["id"],
                                      commitment=event["commitment"], evidence=evidence)


def read_events(inbox: Path, checker: Path, profile_sha256: str) -> list[dict]:
    """Return all projected events in committed order, or reject the entire cut."""
    try:
        dependencies = _dependencies(Path(checker), profile_sha256)
        rows = _snapshot(Path(inbox))
        events = []
        for row in rows.values():
            _verify(row, checker, dependencies)
            events.extend(_events(row))
        return [event for _, event in sorted(events, key=lambda pair: pair[0])]
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError, IndexError,
            RecursionError, OverflowError, subprocess.SubprocessError) as error:
        raise ValueError("Cannot project the verified Track A history") from error
