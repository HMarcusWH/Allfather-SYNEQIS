"""Public synthetic N10 exchange regression cases. No supplier or private inputs."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("SYNEQIS_BIN_DIR", ROOT / "target/x86_64-unknown-linux-gnu/release")).resolve()
CLI = BIN / "syneqis-cli"
VERIFIER = BIN / "syneqis-verifier"
sys.path.insert(0, str(ROOT / "product/exchange/recurring"))
sys.path.insert(0, str(ROOT / "tools"))
import exchange
import check_n10_intake as fixture

FULL, LIMITED = fixture.AUDIENCES


def pin(audience=FULL, trusted=True):
    document = fixture.expected_receipt(audience, fixture.trust(audience) if trusted else None)
    return fixture.sha(fixture.canon(document))


class Exchange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        pub = cls.root / "published"
        fixture.execute([CLI, "release-demo", "--out", pub], 0)
        cls.sets = fixture.prepare_profiles(pub / "release", cls.root / "inputs")
        cls.trusts = {}
        for audience in fixture.AUDIENCES:
            path = cls.root / (audience + "-trust")
            cls.trusts[audience] = (path, fixture.write_new(path, fixture.trust(audience)))

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.db = self.work / "receipt.db"

    def call(self, *args, audience=FULL, code=0):
        argv = ["exchange", "--install", str(BIN.parent), "--manifest-sha256", "a" * 64,
                "--version", "1", "--db", str(self.db), "--audience", audience, *map(str, args)]
        with patch.object(sys, "argv", argv):
            actual, result = exchange.handle(exchange.parse_args(), CLI, VERIFIER)
        self.assertEqual(actual, code, result)
        return result

    def receive(self, audience=FULL, trusted=True, code=0):
        group, policy = self.sets[audience]
        trust, trust_pin = self.trusts[audience]
        args = ["--trust", trust, "--trust-sha256", trust_pin] if trusted else []
        return self.call("receive", "--bundle", group / "bundle", "--expected", group / "expected.json",
                         "--policy", policy, "--disclosure", group / "disclosure.json", "--as-of", fixture.CLOCK,
                         "--receipt-sha256", pin(audience, trusted), *args, audience=audience, code=code)

    def ack(self, name):
        doc = {"schema_version": "1.0", "ack_id": name, "intake_key": fixture.intent_id(FULL),
               "bundle_digest": fixture.digest(fixture.PINS[FULL][0]), "receipt_digest": fixture.digest(pin()),
               "native_record_id": "local-synthetic-" + fixture.intent_id(FULL),
               "state": "ACKNOWLEDGED", "observed_time": "2030-01-02T09:32:00.000Z"}
        path = self.work / (name + ".json")
        return ["acknowledge", "--ack", path, "--ack-sha256", fixture.write_new(path, doc)]

    def test_terminal_failures_are_distinct_from_unknown_outcomes(self):
        args = self.ack("one")
        for code, stdout, stderr in ((-15, b"", b""), (99, b"", b""), (0, b"{", b""),
                                     (0, b"{}", b""), (20, b"", b""), (20, b"", b"CONFL")):
            with self.subTest(code=code, stdout=stdout, stderr=stderr), patch.object(
                    exchange, "run", return_value=subprocess.CompletedProcess([], code, stdout, stderr)):
                self.assertEqual(self.call(*args, code=30)["state"], "RECONCILE_REQUIRED")
        with patch.object(exchange, "run", side_effect=subprocess.TimeoutExpired("ack", 60)):
            self.assertEqual(self.call(*args, code=30)["state"], "RECONCILE_REQUIRED")
        self.assertEqual(self.call(*args, code=20)["state"], "EXCHANGE_REFUSED")
        self.assertFalse(self.db.exists())

    def test_commit_then_lost_reply_for_both_writes(self):
        run = exchange.run

        def lose_after_commit(program, *args):
            result = run(program, *args)
            if program == CLI:
                self.assertEqual(result.returncode, 0)
                return subprocess.CompletedProcess(args, -15, b"", b"")
            return result

        with patch.object(exchange, "run", side_effect=lose_after_commit):
            intake = self.receive(code=30)
        self.assertEqual(intake["state"], "RECONCILE_REQUIRED")
        self.assertEqual(self.call("reconcile", "--receipt-sha256", pin())["handoff"]["intake_state"], "RECEIVED")
        self.assertEqual(self.receive()["operation_sha256"], intake["operation_sha256"])
        args = self.ack("distinct")
        self.assertEqual(self.call("reconcile", "--ack-sha256", args[-1], code=30)["state"], "RECONCILE_REQUIRED")
        with patch.object(exchange, "run", side_effect=lose_after_commit):
            lost = self.call(*args, code=30)
        self.assertEqual(lost["state"], "RECONCILE_REQUIRED")
        persisted = self.db.with_name(self.db.name + ".exchange") / f"operation-{lost['operation_sha256']}.json"
        self.assertEqual(json.loads(persisted.read_bytes()), lost["operation"])
        self.assertEqual(self.call(*args)["operation_sha256"], lost["operation_sha256"])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM acknowledgements").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM intake_intents").fetchone(), (1,))

    def test_committed_acknowledgement_is_distinguishable_with_writer_open(self):
        for name in ("red", "blue"):
            self.db = self.work / (name + ".sqlite")
            self.receive()
            args = self.ack(name)
            self.call(*args)
            with closing(sqlite3.connect(self.db, isolation_level=None)) as db:
                db.execute("BEGIN IMMEDIATE")
                result = self.call("reconcile", "--ack-sha256", args[-1])["handoff"]
                db.rollback()
            self.assertEqual(result["ack_id"], name)
            self.assertEqual(result["ack_digest"], fixture.digest(args[-1]))
            self.assertEqual(result["ack_observed_time"], "2030-01-02T09:32:00.000Z")
            self.assertEqual(result["scope"], "SYNTHETIC_LOCAL_ONLY")
            self.assertEqual(self.call("reconcile", "--ack-sha256", "0" * 64, code=20)["state"],
                             "ACKNOWLEDGEMENT_PIN_MISMATCH")
            self.assertEqual(self.call("reconcile")["handoff"], result)

    def test_read_only_reconciliation_never_initializes_an_inbox(self):
        self.assertEqual(self.call("reconcile", code=20)["state"], "EXCHANGE_REFUSED")
        self.assertFalse(self.db.exists())
        self.db.touch()
        self.assertEqual(self.call("reconcile", code=30)["state"], "RECONCILE_REQUIRED")
        self.assertEqual(self.db.read_bytes(), b"")
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("CREATE TABLE unrelated(a INTEGER)")
        original = self.db.read_bytes()
        self.assertEqual(self.call("reconcile", code=30)["state"], "RECONCILE_REQUIRED")
        self.assertEqual(self.db.read_bytes(), original)

    def test_late_trust_is_reviewable_and_preserves_pending_history(self):
        first = self.receive(trusted=False)
        self.assertEqual(first["verification"]["exit"], 10)
        self.assertEqual(first["intake"]["state"], "PENDING")
        for _ in range(2):
            self.assertEqual(self.receive(code=10)["intake"]["result"], "CONFLICT")
        original = pin(trusted=False)
        status = self.call("reconcile")["handoff"]
        self.assertEqual(status["receipt_digest"], fixture.digest(original))
        self.assertEqual(status["conflict_count"], 1)
        self.assertEqual(status["conflicts"][0]["receipt_digest"], fixture.digest(pin()))
        self.assertEqual(status["intake_state"], "PENDING")
        args = ["reverify", "--original-sha256", original, "--successor-sha256", pin()]
        new = self.call(*args)
        self.assertEqual(new["state"], "REVERIFICATION_REVIEW_REQUIRED")
        self.assertEqual(new["proposal"]["predecessor_sha256"], original)
        self.assertEqual(new["proposal"]["checks"]["TRUST"], "VALID")
        self.assertEqual(new, self.call(*args))
        with self.assertRaises(exchange.ExchangeRefusal):
            self.call(*args[:-1], "0" * 64)
        self.assertEqual(self.call("reconcile")["handoff"], status)

    def test_scoped_receipt_custody_is_exact_and_fails_closed(self):
        report = self.receive(LIMITED)
        self.assertEqual(report["verification"]["exit"], 10)
        self.assertEqual(report["verification"]["checks"]["EXPECTED_COVERAGE"], "INCOMPLETE")
        self.assertEqual(report["intake"]["state"], "PENDING")
        args = ["recover-receipt", "--receipt-sha256", pin(LIMITED)]
        restored = self.call(*args, audience=LIMITED)
        self.assertEqual(restored["receipt"], fixture.expected_receipt(LIMITED, fixture.trust(LIMITED)))
        self.assertEqual(restored["receipt_file"], report["custody"]["file"])
        self.receive()
        self.assertEqual(self.call(*args, code=20)["state"], "RECEIPT_PIN_MISMATCH")
        receipt = self.db.with_name(self.db.name + ".exchange") / report["custody"]["file"]
        self.assertEqual(fixture.sha(receipt.read_bytes()), pin(LIMITED))
        receipt.write_bytes(b"broken")
        self.assertEqual(self.call(*args, audience=LIMITED, code=30)["state"], "RECEIPT_RECOVERY_REQUIRED")
        with self.assertRaises(exchange.ExchangeRefusal):
            self.receive(LIMITED)
        self.assertEqual(receipt.read_bytes(), b"broken")
        receipt.unlink()
        self.assertEqual(self.call(*args, audience=LIMITED, code=30)["state"], "RECEIPT_RECOVERY_REQUIRED")
        self.assertEqual(self.receive(LIMITED)["intake"]["result"], "EXISTING")
        self.assertEqual(self.call(*args, audience=LIMITED), restored)


if __name__ == "__main__":
    unittest.main()
