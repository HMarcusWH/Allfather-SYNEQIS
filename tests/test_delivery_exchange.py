"""Public synthetic N10 exchange regression cases. No supplier or private inputs."""
from contextlib import closing
import io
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
# Track A also has a top-level governance module in this test process.
# Resolve the workbench by its full name regardless of discovery order.
sys.path.insert(0, str(ROOT))
from apps.workbench import governance as bench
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

    def governance(self):
        history, authority = self.work / "history.sqlite", self.work / "authority.sqlite"
        policy = ROOT / "product/evidence_governance/tests/fixtures/authority.json"
        fixture.execute([CLI, "authority-local", "install-policy", "--db", authority, "--policy", policy,
                         "--policy-sha256", fixture.sha(policy.read_bytes()), "--expected-generation", "new"], 0)
        self.tokens = {}
        for actor in ("submitter", "reviewer", "limited-reviewer"):
            path = self.work / actor
            fixture.execute([CLI, "authority-local", "issue-session", "--db", authority,
                             "--operator", actor, "--ttl-seconds", "300", "--credential-out", path], 0)
            self.tokens[actor] = path.read_text().strip()
        self.stores = [history, authority, self.db]
        self.common = ["--case-id", "case-one", "--history", history, "--authority", authority,
                       "--reason", "Verify scoped synthetic intake"]

    def governed(self, actor, verb, *args, code=0):
        with patch.object(sys, "stdin", io.StringIO(self.tokens[actor])):
            report = self.call(verb, *self.common, *args, code=code)
        self.assertNotIn(self.tokens[actor], json.dumps(report))
        return report

    def test_authorized_late_trust_resolution_preserves_original_and_separation(self):
        self.governance()
        initial = self.receive(trusted=False)
        old = pin(trusted=False)
        self.receive(code=10)
        before = self.call("reconcile")["handoff"]
        proposal = self.call("reverify", "--original-sha256", old, "--successor-sha256", pin())
        registration = ["register", "--receipt-sha256", old, "--expires-at", "2099-01-01T00:00:00.000Z"]
        self.governed("limited-reviewer", *registration, code=20)
        event = self.governed("submitter", *registration)
        self.assertTrue(self.governed("submitter", *registration)["replay"])
        base = ["resolve", "--receipt-sha256", old, "--proposal-sha256", proposal["proposal_sha256"],
                "--predecessor", str(event["event_position"]), "--decision"]
        accept = [*base, "ACCEPT_TRUST"]
        self.governed("submitter", *accept, code=20)
        self.governed("limited-reviewer", *accept, code=20)
        approved = self.governed("reviewer", *accept)
        self.assertEqual(approved["actor"], "reviewer")
        self.assertEqual(approved["recorded_disposition"], "REVIEW_REQUIRED")
        self.assertFalse(approved["authority_granted"])
        self.assertTrue(self.governed("reviewer", *accept)["replay"])
        self.governed("reviewer", *base, "REJECT_TRUST", code=20)
        self.assertEqual(self.call("reconcile")["handoff"], before)
        self.assertEqual(self.call("recover-receipt", "--receipt-sha256", old)["receipt_file"],
                         initial["custody"]["file"])

        view, ui = self.workbench()
        current, _ = ui.case(view, 0)
        facts = ui.delivery(view, current["head"], current["expired"])
        self.assertEqual((facts["Verifier exit"], facts["Intake"], facts["Review"]),
                         ("10", "PENDING", "REVIEW_REQUIRED"))
        self.assertEqual(facts["Next local step"], "REQUEST_CORRECTION")

    def workbench(self, reliance_token=None):
        data = {"history": str(self.stores[0]), "authority": str(self.stores[1]), "inbox": str(self.db),
                "source-system": "fixture-source", "tenant": "tenant-a", "workspace": "lab-b",
                "audience": FULL, "case-id": "case-one"}
        raw = dict(id="case", title="Example", model="governance", arguments=data)
        return (bench.GovernanceView.load("case", "Example", raw, self.work),
                bench.Governance(BIN / "syneqis-evidence-governance", self.tokens["reviewer"],
                                 reliance_token, "2030-01-02T09:37:00.000Z"))

    @unittest.skipUnless(os.environ.get("SYNEQIS_INSTALL"), "needs the staged Rust fixture libraries")
    def test_native_reliance_requires_separate_session_and_never_activates(self):
        from check_n10_versioned_recipient import policy_for
        self.governance()
        self.receive()
        self.call(*self.ack("delivery"))
        self.governed("submitter", "register", "--receipt-sha256", pin(),
                      "--expires-at", "2099-01-01T00:00:00.000Z")
        profile = policy_for()
        profile["role_permissions"].append({"role_id": "full-role",
                                            "permission_key": "recipient.reliance.inspect.full"})
        policy = self.work / "n10.json"
        fixture.write_new(policy, profile)
        provision = self.work / "provision"
        lib = Path(os.environ["SYNEQIS_INSTALL"]) / "lib"
        subprocess.run(["rustc", "--edition", "2021", ROOT / "apps/workbench/governance_test_session.rs",
                        "-L", f"dependency={lib}", "--extern", f"syneqis_identity={lib / 'libsyneqis_identity.rlib'}",
                        "--extern", f"syneqis_kernel={lib / 'libsyneqis_kernel.rlib'}", "-o", provision],
                       check=True, timeout=90)
        token = subprocess.check_output([provision, "--n10", self.db, policy], text=True, timeout=60).strip()
        for credential, state in ((None, "NOT_INSPECTED"), ("0"*64, "NOT_INSPECTED"), (token, "UNKNOWN")):
            view, ui = self.workbench(credential)
            current, _ = ui.case(view, 0)
            facts = ui.delivery(view, current["head"], current["expired"])
            self.assertEqual(facts["Local acknowledgement"], "ACKNOWLEDGED")
            self.assertEqual(facts["Local reliance"], state)
            self.assertEqual(facts["Next local step"], "REVIEW_EVIDENCE")
            self.assertEqual(facts["Verifier exit"], "0")
        with closing(sqlite3.connect(str(self.db) + ".n10-review.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recipient_reliance_events").fetchone(), (0,))

    def test_changed_proposal_cannot_be_reviewed_and_rejection_records_gap(self):
        self.governance()
        self.receive(trusted=False)
        self.receive(code=10)
        old = pin(trusted=False)
        proposed = self.call("reverify", "--original-sha256", old, "--successor-sha256", pin())
        registration = self.governed("submitter", "register", "--receipt-sha256", old,
                                     "--expires-at", "2099-01-01T00:00:00.000Z")
        digest = proposed["proposal_sha256"]
        args = ["reviewer", "resolve", "--receipt-sha256", old, "--proposal-sha256", digest,
                "--predecessor", registration["event_position"], "--decision", "REJECT_TRUST"]
        record = self.db.with_name(self.db.name + ".exchange") / f"reverification-{digest}.json"
        before = record.read_bytes()
        record.write_bytes(before + b" ")
        with self.assertRaises(exchange.ExchangeRefusal):
            self.governed(*args)
        record.write_bytes(before)
        self.assertEqual(self.governed(*args)["recorded_disposition"], "GAP")
        view, ui = self.workbench()
        current, _ = ui.case(view, 0)
        self.assertEqual(ui.delivery(view, current["head"], current["expired"])["Next local step"], "RESOLVE_GAP")

    def test_queue_holds_challenges_expiry_and_stale_reliance(self):
        head = {"state": "REVIEWED", "disposition": "SUPPORTED_SCOPED",
                "evidence": {"intake_state": "RECEIVED", "evidence_status": "VALID"}}
        for state, expired, reliance, expected in (
                ("CHALLENGED", False, "CURRENT_SCOPED", "HOLD_EVIDENCE"),
                ("REVIEWED", True, "CURRENT_SCOPED", "HOLD_EVIDENCE"),
                ("REVIEWED", False, "STALE", "HOLD_RELIANCE"),
                ("REVIEWED", False, "WITHDRAWN", "HOLD_RELIANCE"),
                ("REVIEWED", False, "UNKNOWN", "INSPECT_RELIANCE"),
                ("REVIEWED", False, "CURRENT_SCOPED", "MONITOR_LOCAL_REVIEW")):
            self.assertEqual(bench.next_review_step(dict(head, state=state), expired, 0,
                                                    "ACKNOWLEDGED", reliance), expected)

    def test_registration_recovers_only_admitted_receipt(self):
        self.governance()
        result = self.receive()
        args = ["register", "--expires-at", "2099-01-01T00:00:00.000Z", "--receipt-sha256"]
        self.governed("submitter", *args, "0"*64, code=20)
        receipt = self.db.with_name(self.db.name + ".exchange") / result["custody"]["file"]
        raw = receipt.read_bytes()
        receipt.unlink()
        self.assertEqual(self.governed("submitter", *args, pin(), code=30)["state"], "RECEIPT_RECOVERY_REQUIRED")
        self.assertFalse(self.stores[0].exists())
        self.receive()
        self.assertEqual(receipt.read_bytes(), raw)
        self.assertEqual(self.governed("submitter", *args, pin())["state"], "EVIDENCE_REGISTERED")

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
