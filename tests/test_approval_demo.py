"""Observe the installed local approval workflow after its authority connection has closed."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
import unittest

from test_public_record_trace import BIN_DIR, run_process


def sha(raw):
    return hashlib.sha256(raw).digest()


class ApprovalDemoTest(unittest.TestCase):
    def test_decisions_one_effect_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "approval"
            cli = run_process("syneqis-cli", "approval-demo", "--out", output)
            self.assertEqual(cli.returncode, 0, cli.stderr)
            report = json.loads(cli.stdout)
            self.assertEqual(report["mode"], "LOCAL_APPROVAL_DEMO")
            self.assertEqual(report["database"], "authority.sqlite3")
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            path = output / report["database"]
            with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
                db.row_factory = sqlite3.Row
                expected = {
                    "written": {"request": "APPROVAL_REQUESTED", "self_approval": "APPROVER_NOT_INDEPENDENT",
                                "premature_consumption": "APPROVAL_REQUIRED", "substituted_action": "ACTION_NOT_PROPOSED",
                                "wrong_workspace": "SCOPE_MISMATCH", "approve": "APPROVED",
                                "consume": "LOCAL_RECORD_WRITTEN", "retry": "ALREADY_RECORDED"},
                    "denied": {"request": "APPROVAL_REQUESTED", "deny": "DENIED", "consume": "APPROVAL_DENIED"},
                    "revoked": {"request": "APPROVAL_REQUESTED", "approve": "APPROVED",
                                "revoke": "APPROVAL_REVOKED", "consume": "APPROVAL_REVOKED"},
                    "wrong_workspace": {"request": "APPROVAL_REQUESTED", "approve": "APPROVED", "consume": "SCOPE_MISMATCH"},
                    "withheld": {"request": "APPROVAL_REQUESTED", "approve": "APPROVED", "consume": "STALE_VERDICT_BASIS"},
                }
                self.assertEqual(set(report["scenarios"]), set(expected))
                for scenario, labels in expected.items():
                    self.check_scenario(db, report["scenarios"][scenario], scenario, labels)
                cases = report["scenarios"]["written"]["cases"]
                rows = db.execute("SELECT * FROM record_effects").fetchall()
                self.assertEqual(len(rows), 1)
                effect = rows[0]
                self.assertEqual(effect["payload"], b"Append a synthetic review receipt.")
                self.assertEqual(effect["payload_digest"], sha(effect["payload"]))
                self.assertEqual(effect["position"], cases["consume"]["authority_position"])
                self.assertEqual(effect["payload_digest"].hex(), cases["consume"]["effect_digest"])
                self.assertEqual(effect["request_digest"].hex(), cases["request"]["request_digest"])
                for key in ("sequence", "entry_digest", "request_digest", "effect_digest"):
                    self.assertEqual(cases["retry"][key], cases["consume"][key])
                wrong = report["scenarios"]["wrong_workspace"]["cases"]
                wrong_request = bytes.fromhex(wrong["request"]["request_digest"])
                self.assertNotEqual(wrong_request, effect["request_digest"])
                attempts = db.execute("SELECT position,reason FROM record_attempts WHERE request_digest=? AND command='CONSUME'",
                                      (wrong_request,)).fetchall()
                self.assertEqual([tuple(r) for r in attempts], [(wrong["consume"]["authority_position"], "SCOPE_MISMATCH")])
                self.assertEqual(db.execute("SELECT count(*) FROM record_effects WHERE request_digest=?", (wrong_request,)).fetchone()[0], 0)
                self.check_history(db, report["history"])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM authority_revocations").fetchone()[0], 6)
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            original = path.read_bytes()
            repeat = run_process("syneqis-cli", "approval-demo", "--out", output)
            self.assertEqual((repeat.returncode, repeat.stderr.strip()), (20, b"CONFLICT"))
            self.assertEqual(path.read_bytes(), original)

    def check_scenario(self, db, report, name, labels):
        self.assertEqual(report["proposal_id"], name)
        req = db.execute("SELECT * FROM record_requests WHERE proposal_id=?", (name,)).fetchone()
        self.assertEqual(sha(req["envelope"]), req["request_digest"])
        self.assertEqual(sha(req["action"]).hex(), report["action_digest"])
        link = db.execute(
            """SELECT p.content,p.submission_digest,v.digest,v.verdict,d.decision,d.actor
               FROM decision_proposals p JOIN adjudication_verdicts v ON v.proposal_id=p.proposal_id
               JOIN record_decisions d ON d.request_digest=? WHERE p.proposal_id=?""",
            (req["request_digest"], name),
        ).fetchone()
        self.assertEqual(tuple(link), (req["action"], req["proposal_digest"], req["verdict_digest"],
                                      "REQUIRE_HUMAN_APPROVAL", "DENIED" if name == "denied" else "APPROVED", "human"))
        self.assertEqual(report["proposal_digest"], req["proposal_digest"].hex())
        self.assertEqual(report["verdict_digest"], req["verdict_digest"].hex())
        attempts = db.execute(
            """SELECT t.*,a.actor,a.permission,a.workspace FROM record_attempts t
               JOIN authority_evaluations a ON a.position=t.position WHERE t.proposal_id=? ORDER BY t.position""",
            (name,),
        ).fetchall()
        self.assertEqual(len(attempts), len(labels))
        self.assertEqual(set(report["cases"]), set(labels))
        actions = {"REQUEST": ("producer", "approval.request_local_record"),
                   "APPROVE": ("human", "approval.decide_exact_artifact"), "DENY": ("human", "approval.decide_exact_artifact"),
                   "REVOKE": ("human", "approval.revoke_local_record"), "CONSUME": ("producer", "approval.consume_local_record")}
        for (label, reason), row in zip(labels.items(), attempts):
            with self.subTest(scenario=name, label=label):
                case = report["cases"][label]
                self.assertEqual((case["reason"], row["reason"]), (reason, reason))
                self.assertEqual(case["authority_position"], row["position"])
                self.assertEqual(case["sequence"], row["entry_seq"])
                actor, permission = actions[row["command"]]
                self.assertEqual(row["actor"], "producer" if label == "self_approval" else actor)
                self.assertEqual(row["permission"], permission)
                self.assertEqual(row["workspace"], "another-lab" if reason == "SCOPE_MISMATCH" else "council-lab")
                self.assertEqual(row["presented_digest"], row["action_digest"])
                if label == "substituted_action":
                    self.assertNotEqual(row["action_digest"], req["action_digest"])
                else:
                    self.assertEqual(row["action_digest"], req["action_digest"])
                if case["sequence"] is None:
                    self.assertIsNone(case["entry_digest"])
                    self.assertIsNone(case["effect_digest"])
                else:
                    ledger = db.execute("SELECT digest,request_digest FROM record_ledger WHERE seq=?", (case["sequence"],)).fetchone()
                    self.assertEqual(ledger["digest"].hex(), case["entry_digest"])
                    self.assertEqual(ledger["request_digest"], req["request_digest"])

    def check_history(self, db, read):
        ledger = db.execute("SELECT * FROM record_ledger ORDER BY seq").fetchall()
        self.assertEqual(len(ledger), 12)
        predecessor = sha(b"syneqis-synthetic-decision-ledger/v1/genesis")
        for seq, entry in enumerate(ledger, 1):
            self.assertEqual(entry["seq"], seq)
            self.assertEqual(entry["predecessor"], predecessor)
            self.assertEqual(entry["digest"], sha(entry["envelope"]))
            envelope = json.loads(entry["envelope"])
            self.assertEqual(envelope["predecessor"], predecessor.hex())
            self.assertEqual(envelope["request_sha256"], entry["request_digest"].hex())
            self.assertEqual((envelope["seq"], envelope["authority_position"], envelope["event"]),
                             (seq, entry["position"], entry["event"]))
            predecessor = entry["digest"]
        self.assertEqual(read["reason"], "VERIFIED")
        self.assertEqual(read["sequence"], len(ledger))
        self.assertEqual(read["tip"], predecessor.hex())
        self.assertEqual(read["entry"], json.loads(ledger[-1]["envelope"]))
        rows = db.execute(
            """SELECT r.*,a.actor,a.permission FROM record_reads r
               JOIN authority_evaluations a ON a.position=r.position ORDER BY r.position"""
        ).fetchall()
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual((row["expected_seq"],row["actor"],row["permission"]),
                             (len(ledger), "observer", "decision.verify_integrity"))
        self.assertEqual(rows[0]["reason"], read["reason"])
        self.assertEqual(rows[0]["position"], read["authority_position"])
        self.assertEqual(rows[0]["expected_tip"], predecessor)
        self.assertEqual(rows[1]["position"], read["wrong_tip_position"])
        self.assertEqual(rows[1]["reason"], read["wrong_tip_reason"])
        self.assertEqual(rows[1]["reason"], "HISTORY_PIN_MISMATCH")
        self.assertNotEqual(rows[1]["expected_tip"], predecessor)

    def test_help_describes_local_action_without_creating_a_store(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reply = subprocess.run([BIN_DIR / "syneqis-cli", "approval-demo", "--help"], cwd=root, capture_output=True, timeout=30)
            self.assertEqual(reply.returncode, 0, reply.stderr)
            help_text = json.loads(reply.stdout)
            self.assertEqual(help_text["action"], "APPEND_SYNTHETIC_RECORD")
            self.assertIn("--evidence FILE --evidence-sha256 HEX", help_text["usage"])
            self.assertEqual(list(root.iterdir()), [])

    def test_external_receipt_pin_before_store_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt = root / "receipt.json"
            receipt.write_bytes(b'{"sample":"synthetic local math receipt"}\n')
            pin = sha(receipt.read_bytes()).hex()
            location = root / "verified"
            refused = run_process("syneqis-cli", "approval-demo", "--out", location, "--evidence", receipt,
                                  "--evidence-sha256", "0" * 64)
            self.assertEqual((refused.returncode, refused.stderr.strip()), (20, b"CONFLICT"))
            self.assertFalse(location.exists())
            ok = run_process("syneqis-cli", "approval-demo", "--out", location,
                             "--evidence", receipt, "--evidence-sha256", pin)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            report = json.loads(ok.stdout)
            self.assertEqual(report["evidence_digest"], pin)
            database = location / report["database"]
            with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
                rows = db.execute(
                    """SELECT e.payload,r.action FROM record_effects f
                       JOIN record_requests r USING(request_digest)
                       JOIN decision_citations c USING(proposal_id)
                       JOIN decision_evidence e USING(reference) WHERE c.payload_digest=?""",
                    (bytes.fromhex(pin),),
                ).fetchall()
                self.assertEqual(rows, [(receipt.read_bytes(), b"Append a synthetic review receipt.")])


if __name__ == "__main__":
    unittest.main()
