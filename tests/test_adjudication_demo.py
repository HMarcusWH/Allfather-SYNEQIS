"""Reconcile the installed council demonstration with an independent SQLite reader."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

from test_public_record_trace import run_process


class AdjudicationDemoTest(unittest.TestCase):
    def test_two_frozen_councils_and_their_recovered_verdicts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "review"
            process = run_process("syneqis-cli", "adjudication-demo", "--out", output)
            self.assertEqual(process.returncode, 0, process.stderr)
            report = json.loads(process.stdout)
            self.assertEqual(report["mode"], "LOCAL_ADJUDICATION_DEMO")
            self.assertEqual(report["database"], "authority.sqlite3")
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            database = output / report["database"]
            with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
                db.row_factory = sqlite3.Row
                self.check_case(db, report["blocked"], "release-all", "BLOCK", "BLOCK", "NO_PROGRESSION",
                                "ARBITER_HMWH_RECOMMENDED_BLOCK")
                self.check_case(db, report["eligible"], "request-calibration", "PROCEED_TO_ARBITER",
                                "REQUIRE_HUMAN_APPROVAL", "M09_APPROVAL_REQUEST_CREATION",
                                "ARBITER_REQUIRES_HUMAN_APPROVAL")
                for table in ("adjudication_sessions", "adjudication_assessments",
                              "adjudication_results", "adjudication_verdicts"):
                    self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 2, table)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM authority_revocations").fetchone()[0], 4)
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            original = database.read_bytes()
            retry = run_process("syneqis-cli", "adjudication-demo", "--out", output)
            self.assertEqual((retry.returncode, retry.stdout, retry.stderr.strip()), (20, b"", b"CONFLICT"))
            self.assertEqual(database.read_bytes(), original)

    def test_exact_external_receipt_is_preserved_through_both_verdicts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Changing whitespace or a line ending changes the raw receipt commitment.
            payload = b'{"schema":"synthetic-math-test","result": [1, 2]}\r\n'
            pin = hashlib.sha256(payload).hexdigest()
            evidence = root / "receipt.json"
            evidence.write_bytes(payload)
            output = root / "review"
            process = run_process("syneqis-cli", "adjudication-demo",
                                  "--evidence-sha256", pin, "--out", output, "--evidence", evidence)
            self.assertEqual(process.returncode, 0, process.stderr)
            report = json.loads(process.stdout)
            self.assertEqual(report["evidence_sha256"], pin)
            database = output / report["database"]
            with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
                db.row_factory = sqlite3.Row
                receipts = db.execute("SELECT reference,payload,payload_digest FROM decision_evidence").fetchall()
                self.assertEqual(len(receipts), 1)
                self.assertEqual((receipts[0]["payload"], receipts[0]["payload_digest"].hex()), (payload, pin))
                self.assertEqual(json.loads(receipts[0]["reference"])["native_id"], "math-receipt")
                self.check_case(db, report["blocked"], "advance-receipt", "BLOCK", "BLOCK", "NO_PROGRESSION",
                                "ARBITER_HMWH_RECOMMENDED_BLOCK")
                self.check_case(db, report["eligible"], "review-receipt", "PROCEED_TO_ARBITER",
                                "REQUIRE_HUMAN_APPROVAL", "M09_APPROVAL_REQUEST_CREATION",
                                "ARBITER_REQUIRES_HUMAN_APPROVAL")
                for record, in db.execute("SELECT envelope FROM decision_proposals"):
                    citation, = json.loads(record)["citations"]
                    self.assertEqual(citation["payload_sha256"], pin)
                    self.assertEqual(citation["reference"], json.loads(receipts[0]["reference"]))

    def test_invalid_evidence_never_creates_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "input"
            output = root / "review"
            payload = b"receipt"
            pin = hashlib.sha256(payload).hexdigest()
            bad_inputs = [
                ("missing pin", payload, ["--evidence", evidence], b"BAD_ARGUMENTS"),
                ("missing file flag", payload, ["--evidence-sha256", pin], b"BAD_ARGUMENTS"),
                ("malformed pin", payload, ["--evidence", evidence, "--evidence-sha256", "abc"], b"SHAPE"),
                ("changed bytes", payload + b"!", ["--evidence", evidence, "--evidence-sha256", pin], b"CONFLICT"),
                ("empty evidence", b"", ["--evidence", evidence, "--evidence-sha256",
                                         hashlib.sha256(b"").hexdigest()], b"BAD_ARGUMENTS"),
                ("oversize evidence", b"x" * (1024 * 1024 + 1),
                 ["--evidence", evidence, "--evidence-sha256", pin], b"LIMIT"),
            ]
            for name, raw, args, diagnostic in bad_inputs:
                with self.subTest(name=name):
                    evidence.write_bytes(raw)
                    process = run_process("syneqis-cli", "adjudication-demo", "--out", output, *args)
                    self.assertNotEqual(process.returncode, 0)
                    self.assertEqual(process.stdout, b"")
                    self.assertEqual(process.stderr.strip(), diagnostic)
                    self.assertFalse(output.exists())

    def check_case(self, db, report, proposal_id, recommendation, verdict, next_stage, basis):
        self.assertEqual(report["proposal_id"], proposal_id)
        proposal = db.execute("SELECT * FROM decision_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
        self.assertEqual(proposal["actor"], "producer")
        proposal_pin = hashlib.sha256(proposal["envelope"]).digest()
        self.assertEqual(proposal["submission_digest"], proposal_pin)
        self.assertEqual(report["proposal_digest"], proposal_pin.hex())

        expected = {
            "opened": ("COUNCIL_OPENED", "chair", "hmwh.initiate_review"),
            "self_review": ("HMWH_SELF_REVIEW_MISREPRESENTED_AS_INDEPENDENT", "producer", "hmwh.assess"),
            "assessment": ("ASSESSMENT_RECORDED", "critic", "hmwh.assess"),
            "frozen": ("COUNCIL_FROZEN", "chair", "hmwh.initiate_review"),
            "substituted_proposal": ("PROPOSAL_PIN_MISMATCH", "arbiter", "arbiter.evaluate"),
            "verdict": ("VERDICT_RECORDED", "arbiter", "arbiter.evaluate"),
            "retry": ("ALREADY_RECORDED", "arbiter", "arbiter.evaluate"),
        }
        cases = dict(report["cases"], retry=report["retry"])
        self.assertEqual(set(cases), set(expected))
        rows = db.execute(
            """SELECT t.*,a.actor,a.permission,a.reason AS permission_result,a.workspace
               FROM adjudication_attempts t JOIN authority_evaluations a ON a.position=t.authority_position
               WHERE t.proposal_id=? ORDER BY t.authority_position""", (proposal_id,),
        ).fetchall()
        self.assertEqual(len(rows), len(expected))
        for (name, (reason, actor, permission)), row in zip(expected.items(), rows):
            with self.subTest(proposal=proposal_id, command=name):
                case = cases[name]
                self.assertEqual((row["authority_position"], row["reason"]),
                                 (case["authority_position"], case["reason"]))
                self.assertEqual((row["reason"], row["actor"], row["permission"], row["workspace"],
                                  row["permission_result"]), (reason, actor, permission, "council-lab", "GRANTED"))
                self.assertEqual(hashlib.sha256(row["request"]).digest(), row["request_digest"])
                request = json.loads(row["request"])
                requested_pin = hashlib.sha256(b"substituted pin").hexdigest() if name == "substituted_proposal" else proposal_pin.hex()
                self.assertEqual((request["actor"], request["proposal"], request["proposal_sha256"]),
                                 (actor, proposal_id, requested_pin))
                self.assertEqual(case["digest"], row["record_digest"].hex() if row["record_digest"] else None)
                if name in ("self_review", "substituted_proposal"):
                    self.assertIsNone(case["digest"])

        assessment = db.execute(
            """SELECT r.*,e.payload,e.payload_digest AS registered_pin
               FROM adjudication_assessments r JOIN decision_citations c
                 ON c.proposal_id=r.proposal_id AND c.reference=r.evidence_reference
                 AND c.payload_digest=r.evidence_digest
               JOIN decision_evidence e ON e.reference=c.reference WHERE r.proposal_id=?""",
            (proposal_id,),
        ).fetchone()
        self.assertIsNotNone(assessment)
        self.assertEqual((assessment["position"], assessment["actor"], assessment["reviewer_agent"],
                          assessment["recommendation"]),
                         (cases["assessment"]["authority_position"], "critic", "critic-agent", recommendation))
        self.assertEqual(hashlib.sha256(assessment["payload"]).digest(), assessment["evidence_digest"])
        self.assertEqual(assessment["registered_pin"], assessment["evidence_digest"])
        committed = json.loads(assessment["envelope"])
        self.assertEqual(committed["rationale_sha256"], hashlib.sha256(assessment["rationale"].encode()).hexdigest())
        self.assertEqual(committed["evidence"], json.loads(assessment["evidence_reference"]))
        self.assertEqual(committed["evidence_sha256"], assessment["evidence_digest"].hex())
        self.assertEqual(hashlib.sha256(assessment["envelope"]).digest(), assessment["digest"])
        self.assertEqual(assessment["digest"].hex(), cases["assessment"]["digest"])
        current_check = db.execute(
            "SELECT agent_id,expected_contract,reason FROM capability_checks WHERE authority_position=?",
            (assessment["position"],),
        ).fetchone()
        self.assertEqual(tuple(current_check), ("critic-agent", "critic-contract", "PERMITTED_BY_CONTRACT"))

        council = db.execute("SELECT * FROM adjudication_results WHERE proposal_id=?", (proposal_id,)).fetchone()
        decision = db.execute("SELECT * FROM adjudication_verdicts WHERE proposal_id=?", (proposal_id,)).fetchone()
        self.assertEqual((decision["verdict"], decision["next_stage"], decision["basis"], decision["council_digest"]),
                         (verdict, next_stage, basis, council["digest"]))
        frozen = json.loads(council["envelope"])
        self.assertEqual(frozen["assessments"], [assessment["digest"].hex()])
        self.assertEqual(frozen["session_sha256"], cases["opened"]["digest"])
        self.assertEqual(json.loads(decision["envelope"])["council_sha256"], council["digest"].hex())
        self.assertEqual(council["recommendation"], recommendation)
        self.assertEqual((cases["verdict"]["digest"], cases["retry"]["digest"], cases["retry"]["verdict"]),
                         (decision["digest"].hex(), decision["digest"].hex(), verdict))
        for kind, row, permission in [
            ("council", council, "hmwh.read"), ("verdict", decision, "arbiter.read"),
        ]:
            recovered = report["readback"][kind]
            self.assertEqual(hashlib.sha256(row["envelope"]).digest(), row["digest"])
            self.assertEqual(recovered["original_position"], row["position"])
            self.assertEqual(recovered["digest"], row["digest"].hex())
            self.assertEqual(recovered["record"], json.loads(row["envelope"]))
            self.assertEqual(recovered["record"]["proposal_sha256"], proposal_pin.hex())
            read = db.execute(
                """SELECT r.proposal_id,r.proposal_digest,r.record_digest,r.outcome,a.permission
                   FROM adjudication_reads r JOIN authority_evaluations a ON a.position=r.authority_position
                   WHERE r.authority_position=?""", (recovered["authority_position"],),
            ).fetchone()
            self.assertEqual(tuple(read), (proposal_id, proposal_pin, row["digest"], "FOUND", permission))


if __name__ == "__main__":
    unittest.main()
