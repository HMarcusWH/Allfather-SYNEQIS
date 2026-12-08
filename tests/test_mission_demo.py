"""Observe a synthetic mission after the installed CLI exits."""
import hashlib
import json
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

from test_public_record_trace import run_process


class MissionDemoTest(unittest.TestCase):
    def test_durable_mission_evidence_proposal_and_refusals(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "mission"
            completed = run_process("syneqis-cli", "mission-demo", "--out", output)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(completed.stdout)
            self.assertEqual(report["mode"], "LOCAL_MISSION_DEMO")
            self.assertEqual(report["database"], "authority.sqlite3")
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            expected = {
                "mission_created": "MISSION_CREATED",
                "draft_mission": "MISSION_NOT_ACTIVE",
                "mission_activated": "MISSION_ACTIVATED",
                "missing_evidence": "EVIDENCE_NOT_FOUND",
                "evidence_attached": "EVIDENCE_ATTACHED",
                "submitted": "PROPOSAL_SUBMITTED",
                "retry": "ALREADY_RECORDED",
                "evidence_withheld": "EVIDENCE_RESTRICTED",
                "retry_after_withholding": "EVIDENCE_WITHHELD",
                "wrong_workspace": "SCOPE_MISMATCH",
                "revoked_agent": "VALKYRIE_REVOKED",
                "revoked_session": "SESSION_REVOKED",
            }
            cases = report["cases"]
            self.assertEqual({key: value["reason"] for key, value in cases.items()}, expected)
            positions = [cases[key]["authority_position"] for key in expected]
            self.assertEqual(positions, sorted(set(positions)))
            database = output / report["database"]
            with sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True) as db:
                db.row_factory = sqlite3.Row
                attempts = db.execute(
                    """SELECT d.authority_position,d.reason,d.record_digest,d.request,d.request_digest,
                              d.proposal_id,d.blocking_reference,a.workspace,a.reason AS operator_reason
                       FROM decision_attempts d JOIN authority_evaluations a ON a.position=d.authority_position
                       ORDER BY d.authority_position"""
                ).fetchall()
                self.assertEqual(len(attempts), len(cases))
                for key, row in zip(expected, attempts):
                    case = cases[key]
                    self.assertEqual(case["authority_position"], row["authority_position"])
                    self.assertEqual(case["reason"], row["reason"])
                    saved_digest = row["record_digest"]
                    self.assertEqual(case["record_digest"], saved_digest.hex() if saved_digest else None)
                    self.assertEqual(hashlib.sha256(row["request"]).digest(), row["request_digest"])
                    self.assertEqual(case["blocking_reference"],
                                     json.loads(row["blocking_reference"]) if row["blocking_reference"] else None)
                    if key in ("missing_evidence", "retry_after_withholding"):
                        missing = case["blocking_reference"]
                        self.assertEqual((missing["kind"], missing["native_id"], missing["version"]),
                                         ("EVIDENCE", "catalogue-sample", "01"))
                    self.assertEqual(row["workspace"], "other-workspace" if key == "wrong_workspace" else "mission-lab")
                    if key in ("wrong_workspace", "revoked_session"):
                        self.assertEqual(row["operator_reason"], case["reason"])
                    else:
                        self.assertEqual(row["operator_reason"], "GRANTED")

                self.assertEqual(db.execute("SELECT count(*) FROM decision_missions").fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT count(*) FROM decision_activations").fetchone()[0], 1)
                proposals = db.execute(
                    "SELECT proposal_id,mission_id,submitted_at,content,envelope,submission_digest FROM decision_proposals"
                ).fetchall()
                self.assertEqual(len(proposals), 1)
                proposal = proposals[0]
                self.assertEqual((proposal["proposal_id"], proposal["mission_id"]), ("sample-note", "catalogue-mission"))
                self.assertEqual(proposal["submitted_at"], cases["submitted"]["authority_position"])
                self.assertEqual(hashlib.sha256(proposal["envelope"]).digest(), proposal["submission_digest"])
                self.assertEqual(proposal["submission_digest"].hex(), cases["submitted"]["record_digest"])
                self.assertEqual(cases["retry"]["record_digest"], cases["submitted"]["record_digest"])
                evidence = db.execute(
                    """SELECT c.reference,c.payload_digest,e.payload FROM decision_citations c
                       JOIN decision_evidence e ON e.reference=c.reference AND e.payload_digest=c.payload_digest
                       WHERE c.proposal_id=?""", (proposal["proposal_id"],),
                ).fetchall()
                self.assertEqual(len(evidence), 1)
                member = evidence[0]
                self.assertEqual(json.loads(member["reference"]), {
                    "kind": "EVIDENCE", "source_system": "demo", "tenant": "synthetic",
                    "workspace": "mission-lab", "native_id": "catalogue-sample", "version": "01",
                })
                self.assertEqual(member["payload"], b"twelve synthetic readings\n")
                self.assertEqual(hashlib.sha256(member["payload"]).digest(), member["payload_digest"])
                reads = report["readback"]
                self.assertEqual(set(reads), {"evidence", "proposal", "withheld_evidence"})
                self.assertEqual(reads["proposal"]["original_position"], proposal["submitted_at"])
                self.assertEqual(reads["proposal"]["envelope_sha256"], proposal["submission_digest"].hex())
                self.assertEqual(reads["proposal"]["payload_sha256"], hashlib.sha256(proposal["content"]).hexdigest())
                self.assertEqual(reads["evidence"]["original_position"], cases["evidence_attached"]["authority_position"])
                self.assertEqual(reads["evidence"]["payload_sha256"], member["payload_digest"].hex())
                self.assertIsNone(reads["evidence"]["envelope_sha256"])
                self.assertEqual(set(reads["withheld_evidence"]), {"authority_position", "reason"})
                self.assertEqual(reads["withheld_evidence"]["reason"], "EVIDENCE_WITHHELD")
                for name, step in reads.items():
                    target_is_proposal = name == "proposal"
                    retained = db.execute(
                        """SELECT r.kind,r.target,r.expected_digest,r.outcome,a.permission
                           FROM decision_reads r JOIN authority_evaluations a ON a.position=r.authority_position
                           WHERE r.authority_position=?""", (step["authority_position"],),
                    ).fetchone()
                    self.assertEqual(tuple(retained), (
                        "PROPOSAL" if target_is_proposal else "EVIDENCE",
                        b"sample-note" if target_is_proposal else member["reference"],
                        proposal["submission_digest"] if target_is_proposal else member["payload_digest"],
                        "EVIDENCE_WITHHELD" if name == "withheld_evidence" else "FOUND",
                        "proposal.read" if target_is_proposal else "evidence.read",
                    ))
                restriction = db.execute(
                    "SELECT restriction,restricted_at FROM decision_restrictions WHERE reference=?", (member["reference"],)
                ).fetchone()
                self.assertEqual(tuple(restriction), ("WITHHELD", cases["evidence_withheld"]["authority_position"]))
                for name in ("wrong_workspace", "revoked_agent", "revoked_session"):
                    persisted = db.execute(
                        """SELECT reason FROM capability_checks WHERE authority_position=?""",
                        (cases[name]["authority_position"],),
                    ).fetchone()
                    self.assertEqual(persisted["reason"], expected[name])
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            before = database.read_bytes()
            repeated = run_process("syneqis-cli", "mission-demo", "--out", output)
            self.assertEqual((repeated.returncode, repeated.stdout, repeated.stderr.strip()), (20, b"", b"CONFLICT"))
            self.assertEqual(database.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
