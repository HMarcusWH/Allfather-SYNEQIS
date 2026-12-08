"""Observe the installed local intake from a separate read-only SQLite connection."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from test_public_record_trace import run_process


def digest(data):
    return hashlib.sha256(data).hexdigest()


class IntakeDemo(unittest.TestCase):
    def test_versioned_evidence_and_reopened_occurrence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b'{"research_receipt":"synthetic"}\n'
            source = root / "upstream.json"
            source.write_bytes(data)
            out = root / "capture"
            args = ("syneqis-cli", "intake-demo", "--out", out, "--evidence", source, "--evidence-sha256", digest(data))
            done = run_process(*args)
            self.assertEqual(done.returncode, 0, done.stderr)
            report = json.loads(done.stdout)
            self.assertEqual(report["mode"], "LOCAL_INTAKE_DEMO")
            self.assertEqual(report["evidence_digest"], digest(data))
            self.assertEqual(report["scope"], dict(source_system="demo", tenant="synthetic", workspace="council-lab"))
            db_path = out / report["database"]
            with closing(sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)) as db:
                db.row_factory = sqlite3.Row
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(db.execute("SELECT count(*) FROM monitor_schedules").fetchone()[0], 3)
                self.assertEqual(db.execute("SELECT count(*) FROM monitor_captures").fetchone()[0], 2)
                self.assertEqual(db.execute("SELECT count(*) FROM record_effects").fetchone()[0], 3)
                self.assertEqual(db.execute("SELECT count(*) FROM authority_revocations").fetchone()[0], 6)
                self.check_schedule(db, report, report, "01", None, data)
                second = report["captured_correction"]
                self.check_schedule(db, report, second, "02", report["request_digest"])
                third = report["correction"]
                self.check_schedule(db, report, third, "03", second["request_digest"])
                self.assertEqual(len({report["evidence_digest"], second["evidence_digest"], third["evidence_digest"]}), 3)
                self.assertEqual(report["capture"]["capture_sha256"], report["retry"]["capture_sha256"])
                self.assertNotEqual(report["capture"]["authority_position"], report["retry"]["authority_position"])
                self.assertNotEqual(report["capture"]["capture_sha256"], second["capture"]["capture_sha256"])
                for field, (reason, actor, workspace, evaluation) in {
                    "capture": ("CAPTURED", "producer", "council-lab", "GRANTED"),
                    "retry": ("ALREADY_CAPTURED", "producer", "council-lab", "GRANTED"),
                    "other_operator": ("ACTOR_MISMATCH", "observer", "council-lab", "GRANTED"),
                    "wrong_workspace": ("SCOPE_MISMATCH", "producer", "another-lab", "SCOPE_MISMATCH"),
                }.items():
                    step = report[field]
                    row = db.execute(
                        """SELECT t.reason,a.actor,a.workspace,a.reason,t.request_digest,t.capture_digest FROM monitor_attempts t
                           JOIN authority_evaluations a USING(position) WHERE t.position=? AND t.command='TICK'""",
                        (step["authority_position"],),
                    ).fetchone()
                    self.assertEqual(tuple(row[:4]), (reason, actor, workspace, evaluation))
                    self.assertEqual(row[4].hex(), report["request_digest"])
                    self.assertEqual(row[5].hex() if row[5] else None, step["capture_sha256"])
                    self.assertEqual(step["reason"], reason)
                tip = db.execute("SELECT seq,digest,envelope FROM record_ledger ORDER BY seq DESC LIMIT 1").fetchone()
                self.assertEqual((tip["seq"], tip["digest"].hex()), (9, digest(tip["envelope"])))
                self.assertEqual(report["history"], {"sequence": 9, "tip": tip["digest"].hex()})
                original = db.execute("SELECT payload FROM monitor_captures WHERE request_digest=?", (bytes.fromhex(report["request_digest"]),)).fetchone()
                self.assertEqual(original["payload"], source.read_bytes())
            before = digest(db_path.read_bytes())
            repeated = run_process(*args)
            self.assertEqual((repeated.returncode, repeated.stderr.strip()), (20, b"CONFLICT"))
            self.assertEqual(digest(db_path.read_bytes()), before)

    def check_schedule(self, db, report, case, version, previous, expected=None):
        request = bytes.fromhex(case["request_digest"])
        row = db.execute(
            """SELECT s.*,r.action AS verb,f.payload AS effect,e.payload AS origin,e.attached_at
               FROM monitor_schedules s JOIN record_requests r USING(request_digest)
               JOIN record_effects f USING(request_digest) JOIN decision_evidence e ON s.source_reference=e.reference
               WHERE s.request_digest=?""",
            (request,),
        ).fetchone()
        self.assertEqual(row["registered_at"], case["register"]["authority_position"])
        self.assertEqual(case["register"]["reason"], "SCHEDULE_REGISTERED")
        self.assertEqual(row["owner"], "producer")
        self.assertEqual(row["supersedes"].hex() if row["supersedes"] else None, previous)
        spec = json.loads(row["verb"])
        self.assertEqual(spec["route"], "M15_SYNTHETIC_EVIDENCE")
        self.assertEqual(spec["source"], json.loads(row["source_reference"]))
        self.assertEqual(spec["source"]["version"], version)
        self.assertEqual(spec["supersedes_request_sha256"], previous)
        self.assertEqual(row["verb"], row["effect"])
        self.assertEqual(digest(row["verb"]), case["action_digest"])
        self.assertEqual(row["action_digest"].hex(), case["action_digest"])
        self.assertEqual(row["source_digest"].hex(), digest(row["origin"]))
        self.assertEqual(spec["source_sha256"], case["evidence_digest"])
        self.assertEqual(case["evidence_digest"], digest(row["origin"]))
        self.assertEqual((row["due_at"],row["expires_at"]), (report["due_at"],report["expires_at"]))
        if expected is not None:
            self.assertEqual(row["origin"], expected)
        capture = db.execute("SELECT * FROM monitor_captures WHERE request_digest=?", (request,)).fetchone()
        if "withheld" in case:
            self.assertIsNone(capture)
            step = case["withheld"]
            reason, restricted = db.execute(
                """SELECT t.reason,r.restricted_at FROM monitor_attempts t
                   JOIN decision_restrictions r ON r.reference=? WHERE t.position=?""",
                (row["source_reference"],step["authority_position"]),
            ).fetchone()
            self.assertEqual(reason, "EVIDENCE_WITHHELD")
            self.assertEqual(step["reason"], reason)
            self.assertIsNone(step["capture_sha256"])
            self.assertLess(restricted, step["authority_position"])
            return
        step = case["capture"]
        self.assertEqual(step["reason"], "CAPTURED")
        self.assertEqual(capture["payload"], row["origin"])
        self.assertEqual(capture["source_position"], row["attached_at"])
        self.assertEqual(capture["payload_digest"], row["source_digest"])
        self.assertEqual(step["authority_position"], capture["position"])
        self.assertEqual(step["capture_sha256"], capture["digest"].hex())
        self.assertEqual(digest(capture["envelope"]), step["capture_sha256"])
        occurrence = json.loads(capture["envelope"])
        self.assertEqual(occurrence["source_sha256"], case["evidence_digest"])
        self.assertEqual(occurrence["request_sha256"], case["request_digest"])
        self.assertEqual(occurrence["action_sha256"], case["action_digest"])
        self.assertEqual(occurrence["source"], spec["source"])
        self.assertEqual(occurrence["supersedes_request_sha256"], previous)

    def test_mismatched_pin_precedes_store_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "input.bin"
            source.write_bytes(b"local evidence")
            out = root / "unused"
            failed = run_process("syneqis-cli", "intake-demo", "--out", out, "--evidence", source,
                                 "--evidence-sha256", "0"*64)
            self.assertEqual((failed.returncode, failed.stderr.strip()), (20, b"CONFLICT"))
            self.assertFalse(out.exists())
            help_reply = run_process("syneqis-cli", "intake-demo", "--help")
            self.assertEqual(help_reply.returncode, 0, help_reply.stderr)
            self.assertEqual(json.loads(help_reply.stdout)["route"], "M15_SYNTHETIC_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
