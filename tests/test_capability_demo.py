"""Exercise the installed capability demo and read its retained decisions independently."""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

from test_public_record_trace import run_process


class CapabilityDemoProcessTest(unittest.TestCase):
    def test_current_eligibility_and_refusals_survive_process_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "demo"
            completed = run_process("syneqis-cli", "capability-demo", "--out", output)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(set(result), {"mode", "database", "cases"})
            self.assertEqual(result["mode"], "LOCAL_CAPABILITY_DEMO")
            self.assertEqual(result["database"], "authority.sqlite3")
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            expected = {
                "exact": ("read", "PERMITTED_BY_CONTRACT", "GRANTED"),
                "substituted_operation": ("write", "CONTRACT_TOOL_RIGHT_VIOLATION", "GRANTED"),
                "revoked_agent": ("read", "VALKYRIE_REVOKED", "GRANTED"),
                "revoked_session": ("read", "SESSION_REVOKED", "SESSION_REVOKED"),
            }
            self.assertEqual(set(result["cases"]), set(expected))
            database = output / result["database"]
            with sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM capability_checks").fetchone(), (4,))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM authority_revocations").fetchone(), (1,))
                commands = db.execute(
                    "SELECT command,details,result FROM capability_commands ORDER BY authority_position"
                ).fetchall()
                self.assertEqual([(command, json.loads(details), status) for command, details, status in commands], [
                    ("REGISTER_AGENT", {"role": "RESEARCHER"}, "APPLIED"),
                    ("DRAFT_CONTRACT", {"version": "1", "profile": "RESEARCH_NOTE",
                                        "valid_from": "2000-01-01T00:00:00.000Z", "valid_until": None}, "APPLIED"),
                    ("TRANSITION_CONTRACT", {"expected": "DRAFT", "next": "ACTIVE"}, "APPLIED"),
                    ("TRANSITION_AGENT", {"expected": "DRAFT", "next": "ACTIVE"}, "APPLIED"),
                    ("TRANSITION_AGENT", {"expected": "ACTIVE", "next": "REVOKED"}, "APPLIED"),
                ])
                positions = []
                for name, (operation, reason, operator_reason) in expected.items():
                    case = result["cases"][name]
                    self.assertEqual(set(case), {"reason", "authority_position"})
                    self.assertEqual(case["reason"], reason)
                    positions.append(case["authority_position"])
                    row = db.execute(
                        "SELECT c.operation, c.reason, a.reason, c.expected_contract, c.expected_version "
                        "FROM capability_checks c JOIN authority_evaluations a ON c.authority_position=a.position "
                        "WHERE a.position=?", (case["authority_position"],),
                    ).fetchone()
                    self.assertEqual(row, (operation, reason, operator_reason, "research-contract", 1))
                self.assertEqual(positions, sorted(set(positions)))
            original = database.read_bytes()
            repeated = run_process("syneqis-cli", "capability-demo", "--out", output)
            self.assertEqual((repeated.returncode, repeated.stdout, repeated.stderr.strip()), (20, b"", b"CONFLICT"))
            self.assertEqual(database.read_bytes(), original)

    def test_concurrent_creators_and_existing_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "unrelated"
            target.mkdir()
            link = root / "link"
            link.symlink_to(target, target_is_directory=True)
            refused = run_process("syneqis-cli", "capability-demo", "--out", link)
            self.assertEqual((refused.returncode, refused.stderr.strip()), (20, b"CONFLICT"))
            self.assertEqual(list(target.iterdir()), [])

            output = root / "concurrent"
            with ThreadPoolExecutor(max_workers=2) as workers:
                attempts = [
                    workers.submit(run_process, "syneqis-cli", "capability-demo", "--out", output)
                    for _ in range(2)
                ]
                results = [attempt.result() for attempt in attempts]
                outcomes = sorted((result.returncode, result.stderr.strip()) for result in results)
            self.assertEqual(outcomes, [(0, b""), (20, b"CONFLICT")])
            with sqlite3.connect(f"{(output / 'authority.sqlite3').as_uri()}?mode=ro", uri=True) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM capability_checks").fetchone(), (4,))


if __name__ == "__main__":
    unittest.main()
