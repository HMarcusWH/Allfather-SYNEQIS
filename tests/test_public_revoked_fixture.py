"""Exercise the T07 pre-claim boundary using the regular scoped fixture request."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from test_public_record_trace import ALLOWED, REFUSED, run_process


class RevokedFixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / "source.sqlite"
        self.trace = self.root / "trace"
        self.trace.mkdir()
        for name in ("entered", "ack"):
            path = self.trace / name
            os.mkfifo(path)
            fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
            self.addCleanup(os.close, fd)
            setattr(self, name, fd)
        os.write(self.ack, b"OK\n")
        # The foreign-workspace fixture seeds the lab-a grant while operating
        # in lab-b. There is no admitted request in lab-a yet.
        self.fixture(REFUSED, "seed")

    def fixture(self, case, name):
        out = self.root / (name + ".json")
        result = run_process("syneqis-cli", "fixture", "--case", case, "--db", self.db,
                             "--snapshot", out, "--trace", self.trace, "--release", "revocation-test")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        return out.read_bytes()

    def revoke(self):
        # An independent connection supplies the synthetic lifecycle input.
        with closing(sqlite3.connect(self.db)) as db, db:
            result = db.execute("UPDATE fixture_grants SET grant_state='REVOKED' WHERE "
                                "source_system='fixture-source' AND tenant='tenant-a' "
                                "AND workspace='lab-a' AND grant_id='G-1' AND grant_state='ADMITTED'")
            self.assertEqual(result.rowcount, 1)

    def history(self):
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as observer:
            return observer.execute("SELECT record_kind,stage,outcome,reason,envelope FROM fixture_rows "
                                    "WHERE tenant='tenant-a' AND workspace='lab-a' ORDER BY position").fetchall()

    def assert_no_callback(self):
        with self.assertRaises(BlockingIOError):
            os.read(self.entered, 4096)

    def test_revocation_before_claim_persists_one_refusal_under_retry(self):
        self.revoke()
        first = self.fixture(ALLOWED, "first")
        rows = self.history()
        self.assertEqual([r[0] for r in rows], ["REQUEST", "CHECKPOINT", "OUTCOME"])
        self.assertEqual(rows[-1][1:4], ("SCOPE_CHECK", "REFUSED", "EXECUTION_GRANT_REVOKED"))
        self.assertEqual(json.loads(rows[1][4])["payload"]["reason_code"], "EXECUTION_GRANT_REVOKED")
        self.assertEqual(self.fixture(ALLOWED, "retry"), first)
        self.assertEqual(rows, self.history())
        self.assert_no_callback()

    def test_revoked_grant_still_requires_the_exact_original_binding(self):
        self.revoke()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE fixture_grants SET principal='other-operator' WHERE grant_id='G-1'")
        out = self.root / "conflict.json"
        result = run_process("syneqis-cli", "fixture", "--case", ALLOWED, "--db", self.db,
                             "--snapshot", out, "--trace", self.trace, "--release", "revocation-test")
        self.assertEqual((result.returncode, result.stderr.strip()), (20, b"CONFLICT"))
        self.assertFalse(out.exists())
        self.assertEqual(self.history(), [])
        self.assert_no_callback()

    def test_revocation_after_acceptance_preserves_the_committed_observation(self):
        first = self.fixture(ALLOWED, "first")
        self.assertEqual(os.read(self.entered, 4096), b'{"event":"entered"}\n')
        rows = self.history()
        self.assertEqual(rows[-1][1:4], ("ACCEPT", "ACCEPTED", "EXECUTION_ADMITTED"))
        self.revoke()
        self.assertEqual(self.fixture(ALLOWED, "retry"), first)
        self.assertEqual(self.history(), rows)
        self.assert_no_callback()


if __name__ == "__main__":
    unittest.main()
