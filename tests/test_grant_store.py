"""Public local SQLite, spend, and in-flight fixture regressions."""
from contextlib import closing
import json
import os
import select
import sqlite3
import subprocess
import unittest

import test_public_record_trace as trace
import test_public_revoked_fixture as revoked


class GrantStore(unittest.TestCase):
    def setUp(self):
        # The T04 setup creates the primary grant without spending it.
        self.lab = revoked.RevokedFixture()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()

    def fixture_args(self, out):
        return ("fixture", "--case", trace.ALLOWED, "--db", self.lab.db, "--snapshot", out,
                "--trace", self.lab.trace, "--release", "revocation-test")

    def test_in_flight_revocation_keeps_spend_and_refuses_result(self):
        lab = self.lab
        out = lab.root / "flight.json"
        self.assertEqual(os.read(lab.ack, 4096), b"OK\n")
        with subprocess.Popen([trace.BIN_DIR / "syneqis-cli", *self.fixture_args(out)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                self.assertTrue(select.select([lab.entered], [], [], 10)[0])
                self.assertEqual(os.read(lab.entered, 4096), b'{"event":"entered"}\n')
                self.assertEqual(lab.history()[-1][0], "ATTEMPT_RESERVATION")
                lab.revoke()
                os.write(lab.ack, b"OK\n")
                result = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0, result)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
        rows = lab.history()
        self.assertEqual([x[0] for x in rows[-3:]], ["ATTEMPT_RESERVATION", "MOCK_OBSERVATION", "OUTCOME"])
        self.assertEqual(rows[-1][1:4], ("ACCEPT", "REFUSED", "EXECUTION_GRANT_REVOKED"))
        self.assertEqual(out.read_bytes(), lab.fixture(trace.ALLOWED, "retry"))
        lab.assert_no_callback()

    def previous(self, grant_id, units=1):
        # Prepare a second, distinct local dispatch on the same workspace.
        original = trace.PublicRecordTrace()
        self.addCleanup(original.doCleanups)
        original.setUp()
        original.produce(trace.ALLOWED)
        with closing(sqlite3.connect(original.db)) as db:
            prior = list(db.execute("SELECT * FROM fixture_rows WHERE record_kind='ATTEMPT_RESERVATION'").fetchone())
        envelope = json.loads(prior[-1])
        envelope["source_ref"]["native_id"] = "AT-prior"
        envelope["envelope_id"] = "prior"
        envelope["links"][0]["native_id"] = "CL-prior"
        payload = envelope["payload"]
        payload["attempt_ref"] = envelope["source_ref"]
        payload["dispatch_ref"] = "D-prior"
        payload["grant_ref"]["native_id"] = grant_id
        envelope["disclosed_digest"] = trace.digest(trace.canonical(payload), "syneqis-wire-v1")
        prior[5], prior[7], prior[8], prior[10], prior[-1] = "AT-prior", "CL-prior", "D-prior", units, trace.canonical(envelope)
        with closing(sqlite3.connect(self.lab.db)) as db, db:
            if grant_id != "G-1":
                db.execute("INSERT INTO fixture_grants SELECT source_system,tenant,workspace,?,principal,"
                           "grant_state,valid_from,valid_until,attempt_cap,bound_digest FROM fixture_grants "
                           "WHERE grant_id='G-1'", (grant_id,))
            db.execute("INSERT INTO fixture_rows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", prior)

    def test_two_grants_keep_separate_budgets_across_retry(self):
        self.previous("G-2")
        result = self.lab.fixture(trace.ALLOWED, "first")
        self.assertEqual(os.read(self.lab.entered, 4096), b'{"event":"entered"}\n')
        self.assertEqual(result, self.lab.fixture(trace.ALLOWED, "retry"))
        self.lab.assert_no_callback()
        reservations = [row["payload"]["grant_ref"]["native_id"] for row in json.loads(result)["records"]
                        if row["record_kind"] == "ATTEMPT_RESERVATION"]
        self.assertEqual(reservations, ["G-2", "G-1"])

    def refused(self, code):
        out = self.lab.root / "failed.json"
        result = trace.run_process("syneqis-cli", *self.fixture_args(out))
        self.assertEqual((result.returncode, result.stderr.strip()), (20, code))
        self.assertFalse(out.exists())
        self.lab.assert_no_callback()

    def test_same_grant_exhaustion_cannot_charge_again(self):
        self.previous("G-1")
        self.refused(b"INVALID_TRANSITION")
        self.assertEqual(sum(r[0] == "ATTEMPT_RESERVATION" for r in self.lab.history()), 1)

    def test_inconsistent_spend_is_never_skipped(self):
        self.previous("G-2", units=0)
        self.refused(b"CONFLICT")

    def test_oversized_snapshot_is_rejected_before_publication(self):
        self.lab.fixture(trace.ALLOWED, "first")
        os.read(self.lab.entered, 4096)
        with closing(sqlite3.connect(self.lab.db)) as db, db:
            db.execute("INSERT INTO fixture_rows SELECT 100,source_system,tenant,workspace,'REQUEST','oversize',"
                       "version,NULL,NULL,request_digest,0,stage,NULL,NULL,zeroblob(1048577) FROM fixture_rows "
                       "WHERE record_kind='REQUEST' AND workspace='lab-a'")
        self.refused(b"LIMIT")


if __name__ == "__main__":
    unittest.main()
