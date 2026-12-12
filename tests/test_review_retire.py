"""Read a corrected and withdrawn synthetic N10 history after offline retirement."""
from contextlib import closing, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from check_n10_versioned_release import observe_versioned_release

BIN = Path(os.environ.get("SYNEQIS_BIN_DIR", ROOT / "target/x86_64-unknown-linux-gnu/release"))
COMMAND = BIN / "syneqis-review-retire" if os.environ.get("SYNEQIS_INSTALL") else ROOT / "ops/product/review_retire.py"


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Retire(unittest.TestCase):
    def test_closed_pair_and_separate_pinned_decision(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        with redirect_stdout(io.StringIO()):
            observe_versioned_release(BIN / "syneqis-cli", root / "exercise")
        work = root / "exercise/versioned-recipient/reliance"
        inbox = work / "reliance.sqlite3"
        ledger = Path(str(inbox) + ".n10-review.sqlite3")
        for path in (inbox, ledger):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
        pins = [pin(inbox), pin(ledger)]

        def run(*args, code=0):
            outcome = subprocess.run([sys.executable, "-IB", COMMAND, *args], capture_output=True, timeout=60)
            self.assertEqual(outcome.returncode, code, outcome.stderr)
            if code:
                self.assertFalse(outcome.stdout)
                return
            data = json.loads(outcome.stdout)
            self.assertFalse(data["authority_granted"] or data["rebind_supported"])
            self.assertEqual(data["current_reliance"], "NOT_GRANTED")
            return data

        flags = ["--closed", "--inbox", inbox, "--inbox-sha256", pins[0], "--review-sha256", pins[1]]
        run("preflight", *flags[:-1], "0" * 64, code=20)
        moved = root / "moved.sqlite3"
        other = Path(str(moved) + ".n10-review.sqlite3")
        shutil.copyfile(inbox, moved)
        shutil.copyfile(ledger, other)
        run("preflight", "--closed", "--inbox", moved, *flags[3:], code=20)
        sidecar = Path(str(inbox) + "-wal")
        sidecar.touch()
        run("preflight", *flags, code=20)
        sidecar.unlink()
        result = run("preflight", *flags)
        events = result["history"]["events"]
        self.assertEqual([event["event"] for event in events].count("CORRECTION"), 1)
        self.assertEqual([event["event"] for event in events].count("SUPERSESSION"), 1)
        self.assertEqual([event["event"] for event in events].count("WITHDRAW"), 3)
        self.assertEqual(result["history"]["historical_unwithdrawn_positions"], [])
        decision = root / "decision.json"
        proposal = {"schema": "syneqis-review-retirement-decision/v1", "owner": "local-owner",
                    "custodian": "records", "action": "ARCHIVE_ONLY", "cut_sha256": result["cut_sha256"],
                    "custodian_policy_sha256": hashlib.sha256(b"synthetic custody policy").hexdigest()}
        target = root / "archive"
        archive = ["archive", *flags, "--out", target, "--decision", decision,
                   "--custodian-policy-sha256", proposal["custodian_policy_sha256"]]
        run(*archive, code=2)
        for change in ({"action": "REBIND"}, {"owner": "records"}, {"cut_sha256": "0" * 64}):
            decision.write_text(json.dumps(proposal | change))
            run(*archive, "--decision-sha256", pin(decision), code=20)
            self.assertFalse(target.exists())
        decision.write_text(json.dumps(proposal))
        run(*archive, "--decision-sha256", "0" * 64, code=20)
        run(*archive[:-1], "0" * 64, "--decision-sha256", pin(decision), code=20)
        receipt = run(*archive, "--decision-sha256", pin(decision))
        self.assertTrue(receipt["archive_only"])
        run(*archive, "--decision-sha256", pin(decision), code=20)
        self.assertEqual([pin(inbox), pin(ledger)], pins)
        self.assertEqual([pin(target / f) for f in ("inbox.snapshot", "reviews.snapshot")], pins)
        self.assertFalse(list(target.glob("*.sqlite3")))
        destination = "/dev/shm" if os.access("/dev/shm", os.W_OK) else None
        volume = Path(self.enterContext(tempfile.TemporaryDirectory(dir=destination))).resolve()
        copy = volume / "retired"
        shutil.copytree(target, copy)
        args = ["inspect", "--archive", copy, "--receipt-sha256", receipt["receipt_sha256"]]
        self.assertEqual(run(*args)["history"], result["history"])
        run(*args[:-1], "0" * 64, code=20)
        (copy / "inbox.snapshot").chmod(0o600)
        shutil.copyfile(work / "protect.sqlite3", copy / "inbox.snapshot")
        run(*args, code=20)
        self.assertEqual(run("preflight", *flags), result)
        # Keep the original inode, but substitute a different valid synthetic
        # inbox. Even matching new file pins cannot satisfy the shared basis.
        shutil.copyfile(work / "protect.sqlite3", inbox)
        run("preflight", "--closed", "--inbox", inbox, "--inbox-sha256", pin(inbox),
            "--review-sha256", pins[1], code=20)
