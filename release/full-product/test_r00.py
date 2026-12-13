"""Synthetic orchestration tests only. No controlled vectors or R00 credit."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import check_r00 as runner


class OwnerReplay(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "inputs"
        self.inventory = self.base / "inventory.json"
        for case in (self.root, self.root / "covered"):
            case.mkdir()
            for name in runner.BASE:
                (case / name).write_bytes(b"{}")
            (case / "expected.json").write_text(json.dumps({"residuals": [{}] if case == self.root else []}))
        (self.root / "residual.canonical.json").write_bytes(b"{}")
        self.record = {"schema": "syneqis-r00-vector-inventory/v1", "files_sha256": {
            path.relative_to(self.root).as_posix(): runner.sha(path.read_bytes())
            for path in self.root.rglob("*.json")}}
        self.save()

    def save(self):
        self.inventory.write_text(json.dumps(self.record))
        self.digest = runner.sha(self.inventory.read_bytes())

    def snapshot(self):
        runner.vectors(self.root, self.inventory, self.digest, self.base / "snapshot")

    def test_exact_snapshot(self):
        self.snapshot()
        for name, pin in self.record["files_sha256"].items():
            self.assertEqual(runner.sha((self.base / "snapshot" / name).read_bytes()), pin)

    def test_wrong_digest_and_incomplete_inventory(self):
        self.digest = "0" * 64
        with self.assertRaisesRegex(ValueError, "pin"):
            self.snapshot()
        del self.record["files_sha256"]["covered/reviewer-pins.json"]
        self.save()
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.snapshot()

    def test_unlisted_missing_and_changed(self):
        extra = self.root / "extra"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "member"):
            self.snapshot()
        extra.unlink()
        path = self.root / "synthetic.json"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "member"):
            self.snapshot()
        path.write_bytes(b"{} ")
        with self.assertRaisesRegex(ValueError, "pin"):
            self.snapshot()

    def test_duplicate_keys_even_if_pinned(self):
        self.inventory.write_bytes(b'{"schema":null,' + self.inventory.read_bytes()[1:])
        self.digest = runner.sha(self.inventory.read_bytes())
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.snapshot()
        name = "covered/reviewer-pins.json"
        path = self.root / name
        path.write_bytes(b'{"one":{"a":0,"a":1}}')
        self.record["files_sha256"][name] = runner.sha(path.read_bytes())
        self.save()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.snapshot()

    def test_wrong_revision_is_blocked(self):
        argv = ["check_r00.py", "--revision", "0" * 40, "--completion-sha256", "0" * 64,
                "--inventory-sha256", self.digest, "--out", str(self.base / "absent"),
                "--vectors", str(self.root), "--inventory", str(self.inventory),
                "--evidence", str(self.base / "logs")]
        output = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ), contextlib.redirect_stdout(output):
            os.environ.pop("GITHUB_ACTIONS", None)
            with mock.patch.object(runner.build, "verify_completion") as verify:
                self.assertEqual(runner.main(), 2)
                verify.assert_not_called()
        record = json.loads(output.getvalue())
        self.assertEqual((record["status"], record["passed"], record["stage"]), ("BLOCKED", [], "release"))
        self.assertFalse(record["authority_granted"])

    def test_incomplete_runner_and_changed_checker(self):
        binary = self.base / "stand-in"
        binary.write_bytes(b"synthetic")
        observed = {"artifacts_sha256": {runner.CHECKER: runner.sha(binary.read_bytes())}}
        rows = [f"test {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n".encode()
                for name in runner.CASES]
        complete = b"".join(rows)
        runner.verify_run(complete, 0, observed, binary)
        for report, code in ((b"", 0), (rows[0], 0), (rows[0] * 2, 0), (complete, 1),
                             (complete.replace(b"0 ignored", b"1 ignored"), 0)):
            with self.assertRaises(ValueError):
                runner.verify_run(report, code, observed, binary)
        binary.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differs"):
            runner.verify_run(complete, 0, observed, binary)


if __name__ == "__main__":
    unittest.main()
