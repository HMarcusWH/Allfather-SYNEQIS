"""Recover an actual stopped v2 exchange, preserving both histories."""
from contextlib import closing
import json
import sqlite3
import subprocess
import sys
import unittest

import test_pilot_client as pair
from contract import digest, encode

COMMAND = pair.BIN / "syneqis-pilot-recovery" if pair.BIN else pair.fixture.API / "pilot_recovery.py"


class PilotRecovery(unittest.TestCase):
    def setUp(self):
        self.peer = peer = pair.RoundTrip()
        self.addCleanup(peer.doCleanups)
        peer.setUp()
        self.archive = peer.root / "archive"
        self.target = peer.root / "copy"
        with peer.serving():
            peer.call("sync")
            peer.call("review", *peer.review)
        pair.fixture.append(peer.feed, "CHALLENGED")
        with peer.serving():
            result = peer.call("sync", "--refuse-event", peer.feed["events"][-1]["event_id"])
        self.audit = self.summary(peer.state)
        self.pins = {"server-head": self.audit["head"], "checkpoint-sha256": result["checkpoint_sha256"],
                     "feed-sha256": result["feed_sha256"], "mapping-sha256": result["mapping_sha256"]}

    def summary(self, path):
        return json.loads(subprocess.check_output([sys.executable, "-IB", pair.SERVER, "audit",
                                                   "--state", path], timeout=10))

    def run_tool(self, pin=None, error=False, **overrides):
        peer = self.peer
        cmd = [sys.executable, "-IB", COMMAND]
        if pin is None:
            cmd.extend(["backup", "--state", peer.state, "--db", peer.db, "--out", self.archive])
        else:
            cmd.extend(["restore", "--archive", self.archive, "--sha256", pin, "--out", self.target])
        cmd.append("--closed")
        for key, value in {**self.pins, **overrides}.items():
            cmd.extend(["--" + key, value])
        p = subprocess.run(cmd, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 20 if error else 0, p.stderr[:500])
        self.assertNotIn(b"Traceback", p.stderr)
        if error:
            self.assertFalse(p.stdout)
            return
        result = json.loads(p.stdout)
        self.assertEqual(result["audit"], self.audit)
        self.assertFalse(result["service_started"] or result["tokens_copied"] or result["authority_granted"])
        return result["manifest_sha256"]

    def test_exact_replay_and_no_overwrite(self):
        peer = self.peer
        with peer.serving():
            self.run_tool(error=True)
        pin = self.run_tool()
        self.run_tool(error=True)
        self.run_tool(digest("different"), error=True)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.run_tool(pin), pin)
        self.run_tool(pin, error=True)
        self.assertEqual(self.summary(self.target / "server"), self.audit)
        self.assertEqual(self.audit["declaration_count"], 1)
        self.assertEqual(self.audit["declarations_at_latest_cut"], 0)
        for folder in (self.archive, self.target):
            for path in folder.rglob("*"):
                if path.is_file():
                    for secret in (peer.intake, peer.reviewer):
                        self.assertNotIn(secret.read_bytes().strip(), path.read_bytes())
        peer.db = self.target / "client.sqlite"
        result = peer.call("inspect", "--checkpoint-sha256", self.pins["checkpoint-sha256"])
        self.assertEqual((result["earlier_declarations"], result["refused"], result["confirmed"]), (1, 1, 4))

    def test_wrong_detached_pins_sidecars_and_damaged_archive(self):
        for name in self.pins:
            self.run_tool(error=True, **{name: digest("other")})
        sidecar = self.peer.db.with_suffix(".sqlite-journal")
        sidecar.touch()
        self.run_tool(error=True)
        sidecar.unlink()
        self.assertFalse(self.archive.exists())
        pin = self.run_tool()
        for name in self.pins:
            self.run_tool(pin, error=True, **{name: digest("other")})
        history = self.archive / "history.json"
        history.write_bytes(history.read_bytes() + b" ")
        self.run_tool(pin, error=True)
        self.assertFalse(self.target.exists())

    def test_self_consistent_inbox_cannot_omit_prior_review_or_change_refusal(self):
        with closing(sqlite3.connect(self.peer.db)) as db:
            raw, original, count = db.execute("SELECT feed,journal,confirmed FROM inbox").fetchone()
            for change in ("omit", "alter", "pending", "refusal"):
                data = json.loads(original)
                if change == "omit":
                    data["declarations"].clear()
                elif change == "alter":
                    data["declarations"][0]["reply"]["decisions"][0]["disposition"] = "SUPPORTED"
                elif change == "pending":
                    data["declarations"][0]["confirmed"] = False
                else:
                    data["deliveries"][-1] = "RECEIVED"
                seal = pair.client.checkpoint(raw, encode(data), count)
                with db:
                    db.execute("UPDATE inbox SET journal=?,seal=?", (encode(data), seal))
                self.run_tool(error=True, **{"checkpoint-sha256": seal})
                self.assertFalse(self.archive.exists())


if __name__ == "__main__":
    unittest.main()
