"""Exercise a governed producer and a disconnected synthetic recipient."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

import test_track_a_profiles as fixture

COMMAND = (fixture.pilot.BIN / "syneqis-governed-feed" if fixture.INSTALLED else
           fixture.ROOT / "product/exchange/api/governed_feed.py")
NOW = "2030-01-02T00:00:00.000Z"


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value))


class GovernedFeed(unittest.TestCase):
    def setUp(self):
        self.source = fixture.Profile()
        self.addCleanup(self.source.doCleanups)
        self.source.setUp()
        self.root = self.source.root
        self.keys = self.root / "private"
        self.keys.write_bytes(os.urandom(32))
        self.keys.chmod(0o600)
        self.grant = self.root / "grant"
        self.share()
        self.receipts = self.root / "receipts"
        self.receipts.mkdir()

    def share(self, name="peer-a", view="CONTROLS"):
        write(self.grant, dict(schema="track-a/sharing/2", profile_sha256=self.source.options[3],
                               seed_sha256=pin(self.keys), recipient=name, tenant="tenant-a",
                               workspace="lab-a", audience="review-lab", purpose="execution-review", view=view))

    def call(self, name, *args, peer="peer-a", workspace="lab-a", at=NOW, refuse=False):
        cmd = [sys.executable, "-IB", COMMAND, name, "--recipient", peer, "--workspace", workspace]
        if name != "publish":
            cmd.extend(["--at", at])
        result = subprocess.run([*cmd, *args], capture_output=True, timeout=90)
        if refuse:
            self.assertEqual(result.returncode, 20, (result.stdout[:100], result.stderr[:100]))
            self.assertNotIn(b"Traceback", result.stderr)
            self.assertEqual(result.stdout, b"")
            return
        self.assertEqual(result.returncode, 0, result.stderr[:400])
        return json.loads(result.stdout)

    def publish(self, name, *options, **kwargs):
        source = self.source
        output = self.root / name
        result = self.call("publish", "--work", source.work, *source.options,
                           "--inbox-sha256", pin(source.work / "inbox.sqlite"),
                           "--outbox-sha256", pin(source.work / "outbox.sqlite"),
                           "--authority-db", source.authority, "--authority-sha256", pin(source.authority),
                           "--grant", self.grant, "--grant-sha256", pin(self.grant),
                           "--seed", self.keys, "--out", output, *options, **kwargs)
        if result:
            path = output / "record.json"
            self.assertEqual(result["feed_sha256"], pin(path))
            return ["--feed", path, "--feed-sha256", pin(path)]
        self.assertFalse(output.exists())

    def prepare(self):
        source = self.source
        first = source.capture()
        source.command("deliver")
        source.ack = source.command("status")[0]["ack_sha256"]
        source.sessions = source.provision()
        register = source.govern("submitter", "REGISTERED")
        self.review = source.govern("reviewer", "REVIEWED", fixture.profiles.digest(register))
        return first

    def test_two_disclosures_one_execution_and_separate_audience(self):
        source = self.source
        observation = self.prepare()
        source.capture("one-limited", "--source-anchor-sha256", observation["anchors"], "--withhold", "review")
        source.capture("two")
        source.capture("outside", scenario="refuse")
        source.command("deliver")
        first_authority = source.authority
        source.provision("lab-b")
        authority = ["--authority-db", first_authority, "--authority-sha256", pin(first_authority)]
        self.publish("missing", refuse=True)
        full = self.publish("scoped", *authority)
        self.assertEqual(full, self.publish("scoped", *authority))
        limited = self.call("read", *full)
        self.assertEqual((limited["events"], len(limited["current"]), limited["distinct_executions"]), (5, 3, 2))
        one, second, third = limited["current"]
        self.assertEqual(one["evidence"]["execution"], second["evidence"]["execution"])
        self.assertNotEqual(one["case"], second["case"])
        self.assertNotEqual(one["evidence"]["execution"], third["evidence"]["execution"])
        self.assertEqual(second["evidence"]["controls"]["E015"]["gaps"], {"review": "WITHHELD"})
        self.assertNotIn("observed", one["evidence"])
        raw = full[1].read_text()
        for value in (source.ack, "one-limited", "outside", "lab-b", "RQ-017", "lab-owner-two",
                      "reviewer", "submitter", "actor", "authorization", "source_receipt", "ledger_head",
                      "Reviewed synthetic sample", fixture.PROFILE_PIN):
            self.assertNotIn(value, raw)
        self.call("read", *full, workspace="lab-b", refuse=True)
        self.call("read", *full, peer="peer-b", refuse=True)
        self.publish("wider", *authority, peer="peer-b", refuse=True)
        self.share("peer-b", "OBSERVATION")
        other = self.publish("other", *authority, peer="peer-b")
        recipient = self.call("read", *other, peer="peer-b")
        self.assertEqual(recipient["current"][0]["evidence"]["observed"]["calls"], 1)
        self.assertNotIn(one["case"], other[1].read_text())
        self.assertNotIn(one["evidence"]["execution"], other[1].read_text())

    def test_assessment_is_detached_and_remains_historical_after_challenge_and_correction(self):
        first = self.prepare()
        feed = self.publish("first")
        summary = self.call("read", *feed)
        reviewed, = summary["current"]
        self.assertEqual(reviewed["local_state"], "REVIEWED")
        identity = reviewed["event_id"]
        reply = ["--event-id", identity, "--receipts", self.receipts]
        response = self.call("respond", *feed, *reply, "--delivery", "RECEIVED")
        self.assertEqual(response, self.call("respond", *feed, *reply, "--delivery", "RECEIVED"))
        self.call("respond", *feed, *reply, "--delivery", "REFUSED", refuse=True)
        receipt = self.receipts / identity / "record.json"
        self.assertEqual(response["receipt_sha256"], pin(receipt))
        retained = ["--event-id", identity, "--receipt", receipt, "--receipt-sha256", pin(receipt)]
        clean = self.call("reconcile", *feed, *retained)
        self.assertIsNone(clean["recipient_declaration"])
        self.assertFalse(clean["authority_granted"])
        malformed = self.root / "malformed"
        write(malformed, dict(json.loads(receipt.read_bytes()), authority_granted=0))
        self.call("reconcile", *feed, "--event-id", identity, "--receipt", malformed,
                  "--receipt-sha256", pin(malformed), refuse=True)
        assessment = self.root / "assessment"
        write(assessment, dict(schema="track-a/declared-disposition/2", event_id=identity,
                               reviewer="peer-assessor", receipt_sha256=pin(receipt),
                               control="E015", disposition="ADVERSE"))
        declaration = ["--assessment", assessment, "--assessment-sha256", pin(assessment)]
        observed = self.call("reconcile", *feed, *retained, *declaration)
        self.assertFalse(observed["recipient_declaration"]["historical_only"])
        self.assertFalse(observed["recipient_declaration"]["reviewer_authenticated"])
        self.assertEqual(observed["partner_assessment"], "NOT_ASSESSED")
        expired = self.call("reconcile", *feed, *retained, *declaration, at=summary["expires_at"])
        self.assertEqual(expired["validity"], "EXPIRED")
        self.assertTrue(expired["recipient_declaration"]["historical_only"])
        self.call("reconcile", *feed, *retained, *declaration[:-1], "0"*64, refuse=True)
        source = self.source
        source.govern("reviewer", "CHALLENGED", fixture.profiles.digest(self.review))
        source.command("project", "--id", "one", "--revision", "2", "--previous", first["intent"],
                       "--anchor-sha256", first["anchors"], "--withhold", "observer")
        source.command("deliver")
        newer = self.publish("correction")
        earlier = ["--previous", feed[1], "--previous-sha256", feed[3]]
        history = self.call("reconcile", *newer, *retained, *declaration, *earlier)
        self.assertTrue(history["recipient_declaration"]["historical_only"])
        self.assertFalse(history["latest_for_case"])
        item, = self.call("read", *newer, *earlier)["current"]
        self.assertEqual((item["local_state"], item["revision"]), ("DELIVERY", 2))
        self.assertEqual(item["case"], reviewed["case"])
        self.assertEqual(item["evidence"]["intake"], "PENDING")
        self.call("read", *feed, "--previous", newer[1], "--previous-sha256", newer[3], refuse=True)
        identity = item["event_id"]
        other = self.call("respond", *newer, "--receipts", self.receipts,
                          "--event-id", identity, "--delivery", "REFUSED")
        returned = ["--event-id", identity, "--receipt", self.receipts / identity / "record.json",
                    "--receipt-sha256", other["receipt_sha256"]]
        self.assertEqual(self.call("reconcile", *newer, *returned)["delivery"], "REFUSED")
        self.call("reconcile", *newer, *returned, *declaration, refuse=True)
        self.call("reconcile", *newer, "--event-id", identity, *retained[2:], refuse=True)

    def test_additional_witness_is_required_even_when_all_event_ids_are_recomputed(self):
        source = self.source
        source.example["controls"]["B006"]["requires"].append("review")
        source.select(source.example)
        self.share()
        source.capture("one", "--withhold", "review")
        source.command("deliver")
        source.provision()
        feed = self.publish("extended")
        record = json.loads(feed[1].read_bytes())
        item, = record["events"]
        self.assertIn("review", record["required_witnesses"]["B006"])
        self.assertEqual(item["evidence"]["controls"]["B006"]["gaps"], {"review": "WITHHELD"})
        header = fixture.profiles.digest({k: v for k, v in record.items() if k != "events"})
        identity = item.pop("event_id")
        self.assertEqual(identity, fixture.profiles.digest([header, 1, item]))
        item["evidence"]["controls"]["B006"] = dict(behavior="PASS", sufficiency="SUFFICIENT", gaps={})
        item["event_id"] = fixture.profiles.digest([header, 1, item])
        invalid = self.root / "invalid"
        write(invalid, record)
        self.call("read", "--feed", invalid, "--feed-sha256", pin(invalid), refuse=True)

    def test_pins_scope_and_lineage_are_checked_before_a_response(self):
        self.prepare()
        self.keys.chmod(0o644)
        self.publish("insecure", refuse=True)
        self.keys.chmod(0o600)
        self.publish("swapped", "--inbox-sha256", "0" * 64, refuse=True)
        current = self.publish("original")
        self.call("read", *current[:-1], "0" * 64, refuse=True)
        payload = json.loads(current[1].read_bytes())
        bad = self.root / "changed"
        for mutate in (lambda p: p.update(authority_granted=True), lambda p: p["events"].pop(0),
                       lambda p: p["events"][1].update(previous=None), lambda p: p.update(view="OBSERVATION"),
                       lambda p: p.update(expires_at="2099-01-01T00:00:00.001Z"),
                       lambda p: p["required_witnesses"]["B006"].append("owner"),
                       lambda p: p["events"][0]["evidence"].update(actor="canary")):
            item = deepcopy(payload)
            mutate(item)
            write(bad, item)
            self.call("respond", "--feed", bad, "--feed-sha256", pin(bad),
                      "--receipts", self.receipts, "--event-id", payload["events"][-1]["event_id"],
                      "--delivery", "RECEIVED", refuse=True)
            self.assertEqual(list(self.receipts.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
