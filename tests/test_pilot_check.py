"""Follow the scoped recipient contract, including later challenges and omissions."""
from copy import deepcopy
import json
import subprocess
import sys
import unittest

import test_governed_feed as feed

fixture = feed.fixture
COMMAND = (fixture.pilot.BIN / "syneqis-pilot-check" if fixture.INSTALLED else
           fixture.ROOT / "product/exchange/pilot/check.py")


class PilotMapping(unittest.TestCase):
    def setUp(self):
        self.channel = feed.GovernedFeed()
        self.addCleanup(self.channel.doCleanups)
        self.channel.setUp()
        self.root = self.channel.root
        self.first = self.channel.prepare()
        self.data = self.channel.publish("feed")
        self.mapping = self.root / "mapping"
        self.plan = self.call("example", "--valid-from", "2030-01-01T00:00:00.000Z")
        feed.write(self.mapping, self.plan)

    def call(self, action, *extra, expected=0, at=feed.NOW, data=None):
        args = [sys.executable, "-IB", COMMAND, action, "--recipient", "peer-a", "--workspace", "lab-a",
                *(data or self.data)]
        if action == "compare":
            args.extend(["--at", at, "--mapping", self.mapping, "--mapping-sha256", feed.pin(self.mapping)])
        result = subprocess.run([*args, *extra], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, expected, result.stderr[:250])
        if expected == 20:
            self.assertFalse(result.stdout)
            self.assertNotIn(b"Traceback", result.stderr)
            return
        return json.loads(result.stdout)

    def test_declaration_bound_to_distinct_review_and_original_import(self):
        report = self.call("compare")
        self.assertEqual(report["held"], 0)
        self.assertEqual(len(report["comparisons"]), 3)
        row = report["comparisons"][0]
        event = row["records"][0]["event_id"]
        self.channel.call("respond", *self.data, "--event-id", event, "--delivery", "RECEIVED",
                          "--receipts", self.channel.receipts)
        receipt = json.loads((self.channel.receipts / event / "record.json").read_bytes())
        reply = self.root / "reply"
        declaration = dict(schema="track-a/pilot-return/1", mapping_sha256=feed.pin(self.mapping),
                           feed_sha256=self.data[-1], reviewer=self.plan["target"]["reviewer"],
                           decisions=[dict(execution=row["execution"], target=row["target"],
                                           disposition="ADVERSE", receipts=[receipt])])

        def compare(expected):
            feed.write(reply, declaration)
            return self.call("compare", "--reply", reply, "--reply-sha256", feed.pin(reply), expected=expected)

        reply_report = compare(0)
        self.assertEqual(reply_report["comparisons"][0]["recipient_declaration"], "ADVERSE")
        self.assertNotIn("recipient_declaration", reply_report["comparisons"][1])
        self.assertFalse(reply_report["reviewer_authenticated"])
        self.assertEqual(reply_report["partner_assessment"], "NOT_ASSESSED")
        declaration["decisions"] *= 2
        compare(20)
        declaration["decisions"].pop()
        receipt["delivery"] = "REFUSED"
        compare(20)
        receipt["delivery"] = "RECEIVED"
        declaration["reviewer"] = "another-reviewer"
        compare(20)
        declaration["reviewer"] = self.plan["target"]["reviewer"]
        source = self.channel.source
        source.govern("reviewer", "CHALLENGED", fixture.profiles.digest(self.channel.review))
        new = self.channel.publish("changed")
        previous = ["--previous", self.data[1], "--previous-sha256", self.data[3]]
        challenged = self.call("compare", *previous, expected=10, data=new)
        self.assertTrue(all(r["holds"] == ["CHALLENGED"] for r in challenged["comparisons"]))
        self.data = new
        compare(20)
        declaration["feed_sha256"] = new[-1]
        compare(20)

    def test_plan_window_exclusions_and_substitution(self):
        for path, key, value in [
                (["target"], "reviewer", "example-service"), (["source"], "version", True),
                (["source"], "view", "OBSERVATION"), (["source"], "channel", "0"*64),
                ([], "grant_order", "LIFECYCLE_FIRST"), ([], "assessment_owner", "SOURCE"),
                (["controls", "D003"], "target", "fictional-b006"),
                (["controls", "D003"], "applicability", "EXCLUDED"),
                (["controls", "D003"], "witnesses", ["owner"]),
                (["controls", "D003"], "test", "effective-authority/v1")]:
            with self.subTest(key=key):
                altered = deepcopy(self.plan)
                part = altered
                for item in path:
                    part = part[item]
                part[key] = value
                feed.write(self.mapping, altered)
                self.call("compare", expected=20)
        self.plan["controls"]["D003"].update(applicability="EXCLUDED", exclusion="outside-scope")
        self.plan["valid_until"] = "2030-01-03T00:00:00.000Z"
        feed.write(self.mapping, self.plan)
        self.assertEqual(self.call("compare", expected=10, at=self.plan["valid_from"])["held"], 1)
        self.assertEqual(self.call("compare", expected=10, at=self.plan["valid_until"])["held"], 3)

    def test_duplicates_and_gaps_do_not_produce_extra_claims(self):
        src = self.channel.source
        src.capture("one-limited", "--source-anchor-sha256", self.first["anchors"], "--withhold", "review")
        src.command("deliver")
        report = self.call("compare", data=self.channel.publish("limited"), expected=10)
        self.assertEqual((report["executions"], report["held"]), (1, 3))
        self.assertEqual(len(report["comparisons"]), 3)
        for row in report["comparisons"]:
            self.assertEqual(len(row["records"]), 2)
            self.assertIn("UNREVIEWED", row["holds"])
        self.assertIn("INCOMPLETE", report["comparisons"][2]["holds"])
