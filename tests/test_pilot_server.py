"""Local v2 service over complete synthetic case histories."""
from contextlib import closing
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import select
import sqlite3
import subprocess
import sys
import tempfile
import unittest

API = Path(__file__).resolve().parents[1] / "product/exchange/api"
sys.path.insert(0, str(API))
import pilot_store
from contract import TESTS, digest, encode

COMMAND = (Path(os.environ["SYNEQIS_BIN_DIR"]) / "syneqis-pilot-server"
           if "SYNEQIS_BIN_DIR" in os.environ else API / "pilot_server.py")


def fixture():
    feed = dict(schema="track-a/governed-feed/2", channel=digest("channel"), recipient="peer-a",
                workspace="lab-a", audience="review-lab", purpose="execution-review", view="CONTROLS",
                edition="AIUC-1-LOCAL-PILOT-1", version=1, expires_at="2099-01-01T00:00:00.000Z",
                tests={code: test for code, (test, _) in TESTS.items()},
                required_witnesses={code: sorted(roles) for code, (_, roles) in TESTS.items()},
                authority_granted=False, partner_assessment="NOT_ASSESSED", retention="UNOBSERVED", events=[])
    for change in ("DELIVERY", "REGISTERED", "REVIEWED"):
        append(feed, change)
    return feed


def append(feed, change, case="one", execution="demo"):
    previous = next((e for e in reversed(feed["events"]) if e["case"] == digest(case)), {})
    event = dict(case=digest(case), change=change, previous=previous.get("event_id"),
                 revision=previous.get("revision", 0) + int(change == "DELIVERY"),
                 basis=digest(["basis", len(feed["events"])]))
    if change == "DELIVERY":
        event["evidence"] = dict(execution=digest(execution), intake="RECEIVED",
                                 controls={code: dict(behavior="PASS", sufficiency="SUFFICIENT", gaps={})
                                           for code in TESTS})
    header = digest({k: v for k, v in feed.items() if k != "events"})
    event["event_id"] = digest([header, len(feed["events"]) + 1, event])
    feed["events"].append(event)
    return event


class PilotServer(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "state"
        self.feed = fixture()
        self.plan = pilot_store.pilot.example(self.feed, "2000-01-01T00:00:00.000Z", "loopback-feed-v2")
        self.tokens = {}
        for role in ("intake", "reviewer"):
            self.replace(role, secrets.token_hex(32))
        self.cmd = [sys.executable, "-IB", COMMAND]
        self.proc = None
        self.addCleanup(self.stop)

    def replace(self, role, value):
        path = self.root / role
        path.write_text(value + "\n")
        path.chmod(0o600)
        self.tokens[role] = value

    def start(self, refused=False, more=()):
        self.stop()
        self.raw = encode(self.feed) + b"\n"
        self.pin = hashlib.sha256(self.raw).hexdigest()
        self.mapping = digest(self.plan)
        (self.root / "feed").write_bytes(self.raw)
        (self.root / "plan").write_bytes(encode(self.plan))
        args = [*self.cmd, "serve", "--port", "0", "--state", self.state,
                "--feed", self.root / "feed", "--feed-sha256", self.pin,
                "--mapping", self.root / "plan", "--mapping-sha256", self.mapping,
                "--workspace", "lab-a", "--recipient", "peer-a",
                "--intake-token", self.root / "intake", "--reviewer-token", self.root / "reviewer", *more]
        if refused:
            self.assertRefused(args)
            return
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertTrue(select.select([self.proc.stdout], [], [], 10)[0])
        line = self.proc.stdout.readline()
        if not line:
            self.fail(self.proc.communicate(timeout=5))
        marker = json.loads(line)
        self.port = marker["port"]
        self.assertEqual(marker, dict(port=self.port, feed_sha256=self.pin, mapping_sha256=self.mapping))

    def assertRefused(self, args):
        result = subprocess.run(args, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 20, result.stderr)
        self.assertFalse(result.stdout)
        self.assertNotIn(b"Traceback", result.stderr)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.communicate(timeout=5)
            self.proc = None

    def audit(self):
        self.stop()
        return json.loads(subprocess.check_output([*self.cmd, "audit", "--state", self.state], timeout=10))

    def request(self, path="/v2/status", role="intake", body=None, expect=200, headers=None):
        auth = {"Authorization": "Bearer " + self.tokens[role], "X-Feed-SHA256": self.pin,
                "X-Mapping-SHA256": self.mapping, "Content-Type": "application/json"}
        auth.update(headers or {})
        if isinstance(body, dict):
            body = encode(body)
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=5)) as client:
            client.request("GET" if body is None else "PUT", path, body=body, headers=auth)
            result = client.getresponse()
            raw = result.read()
            self.assertEqual(result.status, expect, raw[:150])
            self.assertEqual(result.getheader("Cache-Control"), "no-store")
            if expect == 200:
                self.assertEqual(result.getheader("X-Feed-SHA256"), self.pin)
                self.assertEqual(result.getheader("X-Mapping-SHA256"), self.mapping)
                self.assertEqual(result.getheader("X-Pilot-Role"), role)
                if path == "/v2/evidence":
                    self.assertEqual(raw, self.raw)
                if body:
                    self.assertEqual(json.loads(raw), dict(record_sha256=digest(json.loads(body)),
                                                          **pilot_store.LIMITS))
            else:
                self.assertEqual(set(json.loads(raw)), {"error"})
            return json.loads(raw)

    def receipt(self, index, delivery="RECEIVED"):
        return pilot_store.wire.receipt(self.feed, self.feed["events"][index], delivery)

    def send(self, index, delivery="RECEIVED", **kw):
        receipt = self.receipt(index, delivery)
        return self.request(f"/v2/evidence/{receipt['event_id']}/receipt", body=receipt, **kw)

    def declaration(self, rows=(2,)):
        return dict(schema="track-a/pilot-return/1", mapping_sha256=self.mapping,
                    feed_sha256=self.pin, reviewer=self.plan["target"]["reviewer"],
                    decisions=[dict(execution=digest("demo"), target="fictional-b006", disposition="ADVERSE",
                                    receipts=[self.receipt(index) for index in rows])])

    def review(self, body, role="reviewer", **kw):
        return self.request("/v2/reviews/" + digest("demo") + "/fictional-b006", role, body, **kw)

    def test_delivery_order_restart_conflicts_and_replay(self):
        self.start()
        self.assertEqual(self.request("/v2/evidence", "reviewer"), self.feed)
        self.assertEqual(self.request(), dict(receipts=[], reviews=[], declaration_count=0,
                                              declaration_head=digest([]), **pilot_store.LIMITS))
        self.send(1, expect=409)
        self.review(self.declaration(), expect=409)
        ack = self.send(0)
        self.start()
        self.assertEqual(ack, self.send(0))
        self.send(0, "REFUSED", expect=409)
        self.send(1)
        self.send(2)
        declaration = self.declaration()
        first = self.review(declaration)
        self.assertEqual(first, self.review(json.dumps(declaration, indent=2)))
        self.assertEqual(self.request("/v2/status", "reviewer"),
                         dict(receipts=[digest(self.receipt(i)) for i in range(3)],
                              reviews=[digest(declaration)], declaration_count=1,
                              declaration_head=digest([digest([]), digest(declaration)]), **pilot_store.LIMITS))
        declaration["decisions"][0]["disposition"] = "SUPPORTED"
        self.review(declaration, expect=409)
        checkpoint = self.audit()
        self.assertEqual(checkpoint["pending"], 0)
        self.assertEqual(checkpoint["declaration_count"], 1)
        self.start()
        self.assertEqual(self.audit(), checkpoint)

    def test_scope_windows_and_installation(self):
        for flag, value in [("--workspace", "lab-b"), ("--recipient", "elsewhere"),
                            ("--mapping-sha256", "a" * 64), ("--feed-sha256", "b" * 64),
                            ("--intake-token", self.root / "reviewer")]:
            self.start(refused=True, more=(flag, value))
        self.plan["target"]["interface"] = "offline-feed-v2"
        self.start(refused=True)
        self.plan["target"]["interface"] = "loopback-feed-v2"
        self.plan["valid_until"] = "2001-01-01T00:00:00.000Z"
        self.start(refused=True)
        self.assertFalse(self.state.exists())

    def test_detached_head_required_before_updates_and_detects_replaced_state(self):
        self.start(refused=True, more=("--previous-head", "0"*64))
        self.assertFalse(self.state.exists())
        self.start()
        self.assertRefused([*self.cmd, "audit", "--state", self.state])
        prior = self.audit()
        self.start(more=("--previous-head", prior["head"]))
        self.send(0)
        latest = self.audit()
        self.assertNotEqual(prior["head"], latest["head"])
        append(self.feed, "CHALLENGED")
        self.start(refused=True, more=("--previous-head", prior["head"]))
        self.assertEqual(self.audit(), latest)
        self.start(more=("--previous-head", latest["head"]))
        self.assertEqual(len(self.request()["receipts"]), 1)
        self.state.rename(self.root / "retained")
        self.request(expect=503)
        self.start(refused=True, more=("--previous-head", latest["head"]))
        self.assertFalse(self.state.exists())

    def test_different_roles_and_retired_tokens(self):
        self.start()
        self.request(headers={"Authorization": "Bearer " + "0"*64}, expect=401)
        self.request(headers={"X-Feed-SHA256": "0"*64}, expect=412)
        self.request(headers={"X-Mapping-SHA256": "0"*64}, expect=412)
        self.send(0, role="reviewer", expect=403)
        self.review(self.declaration(), role="intake", expect=403)
        old = self.tokens["intake"]
        self.replace("intake", secrets.token_hex(32))
        self.request(headers={"Authorization": "Bearer " + old}, expect=401)
        self.start()
        self.request(headers={"Authorization": "Bearer " + old}, expect=401)
        self.send(0)
        before = self.audit()
        self.replace("reviewer", old)
        append(self.feed, "CHALLENGED")
        self.start(refused=True)
        self.assertEqual(self.audit(), before)
        self.replace("reviewer", secrets.token_hex(32))
        self.start()
        self.assertEqual(len(self.request()["receipts"]), 1)

    def test_refusal_challenge_correction_and_historical_returns(self):
        self.start()
        self.send(0, "REFUSED")
        self.send(1)
        self.send(2)
        self.review(self.declaration(), expect=409)
        for change in ("DELIVERY", "REGISTERED", "REVIEWED"):
            append(self.feed, change)
        self.start()
        for index in range(3, 6):
            self.send(index)
        previous = self.declaration((5,))
        self.review(previous)
        append(self.feed, "CHALLENGED")
        self.start()
        self.assertEqual(self.request()["reviews"], [])
        self.send(6)
        self.review(previous, expect=409)
        self.review(self.declaration((5,)), expect=409)
        self.review(self.declaration((6,)), expect=409)
        report = self.audit()
        self.assertEqual((report["declaration_count"], report["declarations_at_latest_cut"]), (1, 0))
        self.assertEqual(report["refused"], 1)
        self.assertEqual(report["declaration_head"], digest([digest([]), digest(previous)]))
        self.feed["events"].pop()
        self.start(refused=True)
        append(self.feed, "WITHDRAWN")
        append(self.feed, "DELIVERY")
        self.start(refused=True)
        self.assertEqual(self.audit(), report)

    def test_grouped_evidence_requires_every_current_import(self):
        for change in ("DELIVERY", "REGISTERED", "REVIEWED"):
            append(self.feed, change, "sibling")
        self.start()
        for i in range(6):
            self.send(i)
        rows = sorted((2, 5), key=lambda i: self.feed["events"][i]["case"])
        reply = self.declaration(rows)
        self.review(self.declaration(), expect=409)
        self.review(self.declaration(reversed(rows)), expect=409)
        reply["reviewer"] = "another-reviewer"
        self.review(reply, expect=409)
        self.review(self.declaration(rows))

    def test_strict_requests_and_store_loss(self):
        self.start()
        self.request(headers={"Origin": "null"}, expect=400)
        self.request("/v2/evidence?filter=bad", expect=400)
        self.request("/v2/missing", expect=404)
        self.send(0, headers={"Content-Type": "text/plain"}, expect=415)
        path = "/v2/evidence/" + self.feed["events"][0]["event_id"] + "/receipt"
        self.request(path, body=b" " * 4097, expect=413)
        self.request(path, body=b'{"delivery":"a","delivery":"b"}', expect=400)
        self.request(path, body=dict(self.receipt(0), authority_granted=0), expect=400)
        self.request(path, body=self.receipt(1), expect=400)
        self.send(0)
        with closing(sqlite3.connect(self.state / "pilot.sqlite")) as db:
            db.execute("DELETE FROM history WHERE kind='receipt'")
            db.commit()
        self.request(expect=503)
        self.start(refused=True)
        self.assertRefused([*self.cmd, "audit", "--state", self.state])


if __name__ == "__main__":
    unittest.main()
