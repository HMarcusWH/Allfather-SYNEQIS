"""Readiness, exact inventory checks and a stopped profile upgrade through the installed CLIs."""
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REF = Path(__file__).resolve().parents[1] / "product/exchange/reference"
if "SYNEQIS_INSTALL" in os.environ:
    REF = Path(os.environ["SYNEQIS_INSTALL"]).resolve() / "share/syneqis/reference"
sys.path.insert(0, str(REF))
import connection
import demo
import integration_ops as ops
from integration_profile import load_profile
from reference_contract import examples, sample
from reference_journal import Journal, LIMIT
from reference_wire import canonical, decode
sys.path.pop(0)

ZERO = "0" * 64


class Operations(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.db = self.path / "observations.sqlite"
        self.roles = self.path / "roles.json"
        self.config = self.path / "connection.json"
        self.inventory = self.path / "inventory.json"
        service = demo.session(self.db)
        self.server = service.__enter__()
        self.addCleanup(service.__exit__, None, None, None)
        self.j = self.server.journal
        self.roles.write_bytes(canonical(self.server.tokens))
        self.roles.chmod(0o600)

    def call(self, name, body=None, status=200, role="intake", **headers):
        common = {"Content-Type": "application/json", "X-Feed-SHA256": self.j.feed.pin,
                  "X-Pilot-Channel": self.j.feed.channel,
                  "Authorization": "Bearer " + self.server.tokens[role]} if role else {}
        raw = body if body is None or isinstance(body, bytes) else canonical(body)
        with closing(HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)) as peer:
            peer.request("GET" if body is None else "POST", ops.OPS + "/" + name, raw, {**common, **headers})
            with peer.getresponse() as response:
                data = decode(response.read())
                self.assertEqual(response.status, status, data)
                return data

    def cli(self, action, *args, expected="READY"):
        cmd = [sys.executable, "-IB", REF / "connection.py", action, "--config", self.config,
               "--role-file", self.roles]
        if action == "setup":
            cmd += ["--port", str(self.server.server_port), "--feed-sha256", self.j.feed.pin,
                    "--channel", self.j.feed.channel]
        if action == "reconcile":
            cmd += ["--inventory", self.inventory]
        proc = subprocess.run([*cmd, *args], cwd=self.path, capture_output=True, timeout=20)
        self.assertEqual(proc.stderr, b"")
        for value in self.server.tokens.values():
            self.assertNotIn(value.encode(), proc.stdout)
        result = decode(proc.stdout)
        self.assertEqual(result["result"], expected, result)
        self.assertEqual(proc.returncode, int(expected not in ("READY", "MATCH")))
        return result

    def test_public_discovery_and_scope(self):
        self.assertEqual(self.call("health", role=None), {"status": "UP"})
        spec = self.call("openapi.json", role=None)
        self.assertEqual(spec, decode((REF / "operations-openapi.json").read_bytes()))
        self.assertEqual(len(spec["paths"]), 6)
        regenerated = subprocess.check_output([sys.executable, "-IB", REF / "integration_ops.py"], cwd=self.path)
        self.assertEqual(regenerated, (REF / "operations-openapi.json").read_bytes())
        for path, method in ops.METHODS.items():
            body = None if method == "GET" else {}
            self.call(path, body, 401, role=None)
            self.call(path, body, 409, **{"X-Feed-SHA256": ZERO})
            self.call(path, body, 403, **{"X-Pilot-Channel": ZERO})
        self.call("ready", {}, 404)
        self.call("reconcile", status=404)
        self.call("negotiate", b'{"offers":[],"offers":[]}', 400)
        self.call("reconcile", b"", 413, **{"Content-Length": "524289"})

    def test_contract_negotiation_requires_both_version_and_digest(self):
        offer = self.server.offer
        unknown = dict(offer, version="2.0.0")
        body = dict(offers=[unknown, offer], profile_sha256=None)
        self.assertEqual(self.call("negotiate", body)["selected"], offer)
        for bad in (unknown, dict(offer, contract_sha256=ZERO)):
            self.assertEqual(self.call("negotiate", dict(body, offers=[bad]), 409)["error"],
                             "NO_COMPATIBLE_CONTRACT")
        self.call("negotiate", dict(body, profile_sha256=ZERO), 409)
        for bad in ([], [offer, offer], [dict(offer, version="1x0x0")], [dict(offer, contract_sha256=42)]):
            self.call("negotiate", dict(body, offers=bad), 422)
        self.assertEqual(self.j.size, 1)

    @unittest.skipUnless(importlib.util.find_spec("jsonschema"), "Optional Draft 2020-12 validation")
    def test_operational_responses_follow_the_published_contract(self):
        from jsonschema import Draft202012Validator, FormatChecker
        contract = decode((REF / "operations-openapi.json").read_bytes())
        for model in contract["components"]["schemas"].values():
            Draft202012Validator.check_schema(model)
        self.j.submit(1, examples()[1])
        entries = {"negotiate": dict(offers=[self.server.offer], profile_sha256=None),
                   "reconcile": dict(journal_sha256=ZERO, current=[])}
        for path, operation in contract["paths"].items():
            name = path.rsplit("/", 1)[-1]
            method, spec = next(iter(operation.items()))
            entry = entries.get(name)
            def validate(section, value):
                model = section["content"]["application/json"]["schema"]
                root = dict(model, components=contract["components"])
                Draft202012Validator(root, format_checker=FormatChecker()).validate(value)
            if method == "post":
                validate(spec["requestBody"], entry)
            validate(spec["responses"]["200"], self.call(name, entry))
        self.j.size = LIMIT
        validate(contract["paths"][ops.OPS + "/ready"]["get"]["responses"]["503"],
                 self.call("ready", status=503))

    def test_refuse_contradictory_diagnostics_and_partial_conformance_report(self):
        self.cli("setup")
        session = connection.Connection(decode(self.config.read_bytes()), self.roles)
        inspected = session.inspect()
        call = session.request
        def inconsistent(name, role=None, body=None):
            data = call(name, role, body)
            if role == "reviewer" and name in ("ready", "diagnostics"):
                data["slots_left"] -= 1
            return data
        with patch.object(session, "request", side_effect=inconsistent), self.assertRaises(connection.Refused):
            session.inspect()
        invalid = dict(result="PASS", scope="LOCAL_SYNTHETIC", authority_granted=False,
                       partner_assessment="NOT_ASSESSED", channel=self.j.feed.channel, feed_sha256=self.j.feed.pin,
                       journal_sha256=self.j.tip, contract_sha256=connection.CONTRACT_SHA256,
                       current=[], receipts={}, resources=0, history=[])
        with self.assertRaises(ValueError):
            session.reconcile(inspected, invalid)

    def test_readiness_distinguishes_clock_capacity_and_expiry(self):
        self.assertTrue(self.call("ready")["ready"])
        self.j.size = LIMIT
        self.assertEqual(self.call("ready", status=503)["reasons"], ["JOURNAL_FULL"])
        self.j.size = 1
        self.j.clock = lambda: self.j.feed.header["expires_at"]
        self.assertEqual(self.call("ready", status=503)["reasons"], ["FEED_EXPIRED"])
        self.assertFalse(self.call("diagnostics")["ready"])
        self.j.clock = lambda: "2000-01-01T00:00:00.000Z"
        self.assertEqual(self.call("ready", status=503)["error"], "JOURNAL_UNAVAILABLE")
        self.assertEqual(self.call("health", role=None), {"status": "UP"})

    def test_external_change_halts_diagnostics(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM log")
        self.call("ready", status=503)
        self.call("diagnostics", status=503)
        self.cli("setup", expected="REFUSED")
        self.assertFalse(self.config.exists())

    def test_connection_pins_rechecked_without_storing_tokens(self):
        self.cli("setup", "--profile-sha256", ZERO, expected="REFUSED")
        self.cli("setup", "--expect-head", ZERO, expected="REFUSED")
        self.assertFalse(self.config.exists())
        self.cli("setup", "--expect-head", self.j.tip)
        original = self.config.read_bytes()
        for value in self.server.tokens.values():
            self.assertNotIn(value.encode(), original)
        self.cli("setup", expected="REFUSED")
        self.assertEqual(original, self.config.read_bytes())
        self.cli("check")
        client = connection.open_client(self.config, self.roles, self.j.tip)
        self.assertEqual(client.submit(1, examples()[1]).status, 201)
        self.roles.chmod(0o644)
        self.cli("check", expected="REFUSED")
        self.roles.chmod(0o600)
        cfg = decode(original)
        cfg["contract"]["version"] = "0.1.0"
        self.config.write_bytes(canonical(cfg))
        self.cli("check", expected="REFUSED")

    def test_reconcile_checks_full_set_role_history_and_current_holds(self):
        self.cli("setup")
        rows = examples()
        _, first = self.j.submit(1, rows[1])
        _, second = self.j.submit(2, rows[2])
        prior = second["receipt_sha256"]
        inventory = dict(journal_sha256=self.j.tip, current=ops.items({
            ("IP-001", first["receipt_sha256"]), ("IP-002", prior)}))
        self.inventory.write_bytes(canonical(inventory))
        self.cli("reconcile", expected="MATCH")
        self.call("reconcile", inventory, 422)  # mixed roles
        self.call("reconcile", dict(inventory, current=[inventory["current"][0]] * 2), 422)
        self.assertNotIn(prior, json.dumps(self.call("diagnostics")))
        wrong_head = dict(inventory, journal_sha256=ZERO)
        self.inventory.write_bytes(canonical(wrong_head))
        self.assertFalse(self.cli("reconcile", expected="MISMATCH")["head_matches"])
        updated = dict(rows[2], previous_sha256=prior, version=2,
                       payload=dict(rows[2]["payload"], disposition="ADVERSE"))
        _, review = self.j.submit(2, updated)
        head = self.j.tip
        inventory["journal_sha256"] = head
        self.inventory.write_bytes(canonical(inventory))
        drift = self.cli("reconcile", expected="MISMATCH")["roles"]["reviewer"]
        self.assertEqual(drift["missing"], [inventory["current"][1]])
        self.assertEqual(drift["unexpected"], drift["held_receipts"])
        self.assertEqual(drift["superseded"], 1)
        inventory["current"][1]["receipt_sha256"] = review["receipt_sha256"]
        self.inventory.write_bytes(canonical(inventory))
        held = self.cli("reconcile", expected="HELD")
        self.assertTrue(held["matches"])
        self.assertEqual(head, self.j.tip)
        self.inventory.write_bytes(canonical(dict(inventory, result="FAIL")))
        self.cli("reconcile", expected="REFUSED")


class OfflineUpgrade(unittest.TestCase):
    def test_migrate_cli_requires_prior_pin_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "prior", root / "next"
            source.mkdir(mode=0o700)
            db = source / "observations.sqlite"
            with closing(Journal(db, sample())) as j:
                _, record = j.submit(1, examples()[1])
                head = j.tip
            original = db.read_bytes()
            fixture = REF / "example-profile.json"
            pin = sha256(fixture.read_bytes()).hexdigest()
            cmd = [sys.executable, "-IB", REF / "reference_service.py", "--migrate-from", source,
                   "--state", target, "--profile", fixture, "--profile-sha256", pin, "--previous-head"]
            def upgrade(checkpoint):
                return subprocess.run([*cmd, checkpoint], cwd=tmp, capture_output=True, timeout=10)
            self.assertNotEqual(upgrade(ZERO).returncode, 0)
            self.assertFalse((target / db.name).exists())
            result = upgrade(head)
            self.assertEqual(result.returncode, 0, result.stderr)
            new = decode(result.stdout)
            self.assertEqual(new["result"], "MIGRATED_OFFLINE")
            self.assertNotEqual(upgrade(head).returncode, 0)
            with closing(Journal(target / db.name, sample(), new["journal_sha256"],
                                 profile=load_profile(fixture, pin, sample()))) as migrated:
                self.assertEqual(migrated.read(1, record["receipt_sha256"])["record"], record["record"])
            self.assertEqual(db.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
