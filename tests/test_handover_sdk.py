"""The standalone SDK must interoperate with all synthetic recipient resources."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "product/exchange/reference"
KIT = Path(os.environ["SYNEQIS_INSTALL"]) / "share/syneqis/reference" if "SYNEQIS_INSTALL" in os.environ else SOURCE
sys.path.insert(0, str(SOURCE))
import demo
from reference_contract import examples, openapi, receipt
from reference_wire import digest
from syneqis_models import IP001, IP002, RESOURCES
from syneqis_sdk import (CONTRACT_SHA256, VERSION, Client, Incompatible, Invalid, Rejected,
                         Unavailable, _decode)
sys.path.pop(0)


def settings(server):
    feed = server.journal.feed
    return dict(port=server.server_port, channel=feed.channel, feed_sha256=feed.pin, tokens=server.tokens)


class PortableClient(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.database = self.root / "test.sqlite"
        self.rows = examples()

    def test_types_reproduce_the_pinned_contract(self):
        self.assertEqual((CONTRACT_SHA256, VERSION), (digest(openapi()), "1.0.0"))
        generated = subprocess.check_output([sys.executable, "-IB", KIT / "generate_models.py"], cwd=self.root)
        self.assertEqual(generated, (SOURCE / "syneqis_models.py").read_bytes())
        self.assertEqual(generated, (KIT / "syneqis_models.py").read_bytes())

    def test_only_two_files_are_needed_for_typed_submission(self):
        for module in ("syneqis_models.py", "syneqis_sdk.py"):
            shutil.copyfile(KIT / module, self.root / module)
        script = """
import json, sys
sys.path.insert(0, sys.argv[1])
from syneqis_models import IP001, IP001Payload, Proposal
from syneqis_sdk import Client, Receipt
options, entry = json.load(sys.stdin)
proposal: Proposal[IP001Payload] = entry
client = Client(**options).connect()
result: Receipt[IP001Payload] = client.submit(IP001, proposal)
view = client.read(IP001, result.receipt_sha256)
assert result.status == 201 and view.record == proposal and view.stage == "RECORDED"
"""
        with demo.session(self.database) as server:
            subprocess.run([sys.executable, "-IBS", "-c", script, str(self.root)],
                           input=json.dumps([settings(server), self.rows[1]]).encode(), check=True,
                           cwd=self.root, timeout=20)

    def test_all_resources_and_retries(self):
        self.assertEqual(set(RESOURCES), set(range(1, 38)))
        with demo.session(self.database) as server:
            client = Client(**settings(server)).connect()
            for n, row in self.rows.items():
                with self.subTest(n=n):
                    route = RESOURCES[n]
                    reply = client.submit(route, row)
                    pin = receipt(server.journal.feed.channel, n, row)
                    self.assertEqual((reply.status, reply.receipt_sha256, reply.stage), (201, pin, "RECORDED"))
                    for other in (client.submit(n, row), client.read(route, pin)):
                        self.assertEqual((other.status, other.record, other.holds), (200, row, []))
                        self.assertEqual(other.journal_sha256, reply.journal_sha256)
                        self.assertIs(other.data["authority_granted"], False)
            self.assertEqual(server.journal.size, 38)

    def test_historical_receipt_re_evaluated_after_feed_advance(self):
        with demo.session(self.database) as server:
            result = Client(**settings(server)).connect().submit(IP001, self.rows[1])
        with demo.session(self.database, "challenged", result.journal_sha256) as server:
            client = Client(**settings(server)).connect()
            old = client.read(IP001, result.receipt_sha256)
            self.assertEqual(old.stage, "HELD")
            self.assertIn("SOURCE_ADVANCED", old.holds)
            with self.assertRaises(Invalid):
                client.submit(IP001, self.rows[1])

    def test_discovery_required_and_rechecked_on_reconnect(self):
        with demo.session(self.database) as server:
            options = settings(server)
            with self.assertRaises(Incompatible):
                Client(**options, contract_sha256="0" * 64)
            for port in (True, 0, 65536, "localhost"):
                with self.assertRaises(Invalid):
                    Client(**dict(options, port=port))
            client = Client(**options)
            with self.assertRaises(Incompatible):
                client.submit(1, self.rows[1])
            client.connect()
            server.contract["paths"].pop("/reference/v1/runtime-evidence")
            with self.assertRaises(Incompatible):
                client.connect()
            with self.assertRaises(Incompatible):
                client.submit(1, self.rows[1])
            self.assertEqual(server.journal.size, 1)

    def test_only_configured_roles_and_strict_wire_shapes(self):
        with demo.session(self.database) as server:
            options = settings(server)
            client = Client(**dict(options, tokens={"intake": server.tokens["intake"]})).connect()
            with self.assertRaises(Invalid):
                client.submit(IP002, self.rows[2])
            with self.assertRaises(Invalid):
                client.read(1, "invalid")
            row = self.rows[1]
            invalid = [dict(row, version=True), dict(row, extra=0), dict(row, previous_sha256="0"*64),
                       dict(row, dependencies={"IP-002": "0"*64}), dict(row, record_id="MixedCase"),
                       dict(row, version=2), dict(row, payload={})]
            for update in (dict(expires_at="2028-02-30T00:00:00.000Z"), dict(delivery="ACCEPTED"),
                           dict(revision=1.0), dict(channel="0"*64), dict(revision=2147483648)):
                invalid.append(dict(row, payload=dict(row["payload"], **update)))
            with patch.object(client, "_exchange", side_effect=AssertionError("invalid data went on wire")):
                for entry in invalid:
                    with self.assertRaises(Invalid):
                        client.submit(IP001, entry)
                for n in (0, 38, True):
                    with self.assertRaises(Invalid):
                        client.submit(n, row)

    def test_readback_and_submission_reject_inconsistent_replies(self):
        with demo.session(self.database) as server:
            client = Client(**settings(server)).connect()
            result = client.submit(1, self.rows[1])
            changes = [dict(authority_granted=True), dict(authority_granted=0), dict(effect="ACTION"),
                       dict(partner_assessment="ASSESSED"), dict(stage="HELD"), dict(holds=["GAP"]),
                       dict(receipt_sha256="0"*64), dict(journal_sha256=""), dict(integration="IP-002"),
                       dict(details=[]), dict(evaluated_at=""), dict(unknown=True),
                       dict(record=dict(self.rows[1], record_id="substituted"))]
            for change in changes:
                with self.subTest(change=change), patch.object(client, "_exchange",
                        return_value=(200, dict(result.data, **change))):
                    with self.assertRaises(Invalid):
                        client.read(1, result.receipt_sha256)
                    with self.assertRaises(Invalid):
                        client.submit(1, self.rows[1])
            for raw in (b'{"x":1,"x":1}', b'{"x":1.5}', b'{"x":NaN}', b'[]', b'\xff'):
                with self.assertRaises(Invalid):
                    _decode(raw)

    def test_error_kinds_and_no_token_in_errors(self):
        with demo.session(self.database) as server:
            options = settings(server)
            client = Client(**options).connect()
            with self.assertRaises(Rejected) as exc:
                client.submit(2, self.rows[2])
            self.assertEqual((exc.exception.status, exc.exception.code), (409, "HISTORY_CONFLICT"))
            for token in server.tokens.values():
                self.assertNotIn(token, repr(exc.exception) + repr(client))
            with patch("syneqis_sdk.HTTPConnection.request", side_effect=TimeoutError):
                with self.assertRaises(Unavailable):
                    client.read(1, "1"*64)


if __name__ == "__main__":
    unittest.main()
