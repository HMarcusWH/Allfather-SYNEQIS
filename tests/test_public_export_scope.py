"""Exercise immutable scoped exports using the ordinary producer and export binaries."""

import json
from pathlib import Path
import tempfile
import unittest

from test_public_record_trace import canonical, digest, REFUSED, run_process


class PublicExportScope(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.snapshot = self.root / "cut.json"
        trace = self.root / "trace"
        trace.mkdir()
        result = run_process("syneqis-cli", "fixture", "--case", REFUSED,
                             "--db", self.root / "source.sqlite", "--snapshot", self.snapshot,
                             "--trace", trace, "--release", "scope-test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.cut = json.loads(self.snapshot.read_bytes())
        request = next(row for row in self.cut["records"] if row["record_kind"] == "REQUEST")
        self.policy = {
            "schema_version": "1.0", "policy_id": "scope-test", "policy_version": "1",
            "audience": self.cut["scope"]["audience"], "transform_version": "1",
            "allowed_kinds": ["REQUEST"], "allowed_fields": {"REQUEST": ["request_ref"]},
            "limits": {"max_bundle_bytes": 1048576, "max_object_bytes": 65536,
                       "max_members": 32, "max_depth": 24, "max_string_bytes": 4096,
                       "max_path_bytes": 240},
        }
        self.expected = {
            "schema_version": "1.0", "set_id": "scope-test", "version": "1",
            "scope": dict(self.cut["scope"]), "required_predicates": [],
            "case_specs": [{"case_id": REFUSED, "request_ref": request["source_ref"],
                            "required_event_refs": [request["source_ref"]], "expected_mock_count": 0,
                            "expected_stage": "SCOPE_CHECK", "required_links": []}],
            "observer_id": "scope-observer", "freeze_time": request["event_time"],
        }

    def export(self, name):
        policy_file = self.root / "policy.json"
        expected_file = self.root / "expected.json"
        self.snapshot.write_bytes(canonical(self.cut))
        policy_file.write_bytes(canonical(self.policy))
        expected_file.write_bytes(canonical(self.expected))
        return run_process("syneqis-cli", "export", "--snapshot", self.snapshot,
                           "--disclosure", policy_file, "--expected", expected_file,
                           "--out", self.root / name)

    def add_owner(self):
        request = next(row for row in self.cut["records"] if row["record_kind"] == "REQUEST")
        identity = {**request["source_ref"], "kind": "OWNER_DECISION", "native_id": "owner-01"}
        payload = {"scope": dict(self.cut["scope"]), "decision_ref": identity,
                   "decision_status": "APPROVE", "grant_definition_digest": request["native_digest"]}
        owner = {**request, "envelope_id": "owner-envelope", "record_kind": "OWNER_DECISION",
                 "source_ref": identity, "payload": payload, "position": "4",
                 "disclosed_digest": digest(canonical(payload), "syneqis-wire-v1")}
        self.cut["records"].append(owner)
        return owner

    def assert_scope_refusal(self):
        result = self.export("refused")
        self.assertEqual(result.returncode, 20, (result.stdout, result.stderr))
        self.assertEqual(result.stderr.strip(), b"SCOPE")
        self.assertFalse((self.root / "refused").exists())

    def test_repeat_export_produces_identical_manifest_members_and_omissions(self):
        def files(name):
            root = self.root / name
            return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}

        self.add_owner()
        first = self.export("first")
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.export("second")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        first_files = files("first")
        self.assertEqual(first_files, files("second"))
        manifest = json.loads(first_files[Path("manifest.json")])
        self.assertEqual([m["identity"]["kind"] for m in manifest["members"]], ["REQUEST"])
        self.assertTrue(any(g["reference"]["kind"] == "OWNER_DECISION"
                            and g["code"] == "WITHHELD_KIND" for g in manifest["omissions"]))
        self.assertEqual(manifest["scope"], self.cut["scope"])
        collision = self.export("first")
        self.assertEqual(collision.returncode, 30, collision.stderr)
        self.assertEqual(collision.stderr.strip(), b"BUSY")
        self.assertEqual(first_files, files("first"))

    def test_explicit_owner_scope_must_belong_to_the_cut_before_projection(self):
        owner = self.add_owner()
        for key, value in (("source_system", "other"), ("tenant", "tenant-b"),
                           ("workspace", "lab-a"), ("workspace", None)):
            with self.subTest(key=key, value=value):
                owner["payload"]["scope"] = {**self.cut["scope"], key: value}
                owner["disclosed_digest"] = digest(canonical(owner["payload"]), "syneqis-wire-v1")
                self.assert_scope_refusal()

    def test_foreign_member_or_link_rejects_the_whole_cut(self):
        owner = self.add_owner()
        original = owner["source_ref"]
        for field in ("tenant", "workspace"):
            foreign = {**original, field: "elsewhere"}
            with self.subTest(field=field, location="member"):
                owner["source_ref"] = foreign
                self.assert_scope_refusal()
            owner["source_ref"] = original
            with self.subTest(field=field, location="link"):
                owner["links"] = [foreign]
                self.assert_scope_refusal()
            owner["links"] = []

    def test_withheld_owner_scope_remains_withheld(self):
        owner = self.add_owner()
        owner["payload"]["scope"] = {"state": "WITHHELD", "reason_code": "POLICY_FIELD"}
        owner["limitations"] = [{"code": "WITHHELD_FIELD", "reference": owner["source_ref"],
                                 "detail": "Source scope withheld.", "affected_predicates": []}]
        owner["disclosed_digest"] = digest(canonical(owner["payload"]), "syneqis-wire-v1")
        self.policy["allowed_kinds"] = ["OWNER_DECISION"]
        self.policy["allowed_fields"] = {"OWNER_DECISION": ["scope"]}
        result = self.export("accepted")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.root / "accepted"
        [member] = json.loads((bundle / "manifest.json").read_bytes())["members"]
        record = json.loads((bundle / member["path"]).read_bytes())
        self.assertEqual(record["payload"]["scope"], owner["payload"]["scope"])

    def test_expected_scope_and_policy_audience_bind_the_export(self):
        for field in ("source_system", "tenant", "workspace", "audience"):
            with self.subTest(field=field):
                self.expected["scope"] = {**self.cut["scope"], field: "elsewhere"}
                self.assert_scope_refusal()
        self.expected["scope"] = self.cut["scope"]
        self.policy["audience"] = "elsewhere"
        self.assert_scope_refusal()


if __name__ == "__main__":
    unittest.main()
