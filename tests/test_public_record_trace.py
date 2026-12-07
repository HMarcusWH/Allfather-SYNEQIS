"""Exercise the public producer, scoped exporter and separate record inspector."""

from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest


BIN_DIR = Path(os.environ.get(
    "SYNEQIS_BIN_DIR",
    Path(__file__).resolve().parents[1] / "target/x86_64-unknown-linux-gnu/release",
)).resolve()
ALLOWED = "T01-allowed"
REFUSED = "T04-foreign-workspace"
IDENTITY = {
    "source_system": "fixture-source", "tenant": "tenant-a", "workspace": "lab-b",
    "kind": "REQUEST", "native_id": "RQ-017", "version": "1",
}
REQUEST_FIELDS = ("request_ref", "request_digest", "configuration_digest", "operation_id")


def canonical(value):
    # This public fixture contains only ASCII strings and integer-valued numbers.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data, profile):
    return {"profile": profile, "algorithm": "sha256", "hex": hashlib.sha256(data).hexdigest()}


def run_process(binary, *args):
    return subprocess.run([BIN_DIR / binary, *args], capture_output=True, timeout=30)


class PublicRecordTrace(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "bundle"
        self.selector = self.root / "identity.json"

    def produce(self, case):
        self.case = case
        self.identity = {**IDENTITY, "workspace": "lab-a" if case == ALLOWED else "lab-b"}
        self.selector.write_bytes(canonical(self.identity))
        trace = self.root / "trace"
        trace.mkdir()
        self.snapshot = self.root / "snapshot.json"
        self.db = self.root / "source.sqlite"
        with ExitStack() as files:
            if case == ALLOWED:
                # Keep both mock FIFOs open while the synchronous CLI runs. One
                # acknowledgement is available, and a second callback would time out.
                os.mkfifo(trace / "entered")
                os.mkfifo(trace / "ack")
                entered = os.open(trace / "entered", os.O_RDWR | os.O_NONBLOCK)
                files.callback(os.close, entered)
                ack = os.open(trace / "ack", os.O_RDWR | os.O_NONBLOCK)
                files.callback(os.close, ack)
                os.write(ack, b"OK\n")
            self.producer = self.command(
                "syneqis-cli", "fixture", "--case", case, "--db", self.db,
                "--snapshot", self.snapshot, "--trace", trace, "--release", "public-trace-1",
            )
            if case == ALLOWED:
                self.assertEqual(os.read(entered, 4096), b'{"event":"entered"}\n')

    def command(self, binary, *args):
        result = run_process(binary, *args)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        return json.loads(result.stdout)

    def export(self, fields=REQUEST_FIELDS):
        policy = {
            "schema_version": "1.0", "policy_id": "public-request-only",
            "policy_version": "1", "audience": "review-lab", "transform_version": "1",
            "allowed_kinds": ["REQUEST"], "allowed_fields": {"REQUEST": fields},
            "limits": {"max_bundle_bytes": 1048576, "max_object_bytes": 65536,
                       "max_members": 32, "max_depth": 24, "max_string_bytes": 4096,
                       "max_path_bytes": 240},
        }
        policy_file = self.root / "policy.json"
        expected_file = self.root / "expected.json"
        policy_file.write_bytes(canonical(policy))
        expected = {
            "schema_version": "1.0", "set_id": "public-record-trace", "version": "1",
            "scope": {"source_system": "fixture-source", "tenant": "tenant-a",
                      "workspace": self.identity["workspace"], "audience": "review-lab"},
            "case_specs": [{"case_id": self.case, "request_ref": self.identity, "required_event_refs": [],
                            "expected_mock_count": int(self.case == ALLOWED),
                            "expected_stage": "ACCEPT" if self.case == ALLOWED else "SCOPE_CHECK",
                            "required_links": []}],
            "required_predicates": [], "observer_id": "public-record-observer",
            "freeze_time": "2030-01-02T09:30:00.000Z",
        }
        expected_file.write_bytes(canonical(expected))
        receipt = self.command(
            "syneqis-cli", "export", "--snapshot", self.snapshot, "--disclosure", policy_file,
            "--expected", expected_file, "--out", self.bundle,
        )
        manifest = json.loads((self.bundle / "manifest.json").read_bytes())
        self.manifest_pin = receipt["bundle_digest"]["hex"]
        self.assertEqual(receipt["count"], 1)
        self.assertEqual(receipt["bundle_id"], manifest["bundle_id"])
        self.assertEqual(receipt["bundle_digest"], digest(canonical(manifest), "syneqis-wire-v1"))
        [member] = manifest["members"]
        self.assertEqual(member["identity"], self.identity)
        return self.bundle / member["path"], member

    def inspect(self):
        return run_process("syneqis-verifier", "inspect-record", "--bundle", self.bundle,
                           "--identity", self.selector)

    def assert_refused(self, code, stage):
        result = self.inspect()
        self.assertEqual(result.returncode, 20, (result.stdout, result.stderr))
        diagnostic = json.loads(result.stdout)
        self.assertEqual(diagnostic, {"code": code, "stage": stage})

    def test_allowed_request_survives_export_and_inspection(self):
        self.produce(ALLOWED)
        self.check_record_trace()

    def test_refused_request_survives_export_and_inspection(self):
        self.produce(REFUSED)
        self.check_record_trace()

    def check_record_trace(self):
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            [row] = db.execute(
                "SELECT source_system, tenant, workspace, record_kind, native_id, version, envelope "
                "FROM fixture_rows WHERE record_kind='REQUEST'"
            ).fetchall()
            outcomes = db.execute(
                "SELECT stage, outcome, reason FROM fixture_rows WHERE record_kind='OUTCOME'"
            ).fetchall()
        expected_outcome = (("ACCEPT", "ACCEPTED", "EXECUTION_ADMITTED") if self.case == ALLOWED else
                            ("SCOPE_CHECK", "REFUSED", "EXECUTION_GRANT_NOT_FOUND"))
        self.assertEqual(outcomes, [expected_outcome])
        self.assertEqual(dict(zip(("source_system", "tenant", "workspace", "kind", "native_id",
                                   "version"), row[:6])), self.identity)
        stored = json.loads(row[6])
        self.assertEqual(stored["source_ref"], self.identity)
        snapshot_bytes = self.snapshot.read_bytes()
        self.assertEqual(self.producer["snapshot_digest"], digest(snapshot_bytes, "syneqis-wire-v1"))
        requests = [r for r in json.loads(snapshot_bytes)["records"] if r["record_kind"] == "REQUEST"]
        self.assertEqual(requests, [stored])

        path, member = self.export()
        data = path.read_bytes()
        self.assertEqual(data, canonical(stored))
        raw = digest(data, "sha256-raw-v1")
        payload = digest(canonical(stored["payload"]), "syneqis-wire-v1")
        self.assertEqual(member["digest"], raw)
        self.assertEqual(stored["disclosed_digest"], payload)
        result = self.inspect()
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout),
                         {"source_ref": self.identity, "member_digest": raw, "disclosed_digest": payload})

    def test_digest_follows_the_disclosed_projection(self):
        self.produce(REFUSED)
        path, _ = self.export(fields=["request_ref"])
        data = path.read_bytes()
        payload = json.loads(data)["payload"]
        self.assertEqual(payload["request_ref"], self.identity)
        self.assertEqual(payload["operation_id"], {"state": "WITHHELD", "reason_code": "POLICY_FIELD"})
        result = self.inspect()
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout), {
            "source_ref": self.identity, "member_digest": digest(data, "sha256-raw-v1"),
            "disclosed_digest": digest(canonical(payload), "syneqis-wire-v1"),
        })

    def verify_disclosure(self, pin=None):
        return run_process("syneqis-verifier", "verify-disclosure-v1",
                           "--bundle", self.bundle, "--disclosure", self.root / "policy.json",
                           "--manifest-sha256", self.manifest_pin if pin is None else pin)

    def replace_policy_binding(self, policy):
        policy_bytes = canonical(policy)
        (self.root / "policy.json").write_bytes(policy_bytes)
        manifest_path = self.bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        manifest["policy_digest"] = digest(policy_bytes, "syneqis-wire-v1")
        self.publish_changed_manifest(manifest)

    def publish_changed_manifest(self, manifest):
        del manifest["bundle_id"]
        manifest["bundle_id"] = "bundle-" + hashlib.sha256(canonical(manifest)).hexdigest()
        raw = canonical(manifest)
        (self.bundle / "manifest.json").write_bytes(raw)
        self.manifest_pin = hashlib.sha256(raw).hexdigest()

    def assert_profile_refused(self, code, stage, pin=None):
        result = self.verify_disclosure(pin)
        self.assertEqual(result.returncode, 20, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout), {"code": code, "stage": stage})

    def test_disclosure_profile_compares_independent_inputs_offline(self):
        self.produce(REFUSED)
        path, _ = self.export(fields=["request_ref"])
        self.db.unlink()
        self.snapshot.unlink()
        report = self.verify_disclosure()
        self.assertEqual(report.returncode, 0, report.stdout)
        envelope = json.loads(path.read_bytes())
        self.assertEqual(json.loads(report.stdout), {
            "profile": "verify-disclosure-v1", "member_count": 1,
            "all_declared_links_present": all(link == self.identity for link in envelope["links"]),
            "manifest_digest": {"algorithm": "sha256", "profile": "syneqis-wire-v1",
                                "hex": self.manifest_pin},
            "disclosure_digest": digest((self.root / "policy.json").read_bytes(), "syneqis-wire-v1"),
        })
        self.assert_profile_refused("MANIFEST_BINDING", "INTEGRITY", "0" * 64)
        self.assert_profile_refused("MANIFEST_BINDING", "POLICY", "ff")
        policy_path = self.root / "policy.json"
        policy = json.loads(policy_path.read_bytes())
        policy["policy_version"] = "other"
        policy_path.write_bytes(canonical(policy))
        self.assert_profile_refused("DISCLOSURE_BINDING", "POLICY")

    def test_disclosure_profile_checks_fields_against_the_bound_policy(self):
        self.produce(ALLOWED)
        self.export()
        self.assertEqual(self.verify_disclosure().returncode, 0)
        policy = json.loads((self.root / "policy.json").read_bytes())
        policy["allowed_fields"]["REQUEST"] = ["request_ref"]
        self.replace_policy_binding(policy)
        self.assert_profile_refused("DISCLOSURE_FIELDS", "POLICY")
        policy["limits"]["max_members"] = 1   # Manifest plus one member exceed this cap.
        self.replace_policy_binding(policy)
        self.assert_profile_refused("PACKAGE_INVALID", "INTEGRITY")
        policy["transform_version"] = "2"
        self.replace_policy_binding(policy)
        self.assert_profile_refused("PROFILE", "POLICY")

    def test_disclosure_profile_checks_redaction_markers_and_member_bytes(self):
        self.produce(REFUSED)
        path, _ = self.export(fields=["request_ref"])
        envelope = json.loads(path.read_bytes())
        envelope["payload"]["operation_id"]["reason_code"] = "OTHER"
        envelope["disclosed_digest"] = digest(canonical(envelope["payload"]), "syneqis-wire-v1")
        member = canonical(envelope)
        path.write_bytes(member)
        self.assert_profile_refused("MEMBER_DIGEST", "INTEGRITY")
        manifest = json.loads((self.bundle / "manifest.json").read_bytes())
        manifest["members"][0].update(byte_count=len(member), digest=digest(member, "sha256-raw-v1"))
        manifest["transforms"][0]["disclosed_digest"] = envelope["disclosed_digest"]
        self.publish_changed_manifest(manifest)
        self.assert_profile_refused("DISCLOSURE_FIELDS", "POLICY")

    def test_missing_and_malformed_selectors(self):
        self.produce(REFUSED)
        self.export()
        for key, value in {"source_system": "other", "tenant": "other", "workspace": "lab-a",
                           "kind": "OUTCOME", "native_id": "RQ-018", "version": "2"}.items():
            with self.subTest(key=key):
                self.selector.write_bytes(canonical({**self.identity, key: value}))
                self.assert_refused("RECORD_ABSENT", "LOOKUP")
        for malformed in [b"{", canonical(self.identity)[:-1] + b',"version":"1"}']:
            with self.subTest(malformed=malformed):
                self.selector.write_bytes(malformed)
                self.assert_refused("CONTRACT", "PARSE")

    def test_selector_requires_a_regular_file(self):
        os.mkfifo(self.selector)
        self.assert_refused("CONTRACT", "PARSE")

    def test_member_bytes_and_disclosed_payload_are_checked_separately(self):
        self.produce(REFUSED)
        path, _ = self.export()
        envelope = json.loads(path.read_bytes())
        envelope["payload"]["operation_id"] = "other-operation"
        changed = canonical(envelope)
        path.write_bytes(changed)
        self.assert_refused("MEMBER_DIGEST", "INTEGRITY")

        # Restore outer consistency while leaving the inner payload digest stale.
        manifest_path = self.bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        manifest["members"][0].update(byte_count=len(changed), digest=digest(changed, "sha256-raw-v1"))
        del manifest["bundle_id"]
        manifest["bundle_id"] = "bundle-" + hashlib.sha256(canonical(manifest)).hexdigest()
        manifest_path.write_bytes(canonical(manifest))
        self.assert_refused("PACKAGE_INVALID", "INTEGRITY")


if __name__ == "__main__":
    unittest.main()
