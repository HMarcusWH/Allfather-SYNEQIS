"""Check that the bounded observer fails on omitted or substituted evidence."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import core_witness as witness


def results(declared):
    return {case: {"case": case, "trace_sha256": declared[case], "status": status, "code": code, "stage": stage}
            for case, (status, code, stage) in witness.TRACE_CASES.items()}


class CoreWitnessTests(unittest.TestCase):
    def test_fixed_point_has_positive_control(self):
        self.assertEqual(witness.fixed_point(), {"reachable_states": 10, "transitions": 40})

    def test_non_owner_expansion_fails_the_fixed_point(self):
        def expands(state, action):
            if action == "CHECK":
                return witness.AuthorityState(2, 2, False)
            return witness.step(state, action)

        with self.assertRaisesRegex(ValueError, "expands an existing session"):
            witness.fixed_point(expands)

    def test_omissions_and_host_changes_suspend_reliance_without_changing_history(self):
        report = {"schema": witness.REPORT, "authority_model": {}, "authority": {}, "export": {},
                  "coverage_observations": [], "basis": {"host": {"sqlite": "host-a"}}}
        report["correspondence"] = witness.correspondence(report)
        self.assertEqual(witness.review_status(report)["missing_obligations"], ["F2", "F3"])
        report["local_effect"] = {"model_sha256": "a" * 64, "snapshot_sha256": "b" * 64}
        report["correspondence"] = witness.correspondence(report)
        previous = copy.deepcopy(report)
        self.assertEqual(witness.review_status(report, previous)["current_reliance"], "NOT_ASSESSED")
        report["basis"]["host"]["sqlite"] = "host-b"
        current = witness.review_status(report, previous)
        self.assertEqual(current["review_reasons"], ["HOST_CHANGED"])
        self.assertEqual(current["current_reliance"], "SUSPENDED_PENDING_REVIEW")
        self.assertEqual(previous["basis"]["host"]["sqlite"], "host-a")
        previous["authority"] = {"altered": True}
        with self.assertRaisesRegex(ValueError, "matching scoped observations"):
            witness.review_status(report, previous)

    def test_coverage_requires_all_cases_and_matching_witness(self):
        declared = {case: witness.raw_sha(case.encode("ascii")) for case in witness.TRACE_CASES}
        retained = results(declared)
        self.assertEqual(len(witness.coverage(declared, retained)), 4)
        without_outcome = copy.deepcopy(retained)
        without_outcome.pop("changed_adverse_outcome")
        with self.assertRaisesRegex(ValueError, "coverage is incomplete"):
            witness.coverage(declared, without_outcome)
        substituted = copy.deepcopy(retained)
        substituted["missing_required_revision"]["trace_sha256"] = declared["changed_adverse_outcome"]
        with self.assertRaisesRegex(ValueError, "belongs to a different case"):
            witness.coverage(declared, substituted)


class ReviewInputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.install = self.work / "install"
        self.context = self.work / "assumptions"
        self.context.write_bytes(b"synthetic host A, serialized local storage")
        self.context_pin = witness.raw_sha(self.context.read_bytes())
        root = Path(__file__).resolve().parents[2]
        files = {}
        for name, source in (
            ("bin/syneqis-rfsa-core", "formal/rfsa/core_witness.py"),
            ("bin/syneqis-check-host", "ops/product/check_host.py"),
            ("share/syneqis/rfsa/core-profile.json", "formal/rfsa/core-profile.json"),
            ("share/syneqis/ops/install_audit.py", "ops/product/install_audit.py"),
        ):
            target = self.install / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((root / source).read_bytes())
            target.chmod(0o644)
            files[name] = {"mode": "0644", "sha256": witness.raw_sha(target.read_bytes())}
        self.profile_pin = files["share/syneqis/rfsa/core-profile.json"]["sha256"]
        manifest = {"schema": "syneqis-development-install/v1", "commit": "1" * 40, "tree": "2" * 40,
                    "receipt_sha256": "3" * 64, "files": files}
        data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        (self.install / "install-manifest.json").write_bytes(data)
        (self.install / "install-manifest.json").chmod(0o644)
        self.manifest_pin = witness.raw_sha(data)
        self.probe = {"schema": "syneqis-host-observation/v1", "glibc": "test", "python": "test",
                      "sqlite": "test", "worker": {"python": "test", "sqlite": "test"}, "available_bytes": 1000,
                      "checked": ["procfs", "rename_noreplace", "sqlite_strict", "wal_snapshot", "writer_exclusion"]}

    def begin(self):
        with patch.object(witness, "invoke", return_value=self.probe):
            return witness.review_environment(self.install, self.manifest_pin, self.profile_pin,
                                              self.work, self.context, self.context_pin)

    def test_partial_witness_preserves_unknowns_and_does_not_authorize(self):
        report = {"schema": witness.REPORT, "authority_model": witness.fixed_point()}
        report["correspondence"] = witness.correspondence(report)
        report["review"] = witness.review_status(report)
        bundle = self.begin()(report)
        self.assertEqual(bundle["host"]["context_sha256"], self.context_pin)
        self.assertNotIn(self.context.read_bytes(), witness.canonical(bundle))
        self.assertEqual(bundle["proof_replay"], "UNKNOWN")
        self.assertEqual(bundle["independent_review"], "NOT_ASSESSED")
        self.assertEqual(bundle["qualification"], "OPEN")
        self.assertIs(bundle["authority_granted"], False)
        self.assertEqual(bundle["witness"]["review"]["missing_obligations"],
                         ["F1", "F2", "F3", "F4", "F5", "F6"])
        self.probe["available_bytes"] -= 1
        self.assertEqual(bundle, self.begin()(report))

    def test_replay_rejects_stale_and_recommitted_inputs(self):
        fresh = self.begin()({"authority_model": witness.fixed_point()})
        retained = self.work / "retained"
        retained.write_bytes(witness.canonical(fresh) + b"\n")
        pin = witness.raw_sha(retained.read_bytes())
        witness.check_review_input(fresh, retained, pin)
        with self.assertRaisesRegex(ValueError, "commitment differs"):
            witness.check_review_input(fresh, retained, "0" * 64)
        for key, value in (("build", {**fresh["build"], "tree": "4" * 40}),
                           ("host", {**fresh["host"], "sqlite": "old"}),
                           ("witness", {}), ("independent_review", "ACCEPTED"), ("authority_granted", 0)):
            with self.subTest(key=key):
                raw = witness.canonical({**fresh, key: value}) + b"\n"
                retained.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, "fresh observations"):
                    witness.check_review_input(fresh, retained, witness.raw_sha(raw))

    def test_install_drift_and_invalid_host_inputs_are_refused(self):
        finish = self.begin()
        self.probe["checked"].pop()
        with self.assertRaisesRegex(ValueError, "Incomplete host"):
            self.begin()
        self.context.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Host context"):
            self.begin()
        with self.assertRaisesRegex(ValueError, "Host context"):
            finish({})
        (self.install / "bin/syneqis-check-host").write_bytes(b"substituted")
        with self.assertRaisesRegex(ValueError, "Install file SHA-256 differs"):
            finish({})


if __name__ == "__main__":
    unittest.main()
