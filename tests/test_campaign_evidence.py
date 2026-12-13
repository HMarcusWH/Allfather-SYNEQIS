"""Synthetic byte evidence for the source-only campaign checker."""

from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ORIGINAL = sys.path[:]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qualification.campaign import verify as campaign
sys.path[:] = ORIGINAL


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CampaignEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        source = root / "source"
        source.mkdir()
        self.enterContext(patch.object(campaign.build, "ROOT", source))
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("GITHUB_ACTIONS", None)

        def git(*args):
            return subprocess.check_output(["git", "-C", source, *args], text=True).strip()

        git("init", "-q")
        git("-c", "user.name=synthetic", "-c", "user.email=test@localhost",
            "commit", "--allow-empty", "-qm", "Fixture")
        self.args = Namespace(revision=git("rev-parse", "HEAD"), out=root / "build",
                              objects=root / "objects", previous_run_sha256=None)
        self.args.out.mkdir(mode=0o700)
        self.args.objects.mkdir(mode=0o700)
        self.make_release(git("rev-parse", "HEAD^{tree}"))
        self.checks = [f"q{i}" for i in range(97)]
        self.expected = self.put(b"expected value")
        values = {"migration_sha256": self.put(b"migration"), "evaluator_sha256": self.put(b"evaluator")}
        links = {}
        for name, count in zip(campaign.GROUPS, (286, 28, 17)):
            values[name] = {str(i): {"expected_sha256": self.expected} for i in range(count)}
            links[name] = {str(i): [self.checks[i % 97]] for i in range(count)}
        for i, row in enumerate(values["facts"].values()):
            row["schedule"] = f"s{i % 46}"
        self.plan = dict(schema="syneqis-review-plan/v1", checks=self.checks, campaign=values)
        self.args.plan_sha256 = self.put(self.plan)
        self.scope = dict(schema="syneqis-campaign-scope/v1", plan_sha256=self.args.plan_sha256,
                          formal=dict(zip(campaign.FORMAL, self.checks[:6])), native=self.checks[6:43],
                          other=self.checks[43:], coverage=links)
        self.args.scope_sha256 = self.put(self.scope)
        self.mapped = campaign.coverage(self.scope, self.plan, self.args.plan_sha256)
        self.run = dict(schema="syneqis-review-run/v1", revision=self.args.revision,
                        completion_sha256=self.args.completion_sha256, plan_sha256=self.args.plan_sha256,
                        migration_sha256=values["migration_sha256"], evaluator_sha256=values["evaluator_sha256"],
                        observations={name: {} for name in campaign.GROUPS}, checks={})
        self.binding = dict(revision=self.args.revision, completion_sha256=self.args.completion_sha256,
                            plan_sha256=self.args.plan_sha256, scope_sha256=self.args.scope_sha256)

    def make_release(self, tree):
        out = self.args.out
        revision = self.args.revision
        (out / "distribution").mkdir()
        (out / "syneqis-product").mkdir()
        archive = out / "distribution/syneqis-dev-linux-x86_64.tar.gz"
        archive.write_bytes(b"synthetic archive")
        (archive.parent / "archive.sha256").write_text(f"{sha(archive.read_bytes())}  {archive.name}\n")
        identity = dict(commit=revision, tree=tree)
        receipt = json.dumps(dict(source=identity)).encode()
        (out / "product-build-receipt.json").write_bytes(receipt)
        manifest = json.dumps(dict(**identity, receipt_sha256=sha(receipt))).encode()
        (out / "syneqis-product/install-manifest.json").write_bytes(manifest)
        (out / "install-observation.json").write_bytes(manifest)
        (out / "core-replay.json").write_text(json.dumps(dict(**identity, manifest_sha256=sha(manifest))))
        witness = dict(schema=campaign.core_witness.REPORT, revision=revision, install_manifest_sha256=sha(manifest),
                       authority_model={}, authority={}, export={}, coverage_observations={},
                       local_effect=dict(snapshot_sha256="a" * 64, model_sha256="b" * 64))
        witness["correspondence"] = campaign.core_witness.correspondence(witness)
        witness["review"] = campaign.core_witness.review_status(witness)
        sample = dict(schema="syneqis-rfsa-review-input/v1", status="REVIEW_INPUT_ONLY", witness=witness,
                      build=dict(receipt_sha256=sha(receipt), tree=tree))
        raw = json.dumps(sample).encode()
        (out / campaign.SAMPLE).write_bytes(raw)
        self.sample_pin = sha(raw)
        for name in ("host-observation.json", "installed.log", "two-build.log"):
            (out / name).write_bytes(b"{}")
        self.args.completion_sha256 = campaign.build.retain_completion(out, revision, archive)

    def put(self, value):
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        path = self.args.objects / sha(raw)
        if not path.exists():
            path.write_bytes(raw)
        return path.name

    def observe(self, name, key, value=b"expected value"):
        observed = self.put(value) if value is not None else None
        evidence = dict(schema="syneqis-campaign-observation/v1", **self.binding, group=name, id=key,
                        schedule=self.plan["campaign"][name][key].get("schedule"),
                        observed_sha256=observed, blocked_reason="UNAVAILABLE" if value is None else None,
                        trace_sha256=self.put(b"fixture log"))
        self.run["observations"][name][key] = dict(observed_sha256=observed, evidence_sha256=self.put(evidence))

    def decide(self, key, status="ACCEPTED", **overrides):
        data = dict(evidence_sha256=self.put(b"review notes"), evidence_class="synthetic",
                    status=status, reviewer="reviewer")
        formal = None
        if key in self.checks[:6]:
            formal = dict(obligation=f"F{self.checks.index(key)+1}", review_input_sha256=self.sample_pin,
                          **{name: self.put(name.encode()) for name in campaign.PROOFS})
            formal.update(overrides)
        decision = dict(schema="syneqis-campaign-decision/v1", **self.binding, check=key, **data,
                        basis_sha256=campaign.basis(self.run["observations"], self.mapped[key]), formal=formal)
        self.run["checks"][key] = dict(**data, decision_sha256=self.put(decision))

    def verify(self):
        self.args.run_sha256 = self.put(self.run)
        return campaign.verify(self.args)

    def test_all_bytes_present_does_not_authorize_or_qualify(self):
        for name in campaign.GROUPS:
            for key in self.plan["campaign"][name]:
                self.observe(name, key)
        for check in self.checks:
            self.decide(check)
        result = self.verify()
        self.assertEqual(result["status"], "EVIDENCE_PRESENT")
        self.assertEqual(result["qualification"], "OPEN")
        self.assertFalse(result["authority_granted"] or result["reviewer_authenticated"])
        review = result["review"]
        self.assertEqual(len(review["schedules"]), 46)
        self.assertEqual(review["review_counts"], {"ACCEPTED": 97})
        self.assertEqual(review["native_review_counts"], {"ACCEPTED": 37})
        self.assertEqual(len(review["formal"]), 6)
        self.assertEqual(review["groups"]["facts"]["counts"], {"MATCHED": 286})
        self.decide("q4", "REJECTED")
        self.args.previous_run_sha256 = self.put(self.run)
        self.decide("q4")
        self.assertEqual(self.verify()["status"], "HOLD")

    def test_omissions_mismatches_and_blocks_survive_a_reported_acceptance(self):
        self.observe("facts", "0", b"other value")
        self.observe("facts", "1", None)
        self.decide("q0", implementation_sha256=None)
        self.decide("q8", "REJECTED")
        result = self.verify()
        self.assertEqual(result["status"], "HOLD")
        review = result["review"]
        self.assertEqual(review["groups"]["facts"]["counts"],
                         {"MISMATCHED": 1, "BLOCKED": 1, "UNOBSERVED": 284})
        self.assertEqual(review["review_counts"], {"UNASSESSED": 95, "ACCEPTED": 1, "REJECTED": 1})
        self.assertIn("IMPLEMENTATION_MISSING", review["holds"]["q0"])
        self.assertIn("FACTS_INCOMPLETE", review["holds"]["q0"])
        self.assertIn("REJECTED", review["holds"]["q8"])

    def test_prior_removal_and_replacement_are_visible(self):
        self.observe("regressions", "1")
        self.observe("cross_records", "2", b"prior failure")
        self.decide("q88", "BLOCKED")
        self.args.previous_run_sha256 = self.put(self.run)
        self.observe("facts", "7")
        self.assertEqual(self.verify()["changes"], {})
        self.run["observations"]["regressions"].clear()
        self.observe("cross_records", "2")
        self.decide("q88")
        self.assertEqual(self.verify()["changes"], {"regressions": {"1": "OMITTED"},
                                                     "cross_records": {"2": "REPLACED"},
                                                     "checks": {"q88": "REPLACED"}})

    def test_stale_decision_and_swapped_observation(self):
        before = self.verify()["review"]["decision_basis_sha256"]
        self.observe("facts", "0")
        after = self.verify()["review"]["decision_basis_sha256"]
        self.assertEqual({k for k in before if before[k] != after[k]}, {"q0"})
        self.decide("q0")
        self.observe("facts", "0", b"another observation")
        with self.assertRaisesRegex(ValueError, "decision"):
            self.verify()
        self.run["observations"]["facts"]["1"] = self.run["observations"]["facts"]["0"]
        with self.assertRaisesRegex(ValueError, "observation binding"):
            self.verify()

    def test_refuse_wrong_release_plan_and_disagreement_with_decision_bytes(self):
        for key in ("completion_sha256", "plan_sha256", "evaluator_sha256", "migration_sha256", "revision"):
            with self.subTest(key=key), patch.dict(self.run, {key: "9" * len(self.run[key])}):
                with self.assertRaises(ValueError):
                    self.verify()
        self.decide("q7", "BLOCKED")
        self.run["checks"]["q7"]["status"] = "ACCEPTED"
        with self.assertRaisesRegex(ValueError, "decision"):
            self.verify()

    def test_refuse_formal_substitution_and_wrong_scope(self):
        for overrides in ({"obligation": "F2"}, {"proof_replay_sha256": self.sample_pin},
                          {"review_input_sha256": "0" * 64}):
            self.decide("q0", **overrides)
            with self.assertRaises(ValueError):
                self.verify()
        self.scope["other"][0] = self.scope["native"][0]
        self.args.scope_sha256 = self.put(self.scope)
        with self.assertRaisesRegex(ValueError, "roster"):
            self.verify()

    def test_malformed_and_missing_inputs_fail_before_a_result(self):
        with patch.object(self.args, "plan_sha256", self.put(b'{"a":1,"a":2}')):
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                self.verify()
        with patch.object(self.args, "plan_sha256", self.put({**self.plan, "campaign": None})):
            with self.assertRaisesRegex(ValueError, "Missing frozen"):
                self.verify()
        self.scope["coverage"]["regressions"]["2"] = []
        self.args.scope_sha256 = self.put(self.scope)
        with self.assertRaisesRegex(ValueError, "mapping"):
            self.verify()

    def test_changed_build_and_changed_or_missing_raw_evidence(self):
        self.observe("regressions", "1", b"actual")
        for digest in (self.run["migration_sha256"], self.run["evaluator_sha256"], self.expected,
                       sha(b"fixture log"), sha(b"actual")):
            path = self.args.objects / digest
            raw = path.read_bytes()
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Changed evidence"):
                self.verify()
            path.unlink()
            with self.assertRaises(OSError):
                self.verify()
            path.symlink_to(self.args.objects / self.put(b"other"))
            with self.assertRaises(OSError):
                self.verify()
            path.unlink()
            path.write_bytes(raw)
        (self.args.out / "installed.log").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Release changed"):
            self.verify()

    def test_release_links_and_public_jobs_refused(self):
        with patch.dict(os.environ, GITHUB_ACTIONS="true"):
            with self.assertRaisesRegex(ValueError, "private custody"):
                self.verify()
        log = self.args.out / "installed.log"
        log.unlink()
        log.symlink_to(self.args.out / "two-build.log")
        with self.assertRaises(OSError):
            self.verify()

    def test_cli_partial_report_and_refusal(self):
        args = ["verify", "--revision", self.args.revision, "--out", str(self.args.out),
                "--objects", str(self.args.objects), "--plan-sha256", self.args.plan_sha256,
                "--scope-sha256", self.args.scope_sha256, "--completion-sha256", self.args.completion_sha256,
                "--run-sha256", self.put(self.run)]
        with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(campaign.main(), 10)
            self.assertEqual(len(json.loads(output.getvalue())["review"]["holds"]), 97)
        args[-1] = "0" * 64
        with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as failed:
                campaign.main()
            self.assertEqual(failed.exception.code, 20)
            self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
