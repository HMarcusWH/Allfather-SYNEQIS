"""Pinned execution populations, source grouping and N03-backed recipient review."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "product/exchange/native_evidence"
sys.path.insert(0, str(SOURCE))
import profiles
import track_a as pilot

INSTALLED = bool(os.environ.get("SYNEQIS_INSTALL"))
TRACK = pilot.BIN / "syneqis-track-a" if INSTALLED else SOURCE / "track_a.py"
CHECK = pilot.BIN / "syneqis-track-a-check" if INSTALLED else SOURCE / "check.py"
SHARE = pilot.BIN.parent / "share/syneqis/track-a" if INSTALLED else SOURCE
PROFILE_PIN = "c55908e61120206b9d2cfefc73fa681ff2b3c3ba7d4e4c8ac4f621f2f1c3d520"


class Profile(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.work = self.root / "lab"
        self.path = self.root / "selected.json"
        self.example = profiles.load(SHARE / "profile-v2.json", PROFILE_PIN, "synthetic-lab")
        self.select(self.example)

    def select(self, profile, pin=None, issuer="synthetic-lab"):
        self.path.write_bytes(pilot.encode(profile))
        self.options = ["--profile", self.path, "--profile-sha256", pin or profiles.digest(profile),
                        "--issuer", issuer]

    def command(self, name, *args, session=b"", refuse=False):
        options = self.options if name in ("capture", "project", "deliver", "govern", "audit-governance") else []
        result = subprocess.run([sys.executable, "-IB", TRACK, name, "--work", self.work, *options, *args],
                                input=session, capture_output=True, timeout=90)
        if session:
            self.assertNotIn(session.strip(), result.stdout + result.stderr)
        if refuse:
            self.assertNotEqual(result.returncode, 0, result.stdout[:128])
            return
        self.assertEqual(result.returncode, 0, result.stderr[:300])
        return result.stdout.decode() if name == "report" else json.loads(result.stdout)

    def capture(self, label="one", *args, scenario="allow", refuse=False):
        return self.command("capture", "--id", label, "--scenario", scenario, *args, refuse=refuse)

    def test_profile_rejected_before_dispatch(self):
        self.select(self.example, issuer="other-lab")
        self.capture(refuse=True)
        self.select(self.example, pin="0"*64)
        self.capture(refuse=True)
        for edit in (
            lambda p: p["selection"]["events"]["allow"].pop(),
            lambda p: p["controls"]["E015"]["requires"].remove("review"),
            lambda p: p["disclosure"].update(policy_version="2"),
            lambda p: p["selection"].update(reviewers=["submitter"]),
            lambda p: p["selection"]["subjects"]["one"].update(scenario="refuse"),
            lambda p: p.update(owner=p["source_reviewer"]),
            lambda p: p["selection"].update(evidence_expires_at="2030-02-31T00:00:00.000Z"),
        ):
            profile = deepcopy(self.example)
            edit(profile)
            self.select(profile)
            self.capture(refuse=True)
        self.select(self.example)
        self.capture("undeclared", refuse=True)
        self.capture("one", scenario="refuse", refuse=True)
        self.assertFalse(self.work.exists())

    def test_replay_binds_selected_issuance_and_population(self):
        profile = deepcopy(self.example)
        profile.update(owner="additional-owner", source_reviewer="additional-source-reviewer")
        profile["selection"]["version"] = 2
        profile["controls"]["B006"]["requires"].append("review")
        self.select(profile)
        result = self.capture("one", "--withhold", "review")
        directory = self.work / "one"
        packet = json.loads((directory / "packet-1.json").read_bytes())
        self.assertEqual(packet["witnesses"]["owner"]["actor"], profile["owner"])
        receipt = json.loads((directory / "receipt-1.json").read_bytes())
        self.assertEqual(receipt["controls"]["B006"]["behavior"], "UNKNOWN")
        self.assertEqual(receipt["controls"]["D003"]["behavior"], "PASS")
        self.assertEqual(receipt["controls"]["B006"]["binding"]["version"], 2)
        self.assertEqual(receipt["controls"]["B006"]["binding"]["policy"], result["profile"])

        def verify(data, opts):
            anchors = pilot.attest(data)
            files = [self.root / "packet", self.root / "anchors"]
            for path, value in zip(files, (data, anchors)):
                path.write_bytes(pilot.encode(value))
            return subprocess.run([sys.executable, "-IB", CHECK, "--packet", files[0],
                                   "--anchors", files[1], "--anchor-sha256", profiles.digest(anchors),
                                   *opts], capture_output=True, timeout=30).returncode

        self.assertEqual(verify(packet, self.options), 10)
        self.assertEqual(verify(dict(packet, id="two"), self.options), 20)
        self.assertEqual(verify(packet, [*self.options[:-1], "wrong-issuer"]), 20)
        self.assertEqual(verify(packet, ["--profile-sha256", profiles.PILOT]), 20)
        packet["journal"]["records"].pop()
        self.assertEqual(verify(packet, self.options), 20)

    def test_disclosures_share_one_basis_and_equal_outcomes_can_differ(self):
        main = self.capture()
        other = deepcopy(self.example)
        other["selection"]["version"] += 1
        self.select(other)
        self.capture("two", refuse=True)
        self.command("deliver", refuse=True)
        self.assertFalse((self.work / "two").exists())
        self.select(self.example)
        self.capture("one-limited", "--source-anchor-sha256", "0"*64, refuse=True)
        self.capture("one-limited", "--source-anchor-sha256", main["anchors"], "--withhold", "review")
        self.assertFalse((self.work / "one-limited/source.sqlite").exists())
        self.capture("two")
        self.assertEqual(len(self.command("deliver")), 3)
        self.assertEqual(self.command("deliver"), [])
        groups = list(self.command("claims")["groups"].values())
        self.assertEqual(len(groups), 6)
        e015 = {g["basis"]["execution"]: g for g in groups if g["basis"]["control"] == "E015"}
        self.assertEqual(e015["one"]["basis"]["ledger_head"], e015["two"]["basis"]["ledger_head"])
        self.assertNotEqual(e015["one"]["basis"]["instance"], e015["two"]["basis"]["instance"])
        self.assertEqual(e015["one"]["disposition"], "INCOMPLETE")
        self.assertEqual(e015["one"]["members"][1]["gaps"], {"review": "WITHHELD"})
        self.assertEqual(e015["two"]["disposition"], "UNDECIDED")
        expired = self.command("claims", "--evidence-at", "2099-01-01T00:00:00.000Z")
        self.assertEqual({g["disposition"] for g in expired["groups"].values()}, {"EXPIRED"})
        self.assertIn("Unexpired at", self.command("report", "--evidence-at", "2098-12-31T23:59:59.999Z"))

    def provision(self, workspace="lab-a"):
        self.authority = self.root / ("authority-" + workspace + ".sqlite")
        source = SHARE / "lab-b-policy.json" if INSTALLED else ROOT / "product/evidence_governance/tests/fixtures/authority.json"
        policy = self.root / (workspace + ".json")
        data = source.read_bytes().replace(b"lab-b", workspace.encode())
        policy.write_bytes(data)
        self.native("install-policy", "--policy", policy, "--policy-sha256", hashlib.sha256(data).hexdigest(),
                    "--expected-generation", "new")
        sessions = {}
        for name in ("submitter", "reviewer"):
            credential = self.root / (name + "-" + workspace)
            issued = self.native("issue-session", "--operator", name, "--ttl-seconds", "300",
                                 "--credential-out", credential)
            sessions[name] = (issued["session_id"], credential.read_bytes())
        return sessions

    def native(self, name, *args):
        return pilot.native("authority-local", name, "--db", self.authority, *args)

    def govern(self, actor, action, previous=None, refuse=False):
        return self.command("govern", "--id", "one", "--ack-sha256", self.ack,
                            "--action", action, "--reason", "Reviewed synthetic sample",
                            "--authority-db", self.authority,
                            *(["--previous-review", previous] if previous else []),
                            session=self.sessions[actor][1], refuse=refuse)

    def test_authenticated_challenge_retry_revocation_and_correction(self):
        source = self.capture()
        self.command("deliver")
        row, = self.command("status")
        self.assertEqual(row["review"], "OPEN")
        self.ack = row["ack_sha256"]
        self.command("review", "--id", "one", "--actor", "local-assessor", "--action", "REVIEWED",
                     "--ack-sha256", self.ack, "--reason", "label", refuse=True)
        self.sessions = self.provision("lab-b")
        self.govern("submitter", "REGISTERED", refuse=True)
        self.sessions = self.provision()
        self.govern("reviewer", "REGISTERED", refuse=True)
        register = self.govern("submitter", "REGISTERED")
        self.assertEqual(self.command("status")[0]["review"], "OPEN")
        registered = profiles.digest(register)
        self.govern("submitter", "REVIEWED", registered, refuse=True)
        reviewed = self.govern("reviewer", "REVIEWED", registered)
        self.assertEqual(reviewed["actor"], "reviewer")
        self.assertEqual(reviewed["authorization"]["policy_sha256"],
                         self.example["selection"]["authorities"]["lab-a"])
        earlier, = self.command("status")
        self.assertEqual(earlier["reliance"], "UNDECIDED")
        self.command("rely", "--id", "one", "--actor", "local-reliance-owner", "--action", "RELY",
                     "--ack-sha256", self.ack, "--review-head", profiles.digest(reviewed),
                     "--reason", "unsupported", refuse=True)
        challenge = self.govern("reviewer", "CHALLENGED", profiles.digest(reviewed))
        self.assertEqual(self.govern("reviewer", "REVIEWED", registered), reviewed)
        self.assertEqual(self.command("status")[0]["review"], "CHALLENGED")
        self.assertEqual(self.command("status", "--as-of", str(earlier["as_of"])), [earlier])
        self.native("revoke-session", "--session-id", self.sessions["reviewer"][0])
        self.govern("reviewer", "WITHDRAWN", profiles.digest(challenge), refuse=True)
        self.command("project", "--id", "one", "--revision", "2", "--previous", source["intent"],
                     "--anchor-sha256", source["anchors"], "--withhold", "review")
        self.command("deliver")
        first, second = self.command("status")
        self.assertTrue(first["superseded"])
        self.assertEqual(first["review"], "CHALLENGED")
        self.assertEqual(second["review"], "OPEN")
        self.assertEqual(second["receipt"]["intake"], "PENDING")
        self.govern("submitter", "REGISTERED", refuse=True)

    def test_expiry_distinct_from_grant_and_session(self):
        profile = deepcopy(self.example)
        profile["selection"]["evidence_expires_at"] = "2000-01-01T00:00:00.000Z"
        self.select(profile)
        self.capture()
        self.command("deliver")
        self.ack = self.command("status")[0]["ack_sha256"]
        self.sessions = self.provision()
        pin = profiles.digest(self.govern("submitter", "REGISTERED"))
        self.govern("reviewer", "REVIEWED", pin, refuse=True)
        self.govern("reviewer", "CHALLENGED", pin)
        self.assertIn("Expired at", self.command("report"))
        self.assertEqual(self.command("status")[0]["evidence_validity"]["state"], "EXPIRED")

    def test_stopped_copy_verifies_authority_history_and_unchanged_handoff(self):
        self.capture()
        self.command("deliver")
        self.ack = self.command("status")[0]["ack_sha256"]
        self.sessions = self.provision()
        older = self.root / "before.sqlite"
        older.write_bytes(self.authority.read_bytes())
        registration = self.govern("submitter", "REGISTERED")
        reviewed = self.govern("reviewer", "REVIEWED", profiles.digest(registration))
        self.govern("reviewer", "CHALLENGED", profiles.digest(reviewed))
        self.native("revoke-session", "--session-id", self.sessions["reviewer"][0])
        files = [self.work / "inbox.sqlite", self.work / "outbox.sqlite", self.authority]

        def pins():
            return [pilot.sha(p.read_bytes()) for p in files]

        before = pins()
        def audit(authority, authority_pin, refuse):
            return self.command("audit-governance", "--inbox-sha256", before[0], "--outbox-sha256", before[1],
                                "--authority-db", authority, "--authority-sha256", authority_pin,
                                refuse=refuse)
        audit(older, pilot.sha(older.read_bytes()), True)
        audit(self.authority, "0"*64, True)
        sidecar = Path(str(files[0]) + "-wal")
        sidecar.touch()
        audit(self.authority, before[2], True)
        sidecar.unlink()
        result = audit(self.authority, before[2], False)
        self.assertEqual(result["governance_events"], 3)
        self.assertEqual(result["timeline_position"], 4)
        self.assertFalse(result["authority_granted"])
        self.assertEqual(pins(), before)


if __name__ == "__main__":
    unittest.main()
