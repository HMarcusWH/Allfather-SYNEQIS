"""Exercise the installed offline v3 custody boundary with genuine synthetic stores."""
from contextlib import closing, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / name) for name in ("tests", "tools", "product/exchange/api")]
import custody
import test_track_a_profiles as fixtures
from check_n10_versioned_release import observe_versioned_release


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checkpoint(path):
    with closing(sqlite3.connect(path)) as db:
        if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
            raise RuntimeError("busy synthetic store")


class CoordinatedRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cls.template = root / "estate"
        cls.template.mkdir()
        install = Path(os.environ["SYNEQIS_INSTALL"]).resolve()
        cls.binary = install / "bin"
        state = cls.template / "api"
        profile = custody.recipient.digest(json.loads((custody.projection.TRACK / "profile.json").read_bytes()))
        custody.store.create(state, pin(install / "install-manifest.json"), profile)
        custody.store.issue(state, "a", root / "private.token", 3600, ("tenant-a", "lab-a", "review-lab", ["test"], 0))
        pilot = cls.template / "pilot"
        subprocess.run([cls.binary / "syneqis-track-a", "demo", "--work", pilot],
                       stdout=subprocess.DEVNULL, timeout=60, check=True)
        events = custody.projection.read_events(pilot / "inbox.sqlite", cls.binary / "syneqis-track-a-check", profile)
        custody.store.publish(state, "test", events)

        case = fixtures.Profile()
        case.setUp()
        cls.addClassCleanup(case.doCleanups)
        folder = cls.template / "handoff"
        (folder / "authority").mkdir(parents=True)
        case.work = folder / "track"
        shutil.copyfile(case.path, folder / "profile.json")
        source = case.capture()
        case.command("deliver")
        case.ack = case.command("status")[0]["ack_sha256"]
        case.sessions = case.provision()
        cls.stale = case.authority.read_bytes()
        registered = case.govern("submitter", "REGISTERED")
        case.govern("reviewer", "REVIEWED", fixtures.profiles.digest(registered))
        case.capture("one-limited", "--source-anchor-sha256", source["anchors"], "--withhold", "review")
        case.capture("outside", scenario="refuse")
        case.command("project", "--id", "one", "--revision", "2", "--previous", source["intent"],
                     "--anchor-sha256", source["anchors"], "--withhold", "review")
        case.command("deliver")
        checkpoint(case.authority)
        shutil.copyfile(case.authority, folder / "authority/lab-a.snapshot")
        case.provision("lab-b")
        checkpoint(case.authority)
        shutil.copyfile(case.authority, folder / "authority/lab-b.snapshot")
        for path in cls.template.rglob("source.sqlite"):
            checkpoint(path)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.live, self.archive, self.restored = [self.root / name for name in ("estate", "archive", "restored")]
        self.live.mkdir()
        custody.scan(self.template, self.live, source=True)
        self.plan = self.live / custody.HANDOFF_PLAN
        self.authority = self.live / "handoff/authority/lab-a.snapshot"

    def command(self, *args, refuse=False, program="syneqis-exchange-custody"):
        result = subprocess.run([self.binary / program, *args], capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 20 if refuse else 0, result.stderr)
        if refuse:
            self.assertFalse(result.stdout)
        else:
            return result.stdout

    def approve(self):
        data = self.command("plan", "--closed", "--root", self.live,
                            "--issuer", "synthetic-lab", "--profile-sha256", fixtures.PROFILE_PIN)
        self.assertEqual(json.loads(data)["authority_sha256"], {
            "lab-a": pin(self.authority), "lab-b": pin(self.authority.with_name("lab-b.snapshot"))})
        self.plan.write_bytes(data)
        return ["--handoff-plan-sha256", pin(self.plan)]

    def retire(self):
        with redirect_stdout(io.StringIO()):
            observe_versioned_release(self.binary / "syneqis-cli", self.root / "exercise")
        inbox = self.root / "exercise/versioned-recipient/reliance/reliance.sqlite3"
        ledger = Path(str(inbox) + ".n10-review.sqlite3")
        for path in (inbox, ledger):
            checkpoint(path)
        flags = ["--closed", "--inbox", inbox, "--inbox-sha256", pin(inbox), "--review-sha256", pin(ledger)]
        command = "syneqis-review-retire"
        preflight = json.loads(self.command("preflight", *flags, program=command))
        decision = self.root / "decision.json"
        policy = hashlib.sha256(b"synthetic records policy").hexdigest()
        decision.write_text(json.dumps({"schema": "syneqis-review-retirement-decision/v1", "action": "ARCHIVE_ONLY",
            "owner": "owner", "custodian": "records", "custodian_policy_sha256": policy,
            "cut_sha256": preflight["cut_sha256"]}))
        archive = self.command("archive", *flags, "--out", self.live / "retirement", "--decision", decision,
                               "--decision-sha256", pin(decision), "--custodian-policy-sha256", policy, program=command)
        return ["--retirement-receipt-sha256", json.loads(archive)["receipt_sha256"]]

    def test_offline_round_trip_with_archived_n10_and_governance(self):
        retirement = self.retire()
        # A separately retired N10 history can also travel without Track A v2.
        (self.live / "handoff").rename(self.root / "selected")
        only = json.loads(self.command("backup", "--closed", "--root", self.live,
                                      "--out", self.root / "retired", *retirement))
        self.assertNotIn("handoff", only)
        (self.root / "selected").rename(self.live / "handoff")
        handoff = self.approve()
        before = custody.scan(self.live)
        backup = ["backup", "--closed", "--root", self.live, "--out", self.archive]
        self.command(*backup, *handoff, refuse=True)
        self.assertFalse(self.archive.exists())
        result = json.loads(self.command(*backup, *handoff, *retirement))
        self.assertEqual(result["schema"], custody.COORDINATED)
        audit = result["handoff"]["observations"]
        self.assertEqual((audit["governance_events"], audit["versions"]), (2, 4))
        self.assertGreater(result["retirement"]["events"], 0)
        self.assertTrue(result["retirement"]["archive_only"])
        self.assertEqual(only["retirement"], result["retirement"])
        restore = ["restore", "--closed", "--archive", self.archive, "--sha256", result["manifest_sha256"],
                   "--out", self.restored]
        self.command(*restore, *retirement, refuse=True)
        self.command(*restore, *handoff, retirement[0], "0" * 64, refuse=True)
        self.assertFalse(self.restored.exists())
        replay = json.loads(self.command(*restore, *handoff, *retirement))
        self.assertEqual(replay["handoff"], result["handoff"])
        self.assertEqual(replay["retirement"], result["retirement"])
        self.assertFalse(replay["authority_granted"])
        self.assertEqual(replay["active_connections_revoked"], 1)
        self.assertEqual(custody.scan(self.live), before)
        self.assertEqual(custody.scan(self.archive / "estate"), before)
        self.assertEqual(custody.scan(self.restored), {**before, "api/exchange.sqlite": replay["restored_exchange_sha256"]})
        for path in self.restored.rglob("*.snapshot"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
        self.command(*restore, *handoff, *retirement, refuse=True)

    def test_stopped_empty_queue_keeps_retirement_verification(self):
        worker = self.binary / "syneqis-exchange-worker"
        queue = self.live / "queue"
        subprocess.run([worker, "init", "--queue", queue, "--api-state", self.live / "api"],
                       capture_output=True, check=True, timeout=30)
        subprocess.run([worker, "stop", "--queue", queue], capture_output=True, check=True, timeout=30)
        retirement = self.retire()
        (self.live / "handoff").rename(self.root / "selected")
        backup = ["backup", "--closed", "--root", self.live, "--out", self.archive]
        self.command(*backup, retirement[0], "0" * 64, refuse=True)
        self.assertFalse(self.archive.exists())
        result = json.loads(self.command(*backup, *retirement))
        self.assertEqual(result["retirement"]["receipt_sha256"], retirement[1])
        self.assertEqual(result["schema"], custody.COORDINATED)
        restore = ["restore", "--closed", "--archive", self.archive, "--sha256", result["manifest_sha256"],
                   "--out", self.restored]
        self.command(*restore, refuse=True)
        self.assertFalse(self.restored.exists())
        self.assertEqual(json.loads(self.command(*restore, *retirement))["retirement"], result["retirement"])

    def test_handoff_plan_covers_exchange_and_prevents_manifest_downgrade(self):
        flags = self.approve()
        custody.store.revoke(self.live / "api", "a")
        backup = ["backup", "--closed", "--root", self.live, "--out", self.archive]
        self.command(*backup, *flags, refuse=True)
        self.assertFalse(self.archive.exists())
        current = self.approve()
        result = json.loads(self.command(*backup, *current))
        self.assertNotIn("retirement", result)
        path = self.archive / "manifest.json"
        manifest = json.loads(path.read_bytes())
        manifest.update(schema=custody.LEGACY, cut={k: manifest["cut"][k] for k in ("exchange", "tracks")})
        path.write_bytes(custody.recipient.encode(manifest))
        self.command("restore", "--closed", "--archive", self.archive, "--sha256", pin(path),
                     "--out", self.restored, *current, refuse=True)
        self.assertFalse(self.restored.exists())

    def test_new_plan_cannot_replace_evidence(self):
        backup = ["backup", "--closed", "--root", self.live, "--out", self.archive]
        flags = self.approve()
        self.command(*backup, refuse=True)
        self.command(*backup, flags[0], "0" * 64, refuse=True)
        original = self.authority.read_bytes()
        self.authority.chmod(0o600)
        self.authority.write_bytes(self.stale)
        self.command(*backup, *flags, refuse=True)
        self.command(*backup, *self.approve(), refuse=True)
        self.authority.write_bytes(original)
        other = self.authority.with_name("lab-b.snapshot")
        other.chmod(0o600)
        previous = other.read_bytes()
        other.write_bytes(original)
        self.authority.write_bytes(previous)
        self.command(*backup, *self.approve(), refuse=True)
        self.authority.write_bytes(original)
        other.write_bytes(previous)
        work = self.live / "handoff/track"
        for name in ("one/before.json", "one/ledger.json", "one-limited/original.json", "one/receipt-2.json"):
            with self.subTest(file=name):
                path = work / name
                raw = path.read_bytes()
                path.write_bytes(b"{}")
                self.command(*backup, *self.approve(), refuse=True)
                self.assertFalse(self.archive.exists())
                path.write_bytes(raw)
        (work / "one/receipt-3.json").write_bytes(b"{}")
        self.command(*backup, *self.approve(), refuse=True)
        self.assertFalse(self.archive.exists())

    def test_snapshot_pair_must_reproduce_committed_export(self):
        work = self.live / "handoff/track"
        for name in ("initial.json", "retry.json"):
            shutil.copyfile(work / "outside" / name, work / "one" / name)
        path = work / "one/observed.json"
        observed = json.loads(path.read_bytes())
        observed["snapshot"] = pin(work / "one/initial.json")
        path.write_bytes(custody.recipient.encode(observed))
        self.command("backup", "--closed", "--root", self.live, "--out", self.archive,
                     *self.approve(), refuse=True)
        self.assertFalse(self.archive.exists())
