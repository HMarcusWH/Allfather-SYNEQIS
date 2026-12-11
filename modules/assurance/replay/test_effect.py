"""Use the product solely to manufacture a closed fixture. Invoke the observer in isolation."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
BIN = Path(os.environ.get("SYNEQIS_BIN_DIR", HERE.parents[2] / "target/x86_64-unknown-linux-gnu/release")).resolve()
CHECK = Path(os.environ.get("SYNEQIS_EFFECT_CHECK", HERE / "check_effect.py")).resolve()


class EffectObservation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.path, cls.report = cls.fixture("first")

    @classmethod
    def fixture(cls, name):
        target = cls.root / name
        reply = subprocess.run([BIN / "syneqis-cli", "approval-demo", "--out", target],
                               capture_output=True, check=True, timeout=60)
        report = json.loads(reply.stdout)
        return target / report["database"], report

    def observe(self, scenario="written", **options):
        flags = {"snapshot": self.path, "source-system": "demo", "tenant": "synthetic",
                 "workspace": "council-lab",
                 "request-sha256": self.report["scenarios"][scenario]["cases"]["request"]["request_digest"],
                 "sequence": self.report["history"]["sequence"], "tip-sha256": self.report["history"]["tip"]}
        flags.update(options)
        argv = [sys.executable, "-I", CHECK]
        for k, v in flags.items():
            argv.extend(["--" + k, str(v)])
        return subprocess.run(argv, cwd=self.root, env={}, capture_output=True, timeout=15)

    def refused(self, reply):
        self.assertNotEqual(reply.returncode, 0)
        self.assertEqual(reply.stdout, b"")
        self.assertNotIn(b"Traceback", reply.stderr)
        self.assertIn(b"refused", reply.stderr)

    def test_observe_known_requests_without_authority(self):
        states = {"written": ("LOCAL_RECORD_WRITTEN", 1), "denied": ("DENIED", 0),
                  "revoked": ("APPROVAL_REVOKED", 0), "wrong_workspace": ("APPROVED", 0),
                  "withheld": ("APPROVED", 0)}
        before = hashlib.sha256(self.path.read_bytes()).digest()
        for name, (state, count) in states.items():
            with self.subTest(name=name):
                reply = self.observe(name)
                self.assertEqual(reply.returncode, 0, reply.stderr)
                obs = json.loads(reply.stdout)
                scenario = self.report["scenarios"][name]
                self.assertEqual((obs["schema"], obs["state"], obs["effect_count"]),
                                 ("syneqis-effect-observation/v1", state, count))
                self.assertEqual(obs["effect_sha256"], scenario["action_digest"] if count else None)
                for item in ("proposal", "verdict", "action"):
                    self.assertEqual(obs[item + "_sha256"], scenario[item + "_digest"])
                self.assertEqual(obs["request_sha256"], scenario["cases"]["request"]["request_digest"])
                self.assertEqual(obs["evidence_sha256"], [self.report["evidence_digest"]])
                self.assertNotIn("snapshot_sha256", obs)
                self.assertEqual(obs["sequence"], self.report["history"]["sequence"])
                self.assertEqual(obs["tip_sha256"], self.report["history"]["tip"])
        self.assertEqual(before, hashlib.sha256(self.path.read_bytes()).digest())
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_checkpoint_scope_and_unknown_request(self):
        tip = self.report["history"]["sequence"]
        for changed in ({"workspace": "other"}, {"tenant": "other"}, {"source-system": "other"},
                        {"request-sha256": "12" * 32}, {"tip-sha256": "12" * 32},
                        {"sequence": tip + 1}, {"sequence": tip - 1}, {"sequence": 4097}):
            with self.subTest(changed=changed):
                self.refused(self.observe(**changed))
        request = self.report["scenarios"]["written"]["cases"]["request"]
        self.refused(self.observe(sequence=request["sequence"], **{"tip-sha256": request["entry_digest"]}))

    def test_divergent_valid_snapshot(self):
        other, report = self.fixture("second")
        pin = report["scenarios"]["written"]["cases"]["request"]["request_digest"]
        self.refused(self.observe(snapshot=other))
        self.refused(self.observe(snapshot=other, **{"request-sha256": pin}))
        valid = self.observe(snapshot=other, **{"request-sha256": pin, "tip-sha256": report["history"]["tip"]})
        self.assertEqual(valid.returncode, 0, valid.stderr)

    def test_effect_schema_compatibility(self):
        # Additive product schemas retain the same effect ancestry.
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            current = db.execute("PRAGMA user_version").fetchone()[0]
        for version in (4, 5, 6, 7, 8, 9, 10):
            with self.subTest(version=version):
                clone = self.root / f"version-{version}.sqlite3"
                shutil.copyfile(self.path, clone)
                with closing(sqlite3.connect(clone)) as db:
                    db.execute(f"PRAGMA user_version={version}")
                reply = self.observe(snapshot=clone)
                if 5 <= version <= current:
                    self.assertEqual(reply.returncode, 0, reply.stderr)
                    self.assertEqual(json.loads(reply.stdout)["effect_count"], 1)
                else:
                    self.refused(reply)

    def test_corrupt_materialized_state_and_upstream_trace(self):
        edits = [
            ("record_effects", "UPDATE record_effects SET payload=x'00'"),
            ("record_effects", "DELETE FROM record_effects"),
            ("record_effects", "INSERT INTO record_effects SELECT request_digest,9000,action,action_digest "
                               "FROM record_requests WHERE proposal_id='denied'"),
            ("record_requests", "UPDATE record_requests SET action=x'00' WHERE proposal_id='written'"),
            ("record_decisions", "UPDATE record_decisions SET actor='producer' WHERE decision='APPROVED'"),
            ("record_ledger", "UPDATE record_ledger SET digest=zeroblob(32) WHERE seq=4"),
            ("record_attempts", "UPDATE record_attempts SET presented_digest=zeroblob(32) WHERE reason='LOCAL_RECORD_WRITTEN'"),
            ("decision_proposals", "UPDATE decision_proposals SET content=x'01' WHERE proposal_id='written'"),
            ("decision_citations", "UPDATE decision_citations SET ordinal=2 WHERE proposal_id='written'"),
            ("decision_evidence", "UPDATE decision_evidence SET payload=x'01'"),
            ("adjudication_assessments", "UPDATE adjudication_assessments SET rationale='changed' WHERE proposal_id='written'"),
            ("adjudication_results", "UPDATE adjudication_results SET digest=zeroblob(32) WHERE proposal_id='written'"),
            ("adjudication_verdicts", "UPDATE adjudication_verdicts SET basis_digest=zeroblob(32) WHERE proposal_id='written'"),
            ("capability_checks", "UPDATE capability_checks SET agent_id='other' WHERE authority_position IN "
                                  "(SELECT submitted_at FROM decision_proposals WHERE proposal_id='written')"),
            ("authority_evaluations", "UPDATE authority_evaluations SET workspace='foreign' WHERE position IN "
                                      "(SELECT position FROM adjudication_sessions WHERE proposal_id='written')"),
        ]
        for index, (table, sql) in enumerate(edits):
            with self.subTest(table=table, sql=sql):
                damaged = self.root / f"damaged-{index}.sqlite3"
                shutil.copyfile(self.path, damaged)
                with closing(sqlite3.connect(damaged)) as db:
                    for action in ("update", "delete"):
                        db.execute(f'DROP TRIGGER IF EXISTS "{table}_no_{action}"')
                    self.assertGreater(db.execute(sql).rowcount, 0)
                    db.commit()
                scenario = "denied" if sql.startswith("INSERT") else "written"
                self.refused(self.observe(scenario, snapshot=damaged))

    def test_snapshot_digest_commits_ordinary_audit_bytes(self):
        snapshot_pin = hashlib.sha256(self.path.read_bytes()).hexdigest()
        reply = self.observe("wrong_workspace", **{"snapshot-sha256": snapshot_pin})
        self.assertEqual(reply.returncode, 0, reply.stderr)
        self.assertEqual(json.loads(reply.stdout)["snapshot_sha256"], snapshot_pin)
        self.refused(self.observe(**{"snapshot-sha256": "ab" * 32}))

        copy = self.root / "altered-audit.sqlite3"
        shutil.copyfile(self.path, copy)
        with closing(sqlite3.connect(copy)) as db:
            # A refused consume has no ledger entry. Its audit fields belong to the snapshot commitment.
            db.execute("DROP TRIGGER record_attempts_no_update")
            pos = self.report["scenarios"]["wrong_workspace"]["cases"]["consume"]["authority_position"]
            self.assertEqual(db.execute("UPDATE record_attempts SET reason='UNVERIFIED' WHERE position=?", (pos,)).rowcount, 1)
            db.commit()
        ordinary = self.observe("wrong_workspace", snapshot=copy)
        self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
        self.assertEqual(json.loads(ordinary.stdout)["effect_count"], 0)
        self.refused(self.observe("wrong_workspace", snapshot=copy, **{"snapshot-sha256": snapshot_pin}))

    def test_requires_bounded_standalone_snapshot(self):
        missing = self.root / "missing.sqlite3"
        self.refused(self.observe(snapshot=missing))
        self.assertFalse(missing.exists())
        linked = self.root / "linked.sqlite3"
        linked.symlink_to(self.path)
        self.refused(self.observe(snapshot=linked))
        copy = self.root / "unsynced.sqlite3"
        shutil.copyfile(self.path, copy)
        Path(str(copy) + "-wal").write_bytes(b"incomplete")
        self.refused(self.observe(snapshot=copy))


if __name__ == "__main__":
    unittest.main()
