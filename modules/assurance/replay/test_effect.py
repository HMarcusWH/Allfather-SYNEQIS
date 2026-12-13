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

SCOPE = dict(source_system="demo", tenant="synthetic", workspace="council-lab")


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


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
                self.assertEqual(obs["configuration_status"], "UNBOUND")
                self.assertIsNone(obs["configuration_use"])
                for item in ("proposal", "verdict", "action"):
                    self.assertEqual(obs[item + "_sha256"], scenario[item + "_digest"])
                self.assertEqual(obs["request_sha256"], scenario["cases"]["request"]["request_digest"])
                self.assertEqual(obs["evidence_sha256"], [self.report["evidence_digest"]])
                self.assertNotIn("snapshot_sha256", obs)
                self.assertEqual(obs["sequence"], self.report["history"]["sequence"])
                self.assertEqual(obs["tip_sha256"], self.report["history"]["tip"])
        self.assertEqual(before, hashlib.sha256(self.path.read_bytes()).digest())
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def configured_fixture(self):
        target = self.root / self._testMethodName
        result = subprocess.run([BIN / "syneqis-cli", "adaptation-demo", "--out", target],
                                capture_output=True, check=True, timeout=60)
        report = json.loads(result.stdout)
        path = target / "authority.sqlite3"
        options = {"snapshot": path, "sequence": report["decision_sequence"],
                   "tip-sha256": report["decision_tip_sha256"]}
        return path, report["configured_requests"], options

    def test_selection_applicability_after_rotation_and_rollback(self):
        path, requests, options = self.configured_fixture()
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            selections = db.execute("""SELECT s.position,s.digest,c.version,c.configuration,c.prompt,
                                      c.provider,c.contract_schema FROM adaptation_selections s
                                      JOIN adaptation_candidates c ON s.candidate=c.digest
                                      ORDER BY s.position""").fetchall()
        self.assertEqual([row["version"] for row in selections], ["01", "02", "01"])
        self.assertNotEqual(selections[0]["digest"], selections[2]["digest"])
        for index, name in enumerate(("original", "updated", "restored")):
            reply = self.observe(**options, **{"request-sha256": requests[name]})
            self.assertEqual(reply.returncode, 0, reply.stderr)
            observation = json.loads(reply.stdout)
            self.assertEqual(observation["configuration_status"], "BOUND")
            usage = observation["configuration_use"]
            row = selections[index]
            self.assertEqual(usage["slot"], "briefing")
            self.assertEqual(usage["selection_sha256"], row["digest"].hex())
            self.assertLess(row["position"], usage["use_position"])
            if index + 1 < len(selections):
                self.assertLess(usage["use_position"], selections[index + 1]["position"])
            for key in ("configuration", "provider", "prompt", "contract_schema"):
                self.assertEqual(usage[key + "_sha256"], hashlib.sha256(row[key]).hexdigest())

    def test_configuration_corruption_blocks_observation(self):
        path, requests, options = self.configured_fixture()
        edits = [
            ("adaptation_candidates", "UPDATE adaptation_candidates SET prompt=x'00' WHERE version='01'"),
            ("adaptation_assessments", "UPDATE adaptation_assessments SET report=x'00'"),
            ("adaptation_selections", "UPDATE adaptation_selections SET candidate=zeroblob(32)"),
            ("adaptation_selections", "UPDATE adaptation_selections SET position=9000 WHERE predecessor IS NULL"),
            ("adaptation_attempts", "UPDATE adaptation_attempts SET reason='REFUSED' WHERE command='APPLY'"),
            ("authority_evaluations", "UPDATE authority_evaluations SET reason='DENIED' WHERE permission='adaptation.read'"),
        ]
        for index, (table, sql) in enumerate(edits):
            with self.subTest(table=table, sql=sql):
                damaged = self.root / f"damaged-configuration-{index}.sqlite3"
                shutil.copyfile(path, damaged)
                with closing(sqlite3.connect(damaged)) as db, db:
                    db.execute(f'DROP TRIGGER IF EXISTS "{table}_no_update"')
                    self.assertGreater(db.execute(sql).rowcount, 0)
                self.refused(self.observe(**{**options, "snapshot": damaged, "request-sha256": requests["original"]}))

    def test_submit_permission_alone_does_not_expose_selection_status(self):
        path = self.root / "submit-only.sqlite"
        shutil.copyfile(self.path, path)
        cli = BIN / "syneqis-cli"
        token = path.parent / "submit-only-token"
        subprocess.run([cli, "authority-local", "issue-session", "--db", path, "--operator", "producer",
                        "--ttl-seconds", "300", "--credential-out", token], capture_output=True, check=True, timeout=30)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            payload, raw = db.execute("SELECT content,envelope FROM decision_proposals "
                                      "WHERE proposal_id='written'").fetchone()
        envelope = json.loads(raw)
        usage = {name + "_sha256": "0"*64 for name in ("selection", "configuration", "prompt", "provider", "contract_schema")}
        arguments = dict(mission=envelope["mission"], agent=envelope["agent"], contract=envelope["contract"],
                         version=1, citations=envelope["citations"], payload_sha256=envelope["content_sha256"],
                         profile="RESEARCH_NOTE", proposal="configured", configuration_use=dict(usage, slot="briefing"))
        request = wire(dict(schema="syneqis-operator-decision/v1", operation="SUBMIT_CONFIGURED_PROPOSAL",
                            scope=SCOPE, arguments=arguments))
        body, manifest = self.root / "submit-only-body", self.root / "submit-only-request"
        body.write_bytes(payload)
        manifest.write_bytes(request)
        reply = subprocess.run([cli, "operator-decision", "--db", path, "--request", manifest,
                                "--request-sha256", hashlib.sha256(request).hexdigest(), "--payload", body],
                               input=token.read_bytes(), capture_output=True, timeout=30)
        self.assertEqual(reply.returncode, 20, reply.stderr)
        self.assertEqual(json.loads(reply.stdout)["receipt"]["reason"], "CONFIGURATION_READ_DENIED")

    def test_configured_submission_retries_at_original_position(self):
        path, requests, options = self.configured_fixture()
        cli = BIN / "syneqis-cli"
        token = path.parent / "credential"
        subprocess.run([cli, "authority-local", "issue-session", "--db", path, "--operator", "producer",
                        "--ttl-seconds", "300", "--credential-out", token], capture_output=True, check=True, timeout=30)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            payload, raw = db.execute("SELECT content,envelope FROM decision_proposals "
                                      "WHERE proposal_id='note-original'").fetchone()
            current = db.execute("SELECT digest FROM adaptation_selections ORDER BY position DESC LIMIT 1").fetchone()[0]
        envelope = json.loads(raw)
        usage = dict(envelope["configuration_use"])
        del usage["use_position"], usage["schema"]
        body = path.parent / "payload"
        body.write_bytes(payload)

        def submit(label, expected, **changes):
            arguments = dict(mission=envelope["mission"], agent=envelope["agent"], contract=envelope["contract"],
                             version=1, citations=envelope["citations"], payload_sha256=envelope["content_sha256"],
                             profile="RESEARCH_NOTE", proposal=label, configuration_use={**usage, **changes})
            request = wire(dict(schema="syneqis-operator-decision/v1", operation="SUBMIT_CONFIGURED_PROPOSAL",
                                scope=SCOPE, arguments=arguments))
            manifest = path.parent / "submit"
            manifest.write_bytes(request)
            reply = subprocess.run([cli, "operator-decision", "--db", path, "--request", manifest,
                                    "--request-sha256", hashlib.sha256(request).hexdigest(), "--payload", body],
                                   input=token.read_bytes(), capture_output=True, timeout=30)
            self.assertEqual(reply.returncode, expected, reply.stderr)
            return json.loads(reply.stdout)["receipt"]

        retry = submit("note-original", 0)
        self.assertEqual(retry["reason"], "ALREADY_RECORDED")
        self.assertEqual(retry["sha256"], hashlib.sha256(raw).hexdigest())
        reply = self.observe(**options, **{"request-sha256": requests["original"],
                                           "proposal-basis-sha256": retry["proposal_basis_sha256"]})
        self.assertEqual(reply.returncode, 0, reply.stderr)
        # An old receipt cannot govern a new proposal, even after restoring
        # the same candidate. The later receipt cannot replace the old one.
        self.assertEqual(submit("new-note", 20)["reason"], "STALE_SELECTION")
        self.assertEqual(submit("note-original", 20, selection_sha256=current.hex())["reason"], "STALE_SELECTION")
        for key in ("configuration_sha256", "provider_sha256", "prompt_sha256", "contract_schema_sha256"):
            rejected = submit("new-note", 20, selection_sha256=current.hex(), **{key: "0" * 64})
            self.assertEqual(rejected["reason"], "CONTENT_PIN_MISMATCH")
            self.assertIsNone(rejected["proposal_basis_sha256"])
        accepted = submit("new-note", 0, selection_sha256=current.hex())
        self.assertEqual(accepted["reason"], "PROPOSAL_SUBMITTED")
        self.assertNotEqual(accepted["sha256"], retry["sha256"])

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

    def test_detached_mission_pin_binds_objective_even_with_rewritten_audit(self):
        changed = self.root / "rewritten-mission.sqlite3"
        shutil.copyfile(self.path, changed)
        with closing(sqlite3.connect(changed)) as db:
            db.row_factory = sqlite3.Row
            p = db.execute("SELECT * FROM decision_proposals WHERE proposal_id='written'").fetchone()
            key = (p["mission_id"],)
            m = db.execute("SELECT * FROM decision_missions WHERE mission_id=?", key).fetchone()
            a = db.execute("SELECT * FROM decision_activations WHERE mission_id=?", key).fetchone()
            receipt = dict(SCOPE, schema="syneqis-proposal-basis/v1", mission=p["mission_id"],
                           proposal="written", proposal_sha256=p["submission_digest"].hex(),
                           submitted_at=p["submitted_at"], created_at=m["created_at"],
                           activated_at=a["activated_at"], creation_sha256=m["intent_digest"].hex(),
                           activation_sha256=a["intent_digest"].hex(),
                           objective_sha256=hashlib.sha256(m["objective"].encode()).hexdigest())
            digest = hashlib.sha256(wire(receipt)).hexdigest()
            db.execute("DROP TRIGGER decision_missions_no_update")
            obj = "Alternate research brief"
            new = wire(dict(json.loads(m["intent"]), objective_sha256=hashlib.sha256(obj.encode()).hexdigest()))
            db.execute("UPDATE decision_missions SET objective=?,intent=?,intent_digest=? WHERE mission_id=?",
                       (obj, new, hashlib.sha256(new).digest(), *key))
            db.commit()
        options = {"proposal-basis-sha256": digest}
        original = self.observe(**options)
        self.assertEqual(original.returncode, 0, original.stderr)
        self.assertEqual(json.loads(original.stdout)["proposal_basis_sha256"], digest)
        self.assertEqual(self.observe(snapshot=changed).returncode, 0)
        self.refused(self.observe(snapshot=changed, **options))
        self.refused(self.observe("denied", **options))

    def test_detached_policy_activation_boundary_and_inventory(self):
        path = self.root / "activations.json"

        def observe(data, snapshot=self.path, pin=None):
            path.write_bytes(data)
            return self.observe(snapshot=snapshot, **{"policy-activations": path,
                                "policy-activations-sha256": pin or hashlib.sha256(data).hexdigest()})

        empty = observe(b"[]")
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertEqual(json.loads(empty.stdout)["policy_revision_at_verdict"], 0)
        self.refused(self.observe(**{"policy-activations": path}))
        self.refused(self.observe(**{"policy-activations-sha256": "aa" * 32}))
        self.refused(observe(b"[]", pin="ab" * 32))
        for bad in (b"[]\n", b"[{}]", b"{}", b" " * (1 + (128 << 10))):
            self.refused(observe(bad))
        changed = self.root / "rotated-policy.sqlite3"
        shutil.copyfile(self.path, changed)
        base = dict(SCOPE, schema="syneqis-arbiter-rules/v1", revision=0, predecessor_sha256=None, rules=[])
        prior = hashlib.sha256(wire(base)).digest()
        draft = wire(dict(base, revision=1, predecessor_sha256=prior.hex()))
        digest = hashlib.sha256(draft).digest()
        with closing(sqlite3.connect(changed)) as db:
            # Model a draft before mission creation, selecting a fixture
            # evaluation outside the independently checked ancestry.
            pos = db.execute("SELECT min(position) FROM authority_evaluations WHERE permission='valkyrie.register'").fetchone()[0]
            db.execute("DROP TRIGGER authority_evaluations_no_update")
            db.execute("UPDATE authority_evaluations SET permission='policy_change.propose' WHERE position=?", (pos,))
            db.execute("INSERT INTO adjudication_policy_proposals VALUES(?,?,?)", (digest, pos, draft))
            db.execute("INSERT INTO adjudication_policy_attempts VALUES(?,?,?,'POLICY_PROPOSED')", (pos, digest, digest))
            db.execute("INSERT INTO adjudication_policy_history VALUES(?,?,?,1,?,?)", (*SCOPE.values(), digest, prior))
            db.commit()
        used = json.loads(empty.stdout)["policy_checked_through"]
        receipt = dict(SCOPE, schema="syneqis-policy-activation/v1", revision=1, policy_sha256=digest.hex(),
                       predecessor_sha256=prior.hex(), proposed_at=pos, after_position=used)
        ok = observe(wire([receipt]), changed)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["policy_revision_at_submission"], 0)
        for records in ([], [receipt, receipt], [dict(receipt, revision=2)], [dict(receipt, workspace="other")],
                        [dict(receipt, after_position=pos)], [dict(receipt, after_position=used - 1)],
                        [dict(receipt, after_position=used + 100000)], [dict(receipt, proposed_at=pos + 1)]):
            self.refused(observe(wire(records), changed))

        # A retained owner marker must also match the independent cut.
        with closing(sqlite3.connect(changed)) as db:
            marker = db.execute("INSERT INTO authority_evaluations(evaluated_at,generation,policy_digest,"
                                "source_system,tenant,workspace,permission,reason,matched_roles) "
                                "SELECT evaluated_at,generation,policy_digest,'demo','synthetic','council-lab',"
                                "'policy_change.activate','OWNER_ACTIVATED',x'5b5d' FROM authority_evaluations "
                                "ORDER BY position DESC LIMIT 1").lastrowid
            db.commit()
        self.refused(observe(wire([receipt]), changed))
        verified = observe(wire([dict(receipt, after_position=marker - 1)]), changed)
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_detached_segment_pin_covers_exact_tail(self):
        history = self.report["history"]
        parent = hashlib.sha256(b"syneqis-decision-segments/v1/genesis").digest()
        previous = hashlib.sha256(b"syneqis-synthetic-decision-ledger/v1/genesis").digest()
        start = b"syneqis-decision-segment/v1\0" + parent + (1).to_bytes(8, "big")
        root = hashlib.sha256(start + history["sequence"].to_bytes(8, "big") +
                              previous + bytes.fromhex(history["tip"])).hexdigest()
        valid = self.observe(**{"segment-root-sha256": root})
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual(json.loads(valid.stdout)["ledger_segments_sha256"], [root])
        self.refused(self.observe(**{"segment-root-sha256": history["tip"]}))

    def test_segment_join_across_unrelated_ledger_events(self):
        # Extend only the chain and authority records for unrelated ledger
        # events. The original selected request and all of its evidence stay fixed.
        source = self.root / "segments.sqlite3"
        shutil.copyfile(self.path, source)
        tip = bytes.fromhex(self.report["history"]["tip"])
        with closing(sqlite3.connect(source)) as db:
            template = json.loads(db.execute("SELECT envelope FROM record_ledger WHERE seq=1").fetchone()[0])
            start = self.report["history"]["sequence"] + 1
            for seq in range(start, 258):
                pos = db.execute("INSERT INTO authority_evaluations(evaluated_at,generation,policy_digest,"
                                 "source_system,tenant,workspace,permission,reason,matched_roles,actor) "
                                 "SELECT evaluated_at,generation,policy_digest,source_system,tenant,workspace,"
                                 "permission,reason,matched_roles,actor FROM authority_evaluations WHERE position=?",
                                 (template["authority_position"],)).lastrowid
                request = hashlib.sha256(f"extra-{seq}".encode()).digest()
                entry = wire(dict(template, seq=seq, predecessor=tip.hex(), authority_position=pos,
                                  request_sha256=request.hex()))
                digest = hashlib.sha256(entry).digest()
                db.execute("INSERT INTO record_ledger VALUES(?,?,?,?,?,?,?)",
                           (seq, pos, request, template["event"], tip, entry, digest))
                tip = digest
            db.commit()
            boundary = db.execute("SELECT digest FROM record_ledger WHERE seq=256").fetchone()[0]
        parent = hashlib.sha256(b"syneqis-decision-segments/v1/genesis").digest()
        previous = hashlib.sha256(b"syneqis-synthetic-decision-ledger/v1/genesis").digest()
        domain = b"syneqis-decision-segment/v1\0"
        first = hashlib.sha256(domain + parent + (1).to_bytes(8, "big") + (256).to_bytes(8, "big")
                               + previous + boundary).digest()
        last = hashlib.sha256(domain + first + (257).to_bytes(8, "big") * 2 + boundary + tip).digest()
        opts = {"sequence": 257, "snapshot": source, "tip-sha256": tip.hex()}
        observed = self.observe(**opts, **{"segment-root-sha256": last.hex()})
        self.assertEqual(observed.returncode, 0, observed.stderr)
        self.assertEqual(json.loads(observed.stdout)["ledger_segments_sha256"], [first.hex(), last.hex()])
        self.refused(self.observe(**opts, **{"segment-root-sha256": first.hex()}))

    def test_capacity_is_distinct_from_missing_or_inconsistent_evidence(self):
        for sequence in (4095, 4096, 4097):
            reply = self.observe(sequence=sequence)
            self.refused(reply)
            self.assertEqual(b"LIMIT:" in reply.stderr, sequence > 4096)
        for size in (127, 128, 129):
            snapshot = self.root / f"snapshot-{size}.sqlite3"
            shutil.copyfile(self.path, snapshot)
            with snapshot.open("r+b") as output:
                output.truncate(size << 20)
            # A deliberately different snapshot pin lets us distinguish
            # in-budget files from an observation capacity refusal.
            reply = self.observe(snapshot=snapshot, **{"snapshot-sha256": "ef" * 32})
            self.refused(reply)
            self.assertIn(b"LIMIT:" if size > 128 else b"snapshot digest mismatch", reply.stderr)
            snapshot.unlink()

    def test_t04_publication_replays_across_briefing_schema_upgrade(self):
        # The release observer lives alongside its independent executable
        # checks in a distribution. Reproduce that layout in this test.
        bins = self.root / "publication-bin"
        bins.mkdir()
        checker = bins / "syneqis-release-check"
        shutil.copyfile(HERE.parents[1] / "release" / "check_release.py", checker)
        effect = bins / "syneqis-effect-check"
        shutil.copyfile(CHECK, effect)
        effect.chmod(0o700)
        (bins / "syneqis-verifier").symlink_to(BIN / "syneqis-verifier")
        release = self.root / "publication"
        case = json.loads(subprocess.check_output(
            [BIN / "syneqis-cli", "release-demo", "--out", release], timeout=60))
        original = release / case["database"]
        snapshot = release / "upgraded.sqlite3"
        shutil.copyfile(original, snapshot)
        original_pin = hashlib.sha256(original.read_bytes()).hexdigest()

        def run(pin):
            return subprocess.run([
                sys.executable, "-I", checker, "--snapshot", snapshot, "--snapshot-sha256", pin,
                "--plan", release / "approved-plan.json", "--source-cut", release / "source-cut.json",
                "--request-sha256", case["request_sha256"], "--sequence", str(case["history"]["sequence"]),
                "--tip-sha256", case["history"]["tip"],
                "--publication-sha256", case["release"]["publication"]["receipt_sha256"],
                "--release", release / "release" / "review-full", "--audience", "review-full",
            ], capture_output=True, timeout=30)

        before = run(original_pin)
        self.assertEqual(before.returncode, 0, before.stderr)
        with closing(sqlite3.connect(snapshot)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (9,))
            db.execute("PRAGMA user_version=10")
        self.refused(run(hashlib.sha256(snapshot.read_bytes()).hexdigest()))
        # Model only the additive table used by the read-only compatibility
        # check. This fixture cannot create or authorize recipient events.
        with closing(sqlite3.connect(snapshot)) as db:
            db.execute("CREATE TABLE briefing_recipient_events(position INTEGER PRIMARY KEY, "
                       "request_digest BLOB, command TEXT, actor TEXT, predecessor BLOB, "
                       "envelope BLOB, digest BLOB) STRICT")
        self.refused(run(original_pin))
        observed = run(hashlib.sha256(snapshot.read_bytes()).hexdigest())
        self.assertEqual(observed.returncode, 0, observed.stderr)
        self.assertEqual(observed.stdout, before.stdout)
        self.assertEqual(hashlib.sha256(original.read_bytes()).hexdigest(), original_pin)
        with closing(sqlite3.connect(snapshot)) as db:
            db.execute("PRAGMA user_version=11")
        self.refused(run(hashlib.sha256(snapshot.read_bytes()).hexdigest()))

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
