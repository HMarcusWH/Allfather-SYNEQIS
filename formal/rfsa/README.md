# Check the local exact-approval effect obligation

This check covers one synthetic request, one action identity and one local SQLite effect sink. It treats valid actions as serialized transitions. Exact approval uses an independent approver and a matching request, action and scope. The model tracks current evidence and the number of materialized effects. Other input actions leave the phase unchanged. `WITHHOLD` makes evidence unavailable and preserves any earlier materialized effect.

The checker starts from `NEW` with current evidence and zero effects. It explores every action from every reachable state until no state remains unseen. The invariant requires at most one effect, an exact current approval for each write, and agreement between the effect count and the written phase. A positive control reaches one effect. The finite state check covers every modeled finite sequence because it explores the complete reachable transition relation. A model that writes again on retry yields the concrete second-write trace.

```sh
syneqis-rfsa-local-effect model --model "$MODEL" --model-sha256 "$MODEL_SHA256"
```

The model is installed as `share/syneqis/rfsa/local-effect-model.json`. Retain its digest from the intended release independently of the model file. The report binds that digest to the checked fixed point. Exit 10 reports a counterexample.

## Observe the local implementation

Run the installed `syneqis-cli approval-demo --out "$FRESH_OUTPUT"`. Close the producer and retain a consistent single-file SQLite backup of its `authority.sqlite3` in reviewer custody. Record the expected request and action commitments through the fixture trace, and retain the whole snapshot and ledger checkpoint pins separately.

The observation plan uses `syneqis-rfsa-local-effect-observation-plan/v1`. It records the `model_sha256`, the full installed `revision`, `install_manifest_sha256`, `snapshot_sha256`, `sequence`, `tip_sha256` and scope `{ "source_system": "demo", "tenant": "synthetic", "workspace": "council-lab" }`. The `requests` object names `written`, `denied`, `revoked`, `withheld` and `wrong_workspace`, each with `request_sha256` and `action_sha256`. Keep the expected observation plan digest independently.

```sh
syneqis-rfsa-local-effect observe \
  --model "$MODEL" --model-sha256 "$MODEL_SHA256" \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" --snapshot "$SNAPSHOT"
```

The command binds the installed CLI and independent `syneqis-effect-check` to the verified installation manifest. It verifies all five requests at the retained snapshot and ledger checkpoint. The supplemental read-only query checks ordinary attempts, scope, action identity, the withheld-evidence position and reuse of the committed ledger position on retry.

| Fixture | Correspondence sampled |
|---|---|
| `written` | Independent approval permits one matching local write. Premature use, self-approval, substituted action and wrong approval scope do not write. The retry returns the prior ledger position. |
| `denied` | The denied request remains denied and has zero effects. |
| `revoked` | Revocation precedes the attempted consume and there are zero effects. |
| `withheld` | The original approval remains in the history. Withholding precedes the attempted consume and there are zero effects. |
| `wrong_workspace` | The approval exists in the bound workspace and the attempted consume in the other workspace has zero effects. |

The report covers the finite model and these five implementation observations. Production authority, concurrency refinement, storage and host assumptions, other effect sinks and the other RFSA obligations retain their own evidence.
