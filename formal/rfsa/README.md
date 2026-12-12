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

## Replay additional standalone core obligations

Run the installed witness with a retained installation manifest commitment and this profile's retained digest. It verifies the CLI and the separate verifier against the installation manifest and runs both on disposable synthetic data.

```sh
syneqis-rfsa-core \
  --install-manifest-sha256 "$INSTALL_MANIFEST_SHA256" --revision "$REVISION" \
  --profile "$INSTALL/share/syneqis/rfsa/core-profile.json" \
  --profile-sha256 "$PROFILE_SHA256"
```

| Obligation | Bounded evidence | Remaining dependency |
|---|---|---|
| F1 authority conservation | Finite owner-epoch exploration and seven native authority evaluations. A read grant leaves a second permission unavailable. A new owner policy and newly issued session enable the additional permission only in the same scope. The native audit records retain the original decisions. | The checked model fixes the meaning of its two permissions. Full mediation, unchanged semantics across application capabilities, and real credential custody require their own correspondence. |
| F2 admission before invocation | The local-effect witness checks an independently approved synthetic record write and the same request's substitution and denial controls. | Each additional callback path needs a mediation and invocation-order argument. |
| F3 one durable claim | The local-effect witness checks one exact record effect and reuse of its original ledger position on retry. | Other stores, concurrency and crash or restore schedules require their own retention argument. |
| F4 revocation and reliance | Committed session revocation and policy supersession refuse subsequent use of their respective old sessions. The local-effect witness also checks prior approval revocation before consumption. | Concurrent acceptance, release, and downstream reliance need a shared ordering argument at each boundary. |
| F5 faithful export | A frozen nonempty denominator requires all three T04 revisions, including the refusal and its links. Full disclosure retains all three. Limited disclosure preserves the request with explicit withheld fields and exactly two authorized omissions. | Each additional export profile requires a retained source denominator and independently reviewed field and omission authority. |
| F6 coverage-relative exclusion | The separate verifier accepts the complete trace and refuses a changed adverse record, an omitted required record, and a substituted manifest commitment. The observer retains the exact case and trace commitment for every result. An omitted or substituted observation fails coverage. | Exclusion beyond these four fixtures requires an independently adopted violation predicate, a complete observer, and a proof that all in-scope implementation traces refine the model. |

The report binds the checker bytes, profile, source cut, expected set, native traces and exact installation. The finite exploration covers the declared abstract transition relation. The runtime samples cover the host-owned `authority-local` path and the standalone `fixture`, `export` and `verify-disclosure-v1` commands. It assumes the trusted local filesystem, clock, and SQLite behavior of the staged installation. Repeat correspondence after a change to the checker, implementation, storage or host assumptions. D-013 proposition and assumption adoption, independent qualification, and deployment correspondence remain open. The eight finite Lean proofs in the integrated development build remain under their original archive pin and replay terms.

## Join the two bounded witnesses

Add `--effect-sample "$PLAN" "$PLAN_SHA256" "$SNAPSHOT"` to the core witness command above. It checks the same installation and invokes the installed local effect witness with its pinned model and the retained observation plan. Otherwise F2 and F3 remain explicitly unobserved in that report. Each row in `correspondence` names its sampled statement, digests of the relevant report sections and its remaining proof obligations. The installation, checker, finite profile, machine, running Python and SQLite versions and declared host assumptions are in `basis`. These host facts concern the witness process. The operating environment and independent proof custody still require review.

Add `--prior-report REPORT SHA256` to compare against an independently retained report with the same correspondence fields. A changed basis, different observation commitments or a missing sample suspends reliance pending review. Identical samples leave reliance unassessed. The comparison preserves the historical digest. Neither the finite witnesses nor their agreement close D-013, independent qualification or deployment correspondence.

## Prepare and replay an independent review input

Select an audited public development installation and retain its revision, manifest digest, profile digest and build receipt independently. Choose an existing writable test directory outside the installation on the intended filesystem. Record the synthetic host, storage, clock and recovery assumptions in a separate nonempty file of at most 64 KiB. Retain its SHA-256 separately. The witness binds these bytes by digest only. The operator remains responsible for the accuracy of the statement.

```sh
review_input() {
  "$INSTALL/bin/syneqis-rfsa-core" \
    --install-manifest-sha256 "$INSTALL_MANIFEST_SHA256" --revision "$REVISION" \
    --profile "$INSTALL/share/syneqis/rfsa/core-profile.json" --profile-sha256 "$PROFILE_SHA256" \
    --effect-sample "$PLAN" "$PLAN_SHA256" "$SNAPSHOT" \
    --review-input "$WORK" "$HOST_CONTEXT" "$HOST_CONTEXT_SHA256" "$@"
}
review_input > "$BUNDLE"
sha256sum "$BUNDLE"
```

Keep the bundle and its commitment in separate reviewer custody. The `syneqis-rfsa-review-input/v1` document includes the source tree, build receipt commitment, verified file count, stable host probe results, directory device and inode, and the complete core report under `witness`. Its `correspondence` rows retain the scope and remaining questions for F1 through F6. Omitting `--effect-sample` leaves F2 and F3 unobserved and suspends reliance. The installation inventory is checked before and after the samples. The host probe exercises cross-process SQLite behavior and publication on the selected volume. Free space varies between runs and is excluded from the comparison.

On the same host and directory, repeat the invocation with the same retained inputs and the independent bundle commitment. Preserve the original output.

```sh
review_input --check-review-input "$BUNDLE" "$BUNDLE_SHA256" > "$FRESH_BUNDLE"
```

Exit 20 indicates a refused check, including a changed pin or a difference from the freshly generated bytes. Replacing the bundle and computing a new digest cannot make different observations match. A match can reproduce a partial sample. Always inspect `witness.review.missing_obligations` and every residual. A changed environment requires a new input and independent review. This command does not replay the archived Lean proofs, adopt D-013, establish implementation or deployment correspondence, close qualification or grant authority.
