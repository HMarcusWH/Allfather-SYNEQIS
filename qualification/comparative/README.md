# Frozen comparative scoring

This R06 evaluator compares existing offline observation records on one frozen population. It follows the grouped development and held-out split, common budgets, false-support countermodels, and separately held outcomes in the Track C and D-016 build contract. The scoring program consumes records after execution. It does not launch a candidate, provide a worker isolation guarantee, or issue an acceptance or activation decision.

Before candidate execution, the evaluator fixes the case inputs, role-specific method revisions and artifact SHA-256 values, budget, scoring criteria, and expected outcomes. Keep the protocol and reference SHA-256 pins in the evaluator's custody. Workers receive only their allowed inputs. Reserve the expected outcomes and the generated comparison report for the evaluator. The public examples are development regressions with hand-selected outcomes. They are separate from the archived comparative study and all frozen P06 expectations.

## Input contracts

Each file is strict JSON with its own independently supplied raw SHA-256. The profiles are versioned separately.

- **Protocol** `syneqis-comparative-protocol/v1` contains `schema`, `evaluation`, `cases`, `methods`, `budget` and `criteria`. Each case fixes its `case`, `domain`, `family`, `input_sha256`, `split` and `mandatory_negative`. A related family belongs to one split. Every input digest must occur exactly once. A second case with the same input fails with `DUPLICATE_INPUT` before scoring. This profile gives every held-out input one vote and supports no implicit weights. The `methods` object binds `baseline` and `candidate`, with optional `adverse`, to their `revision` and `artifact_sha256`. The two common budget fields are `max_attempts` and `max_work`. The declared held-out criteria give `min_matched` and `max_false_support`.
- **Expected outcomes** `syneqis-comparative-expected/v1` contains `schema`, `evaluation`, `protocol_sha256` and `labels` with an exact one-to-one roster of `case` and `outcome`. The recognized outcomes are `SUPPORTED`, `MISSING`, `WITHHELD`, `INVALID`, `ABSTAIN` and `UNKNOWN`.
- **Observation files** `syneqis-comparative-observations/v1` contain `schema`, `evaluation`, `protocol_sha256`, `role`, `method` and `rows`. Each row has `case`, `input_sha256`, `state`, `outcome` and `work`. An observed row names an outcome and positive work. `FAILED` and `BUDGET_EXHAUSTED` rows have null outcomes. A budget-exhausted row with no work records that the case was never attempted. An omitted row is explicitly unreported. The runtime and independent reviewer must supply the actual execution identity and work measurements. This evaluator binds and checks their records under the common budget.

## Output and use

The receipt reports `MATCHED`, `MISMATCH`, and `NOT_OBSERVED` for every case and lane. It preserves budget exhaustion, failure, unreported observations, observed abstention, and observed unknown separately. A mandatory countermodel reports survived, triggered, or not testable. A comparison with false support retains that adverse evidence even when other observations are missing. Grouped totals preserve development and held-out denominators and disaggregate each by domain. Paired totals restrict comparable gains and losses to cases with both outcomes present. Each scored observation binds the case input hash, the lane file hash, the declared method identity and its own canonical row hash.

```sh
syneqis-comparative-score \
  --protocol protocol.json --protocol-sha256 PROTOCOL_SHA256 \
  --expected expected.json --expected-sha256 EXPECTED_SHA256 \
  --baseline baseline.json --baseline-sha256 BASELINE_SHA256 \
  --candidate candidate.json --candidate-sha256 CANDIDATE_SHA256
```

If the protocol includes an adverse control, also supply `--adverse` and `--adverse-sha256`. Exit 0 means the comparison executed. The report carries the observed comparison state and always calls for independent acceptance. Exit 20 means inputs were refused.

Replay the published observations from the installation root with `python3 -B share/syneqis/comparative/replay.py "$PWD/bin/syneqis-comparative-score"`, or use `python3 -B qualification/comparative/replay.py` from the matching source checkout. The checker retains literal expected aggregate results, verifies exact per-row bindings, and exercises source and method substitution, case and split leaks, budget and method controls, and adverse false support. The independent held-out R06 rerun, D-016 disposition, representative domains and partner qualification remain separate.
