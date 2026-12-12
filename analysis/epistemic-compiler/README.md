# Scoped epistemic compilation

`syneqis-epistemic-compiler` evaluates named conjunctions of scoped, version-pinned premises. Each premise is a structured analytical claim in the output payload of a native R00 bundle. The command calls the installed `syneqis-research-check` with the catalogue and report pins supplied by the consuming reviewer. The output retains the checked claim, scope, request, result, report, checker source and observation identities. A conclusion is supported exactly when all of its declared premises are current in the plan scope.

A plan uses schema `syneqis-aec-plan/v1` and contains `scope` and a list of `conclusions`. The scope has `domain` and `context` identifiers. Each conclusion has an `id` and `requires`, a list of `claim_id` and `result_wire` pairs. Each supplied claim identifies itself with `claim_id`, `scope` and `statement` under schema `syneqis-analytical-claim/v1`. It takes its observation identity from the pinned native R00 report.

```sh
syneqis-epistemic-compiler --plan plan.json \
  --premise first /path/to/first-bundle "$first_catalogue" "$first_report" \
  --premise second /path/to/second-bundle "$second_catalogue" "$second_report"
```

Retain the plan while checking a revised premise to identify precisely which conclusion loses support. The report retains missing premises, R00 refusals, different claim identities, different scopes and different result revisions separately. Its conclusions have the scope of the supplied analytical plan.

`python3 -B analysis/epistemic-compiler/test_claims.py --install /path/to/install --schema /path/to/research-result.schema.json` exercises native R00 receipts, premise revisions and observation scope across both installed commands. The schema is the staged v1 ResearchResult schema.

## Pin the full basis of a conclusion

Use `syneqis-aec-plan/v2` for a new review. Supply an `audience` identifier in addition to the v1 fields. For each requirement retain the following fields from an independently checked claim.

- `claim_id`, `result_wire`, `request_wire`, `catalogue_wire` and `report_raw`
- `checker_source_raw`, `input_raw`, `target_raw`, `policy_raw` and `model_raw`
- `observation_raw` and `output_raw`

The v2 command requires `--plan-sha256` for the exact saved plan. A trimmed or reformatted plan has a different identity. The optional repeatable `--withdrawn CLAIM_ID` excludes a premise from current comparison while retaining its checked history. A changed checker or model can invalidate the relevant conclusion even when the result document stayed identical. The older v1 profile remains available for result-only examples. Its report indicates whether it checked a detached plan pin.

The compiler checks each submitted premise with R00 before deriving its dependency identity. Conjunctions with the same ordered parents can share a node during that one invocation. The node commits to the plan, scope, audience and the actual observations. Each use rechecks exclusions separately. The next invocation starts cold and replays all supplied premises. No prior decision is imported, and a matched plan leaves current reliance unassessed.

The approach follows the [reviewed Encabulator graph proposal](https://github.com/HMarcusWH/Riemann-Encabulator-2/blob/17da209ab139cbec3857474d0581d849d62e5606/companions/discovery/analysis/proof_graph.py) at the level of dependency identity. This local implementation uses the existing analytical JSON and native R00 contract. It does not import the supplier, its proof registry or its benchmarks.

## Compare retained revisions

Keep both original v2 plans and the bundles used for each. Supply each set of premises independently. An omitted previous premise stays missing even when its current counterpart passes verification.

```sh
syneqis-epistemic-compiler \
  --previous-plan prior.json "$prior_plan_sha" \
  --previous-premise first prior/first "$prior_catalogue" "$prior_report" \
  --previous-premise second shared/second "$second_catalogue" "$second_report" \
  --plan current.json --plan-sha256 "$current_plan_sha" \
  --premise first current/first "$current_catalogue" "$current_report" \
  --premise second shared/second "$second_catalogue" "$second_report" \
  > revisions.json
```

The `syneqis-aec-revisions/v1` report retains both complete comparisons and their plan digests. Read `changes` by conclusion ID. A changed ordered requirement list, expected pin, observed claim, withdrawal, scope or audience produces `REOPEN_REQUIRED`. Additions and removals are separate. A formatting change affects the exact plan digest while leaving equivalent rules unchanged.

For example, if one rule requires both checks and another needs only the second, changing the first checker source reopens only the first rule. This still applies when the new plan pins the new checker and both rules are supported. To replay a withdrawal, add `--withdrawn first` to the command. Use `--previous-withdrawn first` for a historical exclusion. Neither support nor reopening grants current reliance.

## Measure dependency replay

Add `--replay-study` to the revision command for an optional local comparison. This runs the current review without reuse, with an empty graph, with a graph populated by the current review and with the previous review's graph. Every pass calls R00 for each submitted premise, verifies reused digests and applies current withdrawals. A corrupt hit or divergent report stops the comparison. The graph lasts only for this process. A plan byte change prevents reuse across revisions, even for conclusions that remain semantically unchanged.

The study records native premise verification, graph construction and hit verification separately in nanoseconds. `hits` includes repeated rules within a pass. `seeded_hits` counts those found in the initial graph. `report_bytes` measures the serialized current report before its trailing newline. A separate pass measures peak traced Python allocations, excluding child process memory and any preexisting graph. Timing and allocation figures vary by host. Rechecking can cost as much as rebuilding a small conjunction. Omit the study flag for deterministic replay.
