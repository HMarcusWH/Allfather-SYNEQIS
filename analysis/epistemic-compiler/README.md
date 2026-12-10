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
