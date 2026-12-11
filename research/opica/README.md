# Comparing independent checker results

`syneqis-opica-compare` combines two native R00 checks of the same scoped claim and observation. It requires distinct checker identifiers and pinned source digests. The report retains each checker's exact request, input, model, observation, result, report and assumptions. It records statement, input and assumption equality separately, so a shared statement keeps any different input or assumption visible.

The operator supplies the expected scope, claim identity and observation SHA-256, along with each checker's independently obtained catalogue and report digests.

```sh
syneqis-opica-compare --scope finite-count shared --claim-id finite-claim \
  --observation "$observation_sha256" \
  --check /path/to/first-bundle "$first_catalogue" "$first_report" \
  --check /path/to/second-bundle "$second_catalogue" "$second_report"
```

`python3 -B research/opica/test_comparison.py --install /path/to/install --schema /path/to/research-result.schema.json` checks preserved inputs and assumptions, statement disagreement, repeated source refusal and scope refusal.
