# Local capacity diagnosis

`syneqis-local-diagnostic` compares two cuts of checked operational observations under a pinned capacity policy. It outputs local analytical recommendations to continue observing or review capacity. Each evaluated condition shows its measured value, threshold, scope and exact R00 evidence. A valid revision can change a recommendation while leaving all unrelated observations intact.

The policy uses schema `syneqis-mcm-capacity-policy/v1` with an exact `scope` and a list of `conditions`. Each condition supplies `observation_id`, `metric`, `operator` and `threshold`. Supported metrics cover pending items, counts of arrivals or completions, and completion latency in milliseconds. Use `at-least` or `at-most` to express the threshold. Capacity review is recommended when all declared conditions are met.

Each previous or revised submission supplies an observation ID and a native R00 bundle with its independently obtained catalogue and report digests. The R00 claim has the same ID and scope as its observation. The report's observation payload uses `syneqis-mcm-observation/v1` with `scope`, `observation_id`, `metric`, `value`, `revision` and `supersedes`. A revision increments the preceding revision and names the exact SHA-256 of the previous observation. Unrevised observations are carried forward with their original evidence.

```sh
syneqis-local-diagnostic --policy policy.json --policy-sha256 "$policy_sha256" \
  --previous pending /path/to/previous-bundle "$catalogue" "$previous_report" \
  --revision pending /path/to/revised-bundle "$catalogue" "$revised_report"
```

`python3 -B analysis/mcm-hmwh/test_diagnostic.py --install /path/to/install --schema /path/to/research-result.schema.json` checks a changed recommendation, a threshold-stable revision, and refusal of changed policy, scope and predecessor bindings.
