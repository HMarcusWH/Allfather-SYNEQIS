# Scoped observation logic

`syneqis-observer-logic` collects R00-checked analytical claims about one independently identified observation. It rechecks each bundle with the installed native checker and retains the distinct domain, context, statement and input provenance of each claim. Two or more scopes are required. Duplicate scopes and observations with a different SHA-256 are refused.

The claim payload uses schema `syneqis-analytical-claim/v1` with `claim_id`, `scope` and `statement`. Scope contains `domain` and `context`. The checker report supplies the claim's observation SHA-256, which must match the independently supplied `--observation` value.

```sh
syneqis-observer-logic --observation "$observation_sha256" \
  --claim /path/to/first-bundle "$first_catalogue" "$first_report" \
  --claim /path/to/second-bundle "$second_catalogue" "$second_report"
```

The [analytical command replay](../epistemic-compiler/README.md) includes one observation valid under two independent scopes and refusal controls for changed observations and repeated scopes.
