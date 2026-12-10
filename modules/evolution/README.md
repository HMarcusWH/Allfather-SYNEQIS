# Evaluate a local product change

Use the installed `syneqis-evolution` to compare two named source revisions against one frozen set of cases. The tool reads observations from an operator-controlled local replay. It records the scope, original input bytes and result in the native revision store. It reads no active policy and has no deployment action.

## Freeze the comparison

Create a UTF-8 plan with schema `syneqis-evolution-comparison/v1`, a `comparison_id`, `tenant`, `workspace`, full `baseline_revision` and `candidate_revision`, and an ordered `cases` array. The case below checks the pre-review refusal in the local adaptation demo.

```json
{
  "id": "approval-gate",
  "probe": "adaptation",
  "expected_exit": 0,
  "path": ["before_first_approval"],
  "equals": "SELECTION_NOT_FOUND"
}
```

For each revision, capture stdout and the exit code of each selected local probe. The report schema is `syneqis-evolution-observations/v1`. The report has `plan_sha256`, the full `revision`, and an `observations` object keyed by probe name. Each probe value contains `exit_code` and `stdout`. Encode `stdout` as an object with `sha256` and `base64` fields computed over its original bytes. Omit a probe when it was unavailable. The comparison records absence, unexpected exit, invalid output and different observed values separately. It passes when all baseline probes were observed and every candidate case matches.

Retain the plan and observation digests separately from the input files. Keep the commands and source provenance of the captures with those digests. The evaluator binds supplied bytes and compares the stated literals. Independent evaluation custody and policy adoption retain their own decisions.

Each input file can contain up to 8,192 bytes. A plan can contain up to 32 cases, and cases may share a probe. Every expected value is a JSON string, integer, boolean or null. A path can select object keys or zero-based array positions.

```sh
syneqis-evolution evaluate --db "$DB" --trial "$TRIAL" \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" \
  --baseline "$BASELINE" --baseline-sha256 "$BASELINE_SHA256" \
  --candidate "$CANDIDATE" --candidate-sha256 "$CANDIDATE_SHA256"
```

Keep the returned `record_sha256`. A matching retry returns the existing native revision. The same trial identifier with different bytes conflicts in the same scope. Use a new trial identifier for a new observation, including a failed one.

```sh
syneqis-evolution replay --db "$DB" --trial "$TRIAL" \
  --tenant "$TENANT" --workspace "$WORKSPACE" \
  --record-sha256 "$RETAINED_RECORD_SHA256"
```

Replay checks the exact stored revision and recomputes the comparison from its original inputs. When running `evaluate.py` from a source checkout, supply `--cli <path-to-installed-syneqis-cli>` before the subcommand. Use local synthetic fixtures. This bounded comparison covers the fixed decision and evidence trail. Candidate execution and resource closure have separate N21/R04 evidence.
