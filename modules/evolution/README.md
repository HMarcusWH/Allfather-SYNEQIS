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

Replay checks the exact stored revision and recomputes the comparison from its original inputs. When running the capture-import commands in `evaluate.py` from a source checkout, supply `--cli <path-to-installed-syneqis-cli>` before the subcommand. Use local synthetic fixtures.

## Run a bounded fixture locally

The installed runner evaluates the same pinned comparison directly with
allowlisted arithmetic and keeps its observations in the native revision store.
Retain the comparison and execution plan digests independently. The execution
plan schema is `syneqis-evolution-fixture-plan/v1`, with `comparison_sha256`
and `lanes`. The lanes are `baseline` and `candidate`. Each lane names its
comparison `revision` and supplies a `probes` object containing exactly the
comparison's probe names. Both labels bind the inputs to the comparison. The
runner executes the installed fixture implementation on both lanes.

Each probe contains a versioned `method`, its `arguments`, and `max_steps` from
0 through 64. `integer-mean-v1` takes a `values` vector and returns `total`,
`count` and a reduced `numerator` and `denominator`. `integer-dot-product-v1`
takes equally sized `left` and `right` vectors and returns `value`. Vectors
have one through 64 signed integers in the range from −1,000,000 to 1,000,000.
One step counts one value or paired product. Both lanes run independently.

```sh
syneqis-evolution run-fixtures --db "$DB" --trial "$TRIAL" \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" \
  --execution "$EXECUTION" --execution-sha256 "$EXECUTION_SHA256"
```

The comparison can select paths such as `["result","numerator"]`. Outputs
have exit 0 for `COMPLETED`, 20 for mathematical input outside the fixture
domain, and 75 for `STEP_LIMIT`. A limit rejection performs no partial
calculation. A successful command retains the trial whether its fixed
comparison passed or failed. Malformed or unpinned plans refuse before writing.
There are at most 16 probes, and each original plan and lane's encoded
observations have the existing 8,192-byte limit.

The record binds its original plans, lane observations, fixture source digest,
per-probe input and output pins and resource outcome. An exact retry returns
the same native record. Reusing the trial identifier with changed bytes conflicts.
Use the corresponding installed runner to replay an executed trial.
Replay recomputes both lanes and compares the output and comparison with the
retained record. Add `--include-execution` to the replay command to expose the
observed fixture statements. The fixed comparison result is trial evidence.
Independent qualification, arbitrary revision execution and policy adoption
retain separate evidence.
