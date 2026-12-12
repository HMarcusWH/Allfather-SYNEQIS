# Replay a bounded local experiment

The installed `syneqis-experiment-replay` runs the sibling N21 verifier against a frozen list of native trial commitments. It retrieves each trial in the plan's order and recomputes its original comparison. Passing, rejected and unavailable trials remain distinct. The commands read a reviewer-controlled database and do not write to it.

Use the `syneqis-experiment-plan/v1` schema. The plan has `experiment_id`, `tenant`, `workspace`, `comparison`, `trials` and `fixtures`. The `comparison` contains `plan_sha256`, the full `baseline_revision` and the full `candidate_revision` from the fixed N21 comparison. Each of the 1–32 ordered `trials` has a unique `id` and the independently retained `record_sha256` from N21. Keep the experiment plan digest in separate custody from the plan file.

```sh
syneqis-experiment-replay --db "$DB" --plan "$PLAN" \
  --plan-sha256 "$RETAINED_PLAN_SHA256" > experiment-replay.json
```

## Record the analytical scope

The `fixtures` list can be empty or contain up to 128 bindings. Each binding names a `dimension` (`R02-MCM`, `R02-RACR`, `R02-AEC` or `R02-OOL`), fixture `id`, planned `trial`, N21 `case`, and `lane` (`baseline` or `candidate`). Record `input_sha256` and `source_sha256` from the reviewer-controlled capture. Set `stdout_sha256` to the exact observed stdout pin, or null for a selected probe whose output was unavailable. The replay reconciles that pin with the N21 case, including a failed observation's original bytes. Keep the source, inputs and capture procedure with the plan. These declarations describe the scope of the supplied fixture.

The report lists each dimension as `OBSERVED`, `UNOBSERVED`, `NOT_SELECTED` or `FIXTURE_BINDING_FAILED`. A pinned observation can have a failed N21 case status. An unplanned dimension carries no observation claim. Exit 0 means the fixed plan and all trial bindings replayed, including historically rejected trials. Exit 10 preserves verified rows and reports an unavailable trial or fixture binding mismatch. Invalid plans exit 20. This replay covers synthetic archival evidence. Experimental execution, resource closure and policy adoption retain their separate evidence.

## Replay an executed fixture trial

Use `syneqis-evolution run-fixtures` to run a fixed local comparison and retain
the result, including resource-limit and invalid-input observations. Put the
returned record digest in the independently retained experiment plan as for an
imported trial. The R04 replay asks the installed N21 verifier to recompute the
fixture observations and verify the original comparison. The report retains
each executed trial's observations and limits alongside its outcome. Selected
fixture bindings on an executed trial also check the retained runner and input
digests. An execution with no bound analytical dimensions reports those
dimensions as `NOT_SELECTED`.

## Read the denominator

Use `coverage` on each dimension and on the whole report. For the selected fixture rows, `bound = observed + unobserved` and `selected = bound + binding_failed + unavailable`. `observed_failures` and `from_rejected_trials` overlap these counts. Check `distinct_observed_cases` when two fixture names point to the same trial, case and lane.

`source_and_input` distinguishes a runner and input checked in the executed trial from pins declared only in the plan. `checked_observations` counts observations backed by those execution checks. The archived `OBSERVED` dimension status means at least one observation was available, subject to binding errors. `all_selected_observed` requires a nonempty selection in which every row was observed. Neither field requires a passing case. An empty fixture list gives zero observed cases even when all planned trials replay successfully.
