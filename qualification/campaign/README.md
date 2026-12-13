# Verify the private campaign evidence

The [release index](../../release/full-product/README.md#prepare-the-independent-review-index) compares reported commitments. This additional source command checks the corresponding private bytes. It ties each witness to its planned schedule, links each reviewer decision to its assigned observations and reports changes since a previous run. A successful comparison still leaves qualification open.

## Run from a clean checkout

Use the full SHA of the selected release, the builder's separately retained completion digest and the [retained build directory](../../release/full-product/README.md#retain-the-completed-build-in-private-custody). A merge requires a new build and campaign against its actual commit. Keep the evaluator, migration, frozen expectations, raw output and decisions in independent custody. The checker never executes these inputs. Only run the private comparison outside hosted CI.

Use two stopped, owner-only directories outside the checkout. Give `--out` the completed or restored build. Put each review object under `--objects` as a regular file named by the lower-case SHA-256 of its exact bytes, without a suffix. Keep the trusted pins separately. Use direct paths without symlinks or hard-linked files. Every JSON object in the review store is UTF-8, uses unique keys and is at most 4 MiB. Opaque objects are at most 512 MiB each. An empty byte string is valid for an expected or observed value. Traces, evidence, proof records, the migration and the evaluator must be nonempty.

```sh
umask 077
status=0
python3 -IB qualification/campaign/verify.py \
  --out "$OUTPUT" --revision "$REVISION" --completion-sha256 "$COMPLETION_SHA256" \
  --objects "$OBJECTS" --plan-sha256 "$PLAN_SHA256" --scope-sha256 "$SCOPE_SHA256" \
  --run-sha256 "$RUN_SHA256" > "$FRESH_REPORT" || status=$?
case "$status" in
  0|10) python3 -m json.tool "$FRESH_REPORT" ;;
  *) exit "$status" ;;
esac
```

| Exit | Meaning |
| --- | --- |
| 0 | `EVIDENCE_PRESENT`. The required files agree, every planned observation matches and all 97 supplied decisions say accepted. Inspect the evidence and independently authenticate the issuers. |
| 10 | `HOLD`. Inspect `review.holds`, `review.groups`, `review.schedules`, `review.formal` and `changes`. A reported acceptance cannot clear a missing, blocked or mismatched dependency. |
| 20 | The checker refused an input, including a changed release, mismatched decision, invalid mapping or missing referenced file. No JSON report is emitted. |

For a continuation, append `--previous-run-sha256 "$PREVIOUS_RUN_SHA256"` to the invocation. The checker rechecks both runs with the same plan, scope and release. Additional rows are allowed. Replacing or dropping a previous observation or decision holds the comparison, even if the new run alone is complete. Preserve the original evidence, document corrections and submit the differences for independent review. Without a previous pin the comparison cannot detect omitted history.

## Prepare the scope and observations

Use the existing `syneqis-review-plan/v1` and `syneqis-review-run/v1` layouts in the release index. This stronger check requires a non-null campaign and the original evaluator and migration bytes. The additional records below describe the evidence bindings for this command. Preserve earlier indexes that use different evidence formats.

1. Before execution, pin a `syneqis-campaign-scope/v1` object with precisely `schema`, `plan_sha256`, `native`, `formal`, `other` and `coverage`. The first roster list contains the 37 native check IDs. The formal object maps F1 through F6 to distinct check IDs. The other list contains the remaining 54 IDs. Together they must match the plan's 97 IDs exactly. Review this assignment against the original register.
2. In `coverage`, provide three objects named `facts`, `regressions` and `cross_records`. Each maps every corresponding planned ID to a nonempty list of distinct check IDs that require it. For example, one entry might be `"case-1": ["check-a", "check-b"]`. This allows a witness to serve several checks without counting it twice. The plan still requires 286 facts across 46 schedules, 28 regressions and 17 cross-record witnesses.
3. Store the expected bytes, evaluator, migration and each independent trace by digest. For every observed value, store the actual output bytes, even on mismatch. A missing row stays unobserved. For a blocked row use a null observation and retain the trace and reason.

**Every observation and decision** includes the four top-level fields `revision`, `completion_sha256`, `plan_sha256` and `scope_sha256`. The tables list all additional fields. Use the release index's identifier syntax.

| Field in the observation object | Required value |
| --- | --- |
| `schema` | `syneqis-campaign-observation/v1` |
| `group`, `id` | One group name and the corresponding planned ID |
| `schedule` | The exact planned schedule for a fact, otherwise null |
| `observed_sha256` | Digest of the actual bytes, or null if blocked |
| `trace_sha256` | Digest of the supporting trace |
| `blocked_reason` | A reason identifier for a blocked row, otherwise null |

Use this object's digest as the run row's `evidence_sha256` and repeat its `observed_sha256` in that row. Initially leave the run's `checks` empty. The resulting held report gives each reviewer the digest in `review.decision_basis_sha256[check]`. Independently check that digest against the scope and observed evidence before signing off. It hashes a JSON object containing all three group names, each mapping the check's assigned IDs to their observation evidence digests or null if absent. Serialize with sorted keys, ASCII encoding and no whitespace. A newly filled gap changes the basis of each dependent decision.

## Bind the decisions

| Field in the decision object | Required value |
| --- | --- |
| `schema` | `syneqis-campaign-decision/v1` |
| `check` | The planned check ID |
| `reviewer`, `status`, `evidence_class`, `evidence_sha256` | Exact run check fields. The evidence digest references the retained reviewer evidence bytes. |
| `basis_sha256` | The independently checked digest for this check |
| `formal` | Null for an ordinary check, otherwise the object below |

For a formal decision provide the exact `obligation` from F1 through F6 and `review_input_sha256` of the build's `rfsa-review-input.json`. Supply `proof_replay_sha256`, `implementation_sha256` and `deployment_sha256` referencing the independently retained records for the three stages. Use null for an absent stage. The checker recomputes the [bounded sample table](../../formal/rfsa/README.md) from the build observations. A missing sample or stage holds the comparison. Substituting the sample file itself for independent evidence is refused.

Use the decision object's digest as the run check's `decision_sha256`. Preserve the prior run and create a fresh run with the new check entries. The verifier checks byte equality and declared relationships. The independent reviewer still needs to validate authorship, chronology, completeness, expected semantics, role separation and actual proof correspondence. No partner decision, deployment approval or permission follows from the output.

The public fixture in [test_campaign_evidence.py](../../tests/test_campaign_evidence.py) constructs an entire fictional record set. Run `python3 -B tests/test_campaign_evidence.py -v` to exercise these layouts without private data.
