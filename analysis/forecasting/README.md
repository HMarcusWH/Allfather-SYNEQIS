# Local forecast scoring

Record the entire forecast batch through `syneqis-cli record-import` before
recording outcomes. The evidence payloads use `syneqis-binary-forecast/v1`
with `event` and rational `probability` `[numerator, denominator]`, or
`syneqis-binary-outcome/v1` with `event` and binary `outcome`.

`syneqis-forecast-score --db DB --plan PLAN --plan-sha256 SHA256` scores a
`syneqis-forecast-evaluation/v1` plan with one `scope`, the detached native
`checkpoint_sha256`, and a list of `cases`.
Each case contains `event`, `forecast`, and `outcome`. The latter two name
an exact `ref`, `payload_sha256` and canonical `payload`. Use sorted field
names without whitespace for the reference and payload bytes on import.

The report rechecks both revisions through the installed native read path.
It requires every forecast position to precede every outcome position and
returns exact rational Brier scores and four fixed reliability intervals.
An empty interval carries an explicit count of zero with null summary values.
Ordering describes the supplied local ledger cut. This interface measures a
declared set of binary forecasts.

## Pinned batch inspection

The scorer submits all selectors in forecast/outcome order through one
`syneqis-cli record-inspect-batch --db DB --identities REFS --checkpoint-sha256 SHA256`
call. REFS holds a JSON array of 1–128 distinct references. The command checks
the whole immutable checkpoint once, resolves each exact canonical reference,
and returns ordered metadata without payloads. Individual and batch inspection
match the same identity regardless of JSON key order or whitespace. The
reference digest covers the exact imported bytes. The scorer separately
requires the canonical import format described above. Missing records, duplicate
selectors, or a stale pin refuse the whole batch. A concurrent append after
the read snapshot belongs to a later evaluation. Each successful report is
about the requested cut, with no promise that it is still the latest cut.

Run `python3 -B -m unittest discover -s analysis/forecasting` with
`SYNEQIS_BIN_DIR` pointing to the matching CLI directory. The tests compare
individual and batch reads and check the number of inspection calls at 1, 16
and 64 cases.
