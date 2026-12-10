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
