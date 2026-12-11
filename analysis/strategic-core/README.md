# Bounded reconciliation option comparison

This local R02-STRATEGY profile compares options for an offline synthetic
record-reconciliation exercise. The pinned plan sets one scope, a subject,
an objective, a cost ceiling and two to sixteen option IDs. Separately pinned
measurements supply verified record counts and cost for each observed option.
The comparator retains every declared alternative and accounts for missing
measurements.

```sh
syneqis-strategy-compare PLAN PLAN_SHA256 MEASUREMENTS MEASUREMENTS_SHA256
```

The ranking selects the feasible option with the highest verified count,
then the lowest cost. An exact tie or an unobserved alternative leaves the
recommendation open. Evidence for a different scope, subject, plan or
option fails its binding. The report retains the original objective and
the evidence and plan fingerprints.

A revised plan names its independently expected predecessor digest. Supply
the predecessor with `--predecessor PLAN PLAN_SHA256`. A changed objective
or constraint produces a recorded reopening and preserves the earlier
criteria. The comparison remains advisory and emits no execution record.

The example selects `chunked` by comparing the fixed observed counts and
costs. These fixture measurements support a deterministic comparison under
the declared inputs. A native effect or adoption uses the product decision,
approval and execution records.
