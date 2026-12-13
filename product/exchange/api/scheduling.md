# Schedule synthetic Track A batches

Run the following from the extracted installation on a private Linux filesystem. One queue holds multiple named plans. Each plan gets its own Track A source, outbox, inbox and execution reservations. An optional second phase projects the verified inbox into the local API state. No scheduler operation contacts a partner or grants authority.

## Run two batches

Use a fresh private directory. The trusted manifest digest in this example is calculated locally for the synthetic rehearsal. Keep it separately for an independent check.

```sh
umask 077
lab=$(mktemp -d)
estate="$lab/estate"
mkdir "$estate"
api="$estate/state"
queue="$estate/queue"
manifest=$(sha256sum install-manifest.json | cut -d' ' -f1)
bin/syneqis-exchange-api init --state "$api" --manifest-sha256 "$manifest"
bin/syneqis-exchange-api authorize --state "$api" --connection trial \
  --tenant tenant-a --workspace lab-a --audience review-lab \
  --source first --source second --token-file "$lab/token"
bin/syneqis-exchange-worker init --queue "$queue" --api-state "$api"
for batch in first second
do
  printf '{"schema":"track-a/plan/1","jobs":[{"id":"%s-job","scenario":"allow","withhold":[]}]}' "$batch" > "$lab/plan"
  pin=$(sha256sum "$lab/plan" | cut -d' ' -f1)
  bin/syneqis-exchange-worker submit --queue "$queue" --name "$batch" \
    --plan "$lab/plan" --plan-sha256 "$pin"
done
bin/syneqis-exchange-worker hold --queue "$queue" --name second
bin/syneqis-exchange-worker run --queue "$queue"
bin/syneqis-exchange-worker status --queue "$queue" --name first
bin/syneqis-exchange-worker release --queue "$queue" --name second
bin/syneqis-exchange-worker run --queue "$queue"
bin/syneqis-exchange-api audit --state "$api"
```

The first status should show successful `CAPTURE` and `SYNC` attempts. The audit should list two published events for the local connection. The recipient still needs to pull and acknowledge them. Use the same token file and connection name with the consumer. Keep token files outside the estate.

For capture only, omit `--api-state` at initialization. For automatic projection use an initialized API directory beside the queue so that both may move together during a closed restore. Other destinations are absolute and cannot move with the queue. Authorize the exact source names on each connection. A later authorization, review or challenge requires another sync. Use the source name and its retained inbox.

```sh
bin/syneqis-exchange-api sync --state "$api" --source first \
  --inbox "$queue/batches/first/inbox.sqlite"
```

For repeated checks use `watch` with the same arguments and explicit `--cycles` and `--interval`. The scheduler publishes each completed batch once, subject to retries. `DONE` indicates that the configured local phases finished, regardless of the number of matching connection grants.

## Operating limits

Use lowercase batch names of 1–48 characters starting with a letter. Digits and hyphens are allowed after the first character. The name `pilot` is reserved. The installed Track A parser accepts 1–32 synthetic jobs per plan and up to 32 KiB of input. Each job ID must be unique across the queue. Submitting the same name and exact bytes is idempotent and preserves the original schedule. A conflicting pin or a reused job ID stops admission.

| Setting | Default | Range and meaning |
| --- | ---: | --- |
| `init --capacity` | 128 | 1–4,096 retained batches including completed plans |
| `init --max-attempts` | 4 | 1–10 claims per phase, including interrupted attempts |
| `init --retry-seconds` | 5 | 1–3,600 seconds, doubled after each failure up to one hour |
| `init --alert-after` | 300 | 1–86,400 seconds past the first scheduled time |
| `init --timeout` | 300 | 1–3,600 seconds per child process |
| `submit --delay-seconds` | 0 | 0–31,536,000 seconds before first eligibility |
| `run --limit` | 8 | 1–256 phase attempts per cycle |
| `run --cycles` | 1 | 1–86,400 cycles per invocation |
| `run --poll-seconds` | 5 | 1–3,600 seconds between cycles |

Use a local timer to repeat `run` or request a bounded polling interval with `run --queue "$queue" --cycles 60 --poll-seconds 5`. A directory lock admits one runner. The direct child inherits that lock across an abrupt scheduler exit. A `stop` request prevents new claims, leaves an active child to finish and ends the polling loop on its next check. Use `resume` and start the runner again. Individual `hold` and `release` operations apply only to ready and retrying batches.

## Reconcile a stopped batch

`status --queue "$queue" --name first` reports the pinned plan, current phase, per-phase attempt history, lag and alerts. Times are local host Unix seconds. A batch that is late, exhausted or requires reconciliation appears in `alerts`. A successful `run` exits 10 if that report contains alerts and 0 otherwise. Inspect each state before treating work as finished. A refused command or unavailable queue exits nonzero without a successful report.

- **RETRY** waits for the next eligible time. A sync retry reads the same inbox. A capture retry requires all original reservations, the plan binding and all completed observations. The Track A runner then verifies and reconstructs the original publication without invoking the source again.
- **RECONCILE** preserves an uncertain attempt. A missing observation cannot establish zero calls. Stop the queue and inspect the source ledger and callback history. Preserve the failure. If every original reservation and observation can be independently recovered, restore the exact files and run `reconcile --queue "$queue" --name first --plan-sha256 "$original_pin"` with the first plan's retained digest. This only requeues a checked retry within the original attempt budget. Never manufacture a missing observation or submit a replacement ID to bypass this hold.
- **EXHAUSTED** ends automatic retries. Preserve the full history for operator review. No command resets the budget.

Before backup, close all readers and writers, stop the scheduler and checkpoint the SQLite source stores as described in [closed recovery](custody.md). Keep the original root and detached digest until the restored state has been checked and the operator has selected a single active copy.

## Check recovery capacity before admission

```sh
bin/syneqis-exchange-worker preflight --queue "$queue" \
  --plan "$lab/plan" --plan-sha256 "$pin"
```

Inspect `proposal.within_recovery_budget`, `entries_remaining`, `bytes_remaining` and `single_file_bytes_remaining`. The preview makes no reservation. Submission checks again while holding the queue write transaction. It refuses a negative balance before creating any jobs. A queue with room for more batches can still run out of recovery capacity.

The estimate includes the current queue and its configured API directory. For the fixed synthetic first publication it adds 48 entries and 1,536 KiB per unfinished job, eight entries and 256 KiB per unfinished batch, and a shared margin of 256 entries and 16 MiB. It charges the largest file another 768 KiB per unfinished job. The estimate charges interrupted jobs in full. It cannot account for unlimited subsequent reviews or unrelated stores sharing the estate. Size those separately and verify the full closed inventory before selecting a recovery point.

At the limit, stop new submissions. Finish or explicitly close outstanding captures and reconcile recipients. Stop the queue, back up the complete estate and verify a restoration offline. Retain that queue, all plans, receipt histories and the detached recovery digest together. Start a fresh isolated estate for new work with distinct source IDs, queue names, credentials and recipient checkpoints. Record the predecessor digest with the new estate in owner custody. Never trim old rows or reuse an old cursor in the new estate. This procedure creates a separate feed.

## Handle a broken submission or incomplete capture

Retry an interrupted submission with the original name, bytes and SHA-256. The worker uses atomic Linux no-replace publication. A retry discards only a matching partial staging file under the same pin, or reuses a previously published single-link plan after checking every byte. It refuses substituted plans and additional hard links. Preserve older multi-link failures for separate owner reconciliation.

For a batch in `RECONCILE` whose full capture cannot be recovered, a stopped operator can choose terminal closure. This ends the retry route for **every** job in the batch. Keep the job IDs reserved and retain the evidence.

```sh
bin/syneqis-exchange-worker stop --queue "$queue"
bin/syneqis-exchange-worker close --queue "$queue" --name first --plan-sha256 "$original_pin"
bin/syneqis-exchange-worker status --queue "$queue" --name first
```

The closure records the time, attempt, plan and one disposition per job. `OBSERVATION_RETAINED` includes the observation digest. `UNCERTAIN_HELD` records a reservation without a completed observation. `NO_RESERVATION_HELD` records no surviving ticket and makes no inference about callback count. A closed batch remains held and visible in alerts. Neither resume nor reconciliation can dispatch its jobs. The archive preserves its files for inspection and excludes it from completed deliveries.
