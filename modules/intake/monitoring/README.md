# Scoped synthetic intake

An owner submits a canonical schedule descriptor as an N04 proposal and cites the exact retained evidence revision it names. The native council, arbiter, independent human approval and local record sink must complete that action before the owner can register its request digest and exact action digest. One registration admits one observation with a fixed UTC due time, an exclusive expiry at most 24 hours later, and the product route `M15_SYNTHETIC_EVIDENCE`. The descriptor carries no transport, destination, path or spend capability.

Each tick runs under fresh scoped M02 authority in the same writer transaction as its M03 capability check and final audit record. Registration and capture check the consumed owner session and the original approved proposal. A registered schedule also checks its registration session. A newly issued session for the same owner can call the command while the original sessions remain active within the same policy generation. A new capture requires the original N05 verdict to remain eligible under the current basis. The source must still be available, at the exact scope, revision and SHA-256, on each tick.

The committed occurrence retains the original source bytes, evidence position, source digest, owner, request, action and canonical capture receipt. Reopening the store and retrying returns the existing capture pin after rechecking the original material. Every invocation produces one bounded audit record under its authority position. No wall-clock sleep or public worker loop is required by the domain. One observed terminal expiry prevents later capture.

A separately approved correction identifies the previous captured request and a different revision of the same native source attached at a later N04 position. Pending registrations can expire or be withheld without reserving that predecessor. The first successor to capture wins and the database enforces one captured successor per predecessor. The earlier record and payload remain available for historical review.

## Register and tick an approved schedule

Use the existing host-owned authority database, an independently retained SHA-256 of the command file, and the current N03 session for the operator who consumed the approved schedule. Pass that session as 64 lowercase hexadecimal characters on standard input, optionally followed by one newline.

```sh
syneqis-cli intake-schedule --db "$AUTHORITY_DB" --command "$COMMAND_FILE" \
  --command-sha256 "$COMMAND_SHA256" < "$OPERATOR_SESSION_FILE"
```

The command file is a strict `syneqis-intake-schedule-command/v1` object with `schema`, `scope`, `operation` and `request_sha256`. The `scope` has exactly `source_system`, `tenant` and `workspace`. The request digest identifies the existing N06 approval and consumption. `REGISTER` additionally requires `action_sha256` for the consumed schedule descriptor. `TICK` selects the registered one-shot request. `TICK_OCCURRENCE` additionally requires the one-based `occurrence` of a registered recurring request. Each invocation submits one command to the native transaction.

The result includes the command and request digests, the authority evaluation position, the native `reason` and a capture digest when the command observes a capture. Exit 0 covers registration, capture, exact retry, a window that is still pending, or observed expiry. An audited refusal such as wrong scope, revoked authority or an unapproved action exits 20 with the native reason. A command with substituted bytes fails before access to the authority service. The capture bytes and original evidence remain available in the existing native store.

## Finite local recurrence

Submit the exact bytes from `recurring_descriptor` through the same proposal, council, approval and local consumption path. The v2 descriptor binds one retained source revision to a first UTC window, an interval in milliseconds and 2–32 occurrences in a horizon of at most one hour. All windows are nonoverlapping. The consumed and registered authority must remain current throughout the series.

The worker supplies the approved request digest and explicit one-based occurrence to `Command::TickOccurrence` through `LocalAuthority::monitor`. An early tick records an attempt and leaves the occurrence open. An observed expiry is terminal for that occurrence and later due windows can still proceed. A captured occurrence has one verified receipt across retries and after a restart. Its receipt includes the first window, actual observation time, scheduled offset, source pins and authority position. Distinct slots retain distinct receipts even when they observe the same immutable bytes. Approval, scope, source availability and validity govern each capture.

Run `syneqis-cli intake-demo --recurring --out NEW_DIRECTORY` to exercise a missed first window, a due second window and a future third window. The report shows the second receipt before and after reopening the owner database. The retained `monitor_occurrences` and `monitor_occurrence_attempts` rows expose the terminal outcomes and sequence of attempts.

SYNA v8 introduced recurring schedules. The owner database also supports v9 configuration records and v10 briefing events. The original one-shot descriptors, capture receipts and correction histories retain their existing formats. A revised recurring source requires its own approved schedule. Remote retrieval, downstream M15 integration and direct P01 routing remain separate work.

Source behavior was traced to Loopia B02 revision `f0a622f5ae12d52438a654ef82eed34f84c47e77`. The relevant paths are `app/Workflow/ScheduleService.php`, `app/Workflow/ScheduleDispatcher.php`, `tests/integration/monitor_schedule.php` and `tests/security/monitor_schedule_concurrency.php`. The finite local recurrence preserves scope, exact approval, one result per occurrence and refusal to backfill closed windows.
