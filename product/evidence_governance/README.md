# Local evidence governance

The I01 local host opens an existing P05 inbox and a provisioned N03 authority store. Its separate SQLite history binds those two inputs. The host chooses their paths and controls the files and their containing directories. Use the existing N03 owner process to provision sessions and policies. Session secrets enter the executable through standard input and stay out of responses and event history.

This implementation handles the admitted N10 T04 evidence profile and its two versioned full and limited audiences. The receipt must match the immutable P05 intent, and the complete receipt and its pin are rechecked when history is read. Review, challenge, supersession, reopening and withdrawal produce append-only events. A command in the same scope and audience reuses its original event only when its parameters and authenticated actor match. Concurrent writers serialize through the history database and must name the exact predecessor.

Each operation records a fresh N03 evaluation. Intake requires `evidence.submit`, changes to the case history require `evidence.annotate`, and readback requires `evidence.read`. All actions also require `recipient.review.full` or `recipient.review.limited` for the selected audience. The two evaluations must agree on actor, scope and policy. Review must come from an actor distinct from the revision submitter. Approval of a local review requires complete, received evidence within its declared lifetime. Limited or expired evidence can retain a review describing the gap. A correction starts a new review while the prior reviewed revision stays in history.

The local event records the committed authority cut. A later revocation stops a fresh operation. Authority and local governance use separate stores, and the event conveys a time-bound record rather than a grant. P05 acknowledgement, partner assessment, native assignment, task closure and current reliance have their own owners and records. This implementation changes only the product-local governance history.

## Invoke the executable

```sh
syneqis-evidence-governance HISTORY_DB AUTHORITY_DB INBOX_DB < REQUEST.json
```

Submit a JSON object with `schema` set to `syneqis-i01-local-request/v1`, the current hex-encoded N03 `session`, an exact `scope` object containing `source_system`, `tenant` and `workspace`, an `audience`, `case_id` and `action`. For `INSPECT` these fields form the entire request. `HISTORY` also takes the nonnegative `after` event cursor and a `limit` from 1 through 64.

Changes also require a caller-supplied `command_id`, a `predecessor` event position or null for registration, a `reason` and `details`. The detail fields depend on the action.

| Action | Details |
|---|---|
| `REGISTER`, `SUPERSEDE` | `revision`, exact canonical `receipt` JSON, independent `receipt_sha256` and declared `expires_at` |
| `REVIEW` | The disposition string `SUPPORTED_SCOPED`, `GAP` or `REVIEW_REQUIRED` |
| `CHALLENGE`, `REOPEN`, `WITHDRAW` | JSON null |

The CLI emits a versioned JSON response and returns exit 20 when it refuses a request. The product workbench can use the typed Rust service directly.

## Restore a local custody cut

Quiesce the three stores and take coordinated single-file SQLite backups that include committed WAL pages. Close them in rollback journal mode. Retain the archived history separately and place the recovered P05 inbox and N03 authority store at their final host-owned paths. The N03 copy must retain the history's exact authority evaluation rows. For an authority restore, the owner establishes a new local policy generation to invalidate archived sessions and issues a current session to a principal with `evidence.recover` in the exact workspace. Keep independently checked SHA-256 pins for the closed archived history and the two prepared companion files. Keep writes paused during the transfer.

```sh
syneqis-evidence-governance recover NEW_HISTORY_DB AUTHORITY_DB INBOX_DB ARCHIVED_HISTORY < RECOVERY.json
```

The recovery request has exactly six fields. Set `schema` to `syneqis-i01-custody-recovery/v1` and supply `session` and `scope` as for the normal executable. Supply the detached pins in `archive_sha256`, `authority_sha256`, and `inbox_sha256`. `NEW_HISTORY_DB` is a fresh path under a trusted local directory. Recovery takes one scope and supports closed inputs up to 64 MiB per file, 20,000 history events and 256 successive custody transfers.

Recovery checks the native command digests, P05 evidence receipts, state transitions and original N03 authorization observations. It preserves event bytes and positions and appends a custody record with the three supplied pins, former input identities and current recovery evaluation. Earlier custody records stay intact. The result gives `restored_events`, `custody_transfer` and `authority_position`. The published history accepts normal operations against the recovered pair using their current N03 permissions. The archive retains its original path and inode binding. An existing destination is refused. N03 records the fresh evaluation even if a later archive consistency check fails, so a retry uses the updated authority cut pin.

## Replay

Run the offline `syneqis-evidence-governance` package tests after adding it to the native product workspace. The test-owned path seeds P05 rows with the pinned public synthetic reference receipts. To run the same witnesses against an already closed, independently generated synthetic inbox, set `SYNEQIS_I01_TEST_INBOX` to its path. It must contain the P05-admitted full v1, full v2 and limited v1 rows for this profile, with their original separate receipts. The test uses isolated copies. Reader and writer paths exercise the same service as the executable.

## Record local case work

Use the existing host-owned I01 history, authority store and admitted P05 inbox. A separate local SQLite work ledger retains work events and binds the exact I01 history path and file identity.

```sh
syneqis-evidence-governance cases WORK_DB HISTORY_DB AUTHORITY_DB INBOX_DB < CASE_REQUEST.json
```

Send `syneqis-i01-case-work-request/v1` with `session`, `scope`, `audience`, `case_id` and `operation`. `INSPECT` returns the current work event and whether its selected I01 evidence remains current and fresh. `HISTORY` takes `after` and `limit`. An `APPLY` request adds `command_id`, `predecessor`, `reason`, `evidence`, `action` and `details`. `predecessor` is null for an initial event and otherwise carries `position` and the prior `event_sha256`. `evidence` carries `case_id`, the current I01 `position` and exact `receipt_sha256`. The result returns `head`, which contains the complete event and its `event_sha256`, and a `replay` marker for exact retries.

| Action | Details |
| --- | --- |
| `RECORD_RUN` | `run_ref` |
| `OPEN_FINDING` | Pinned `run`, `occurrence`, `control`, `resource`, `title` and optional pinned `earlier_finding` or null |
| `OPEN_INCIDENT` | Pinned `finding`, distinct `incident_ref` and `risk_ref` |
| `ASSIGN_TASK` | Pinned finding or incident `subject`, `assignee` and `recommendation_ref` |
| `ACKNOWLEDGE` | null |
| `COMPLETE` | `completion_ref` |
| `REVIEW` | `disposition` as `SUPPORTED_SCOPED`, `GAP` or `REVIEW_REQUIRED` |
| `REOPEN`, `CORRECT_EVIDENCE` | null |

Pinned work links contain `case_id`, `position` and `event_sha256`. Findings retain distinct occurrences across audit runs and can reference an earlier finding. Exact retries preserve the original event. Unknown runs, duplicate occurrences in one run and stale predecessors are refused. Review uses a separate principal. For `SUPPORTED_SCOPED`, the current receipt must have complete P05 intake, a fresh I01 review that supports its scope, and an author different from the outcome reviewer.

The host policy assigns `evidence.case.manage` to case owners, `evidence.case.respond` to assignees and `evidence.case.review` to reviewers. Operators also need current access to that evidence audience. Assignment, acknowledgement, completion and verified outcome remain distinct records. Reopening or correcting evidence appends an event and returns work to its initial state. The workflow retains local observations and synthetic owner references. Native partner task, incident and control updates require independently qualified partner contracts.

The product-local workflow exercises traceability and freshness, independent scoped review, and work recommendation, closure feedback, finding lineage, reassessment and incident lineage on synthetic evidence. Native SYNEQIS qualification and owner semantics retain their separate evidence contracts.

## Restore case work after I01 custody recovery

Pause writers and retain coordinated, closed, rollback-mode SQLite backups of the case ledger and its I01 history. Complete native I01 recovery using that same I01 archive. Prepare the recovered I01 history and its companion authority and inbox files for the case work transfer. The host owner issues a current recovery session with `evidence.recover` in that workspace and retains the five input SHA-256 pins independently.

```sh
syneqis-evidence-governance recover-cases NEW_WORK_DB HISTORY_DB AUTHORITY_DB INBOX_DB ARCHIVED_WORK ARCHIVED_I01 < CASE_RECOVERY.json
```

Send `syneqis-i01-case-recovery/v1` with `session`, `scope`, `archive_sha256`, `evidence_archive_sha256`, `history_sha256`, `authority_sha256`, and `inbox_sha256`. The original archives are opened read-only. The target I01 must retain the archived evidence prefix and the exact native custody receipt for `ARCHIVED_I01`. The command checks the event bytes, compares their evidence references against that prefix, replays the work transitions, and verifies the historical authority observations. It preserves event positions and pins in a fresh work ledger with an append-only custody record. Subsequent authorized work can link to those same predecessors. A pinned archive covers a single workspace and at most 20,000 events. Retrying after a later consistency refusal requires a fresh authority file pin because the owner evaluation is retained.
