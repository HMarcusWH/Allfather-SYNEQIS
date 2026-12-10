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

This slice covers the product-local traceability and freshness core of IP-003 and IP-014, independent scoped review and part of the audience lineage. The separate finding, incident, policy, task, notification and accountability workflows remain for their I01 evidence contracts. Native SYNEQIS qualification and owner semantics stay with the native intake and control decisions.
