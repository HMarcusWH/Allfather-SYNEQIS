# Exact-action approval and the local decision ledger

This development profile authorizes one operation, `APPEND_SYNTHETIC_RECORD`. Its payload must equal the original submitted proposal body byte for byte. The request commits to the exact N04 proposal, N05 verdict, original operator, operation, payload SHA-256, scope and expiry. The local authority owns the transaction. Every well-formed command joins its result to the current authenticated operator decision.

| Operation | Current operator permission | Durable outcome |
| --- | --- | --- |
| Request | `approval.request_local_record` | The original proposer opens one request for this submitted proposal. The host computes expiry from the evaluation time and a lifetime of 1–3600 seconds. |
| Grant or deny | `approval.decide_exact_artifact` | One immutable decision by an operator independent of the proposer, requester, council participants and arbiter. A denial ends progression. |
| Revoke | `approval.revoke_local_record` | The original approving operator may revoke an unconsumed decision. |
| Consume | `approval.consume_local_record` | The original requesting operator may produce a single durable local record. A retry with the same bytes recovers the original receipt while its prerequisites still hold. |
| Verify history | `decision.verify_integrity` | A separately supplied sequence and SHA-256 anchor identify the required historical prefix. The caller receives its verified original terminal entry. |

Request, grant and consumption revalidate the original agent contract, current proposal evidence, frozen council, operative arbiter policy and the exact verdict's eligibility for human approval. Consumption also rechecks the deciding operator's session, revocation state, policy generation, membership and decision permission. The current host clock enforces both session and request expiry. A replaced policy invalidates earlier sessions. A denial or revocation can still prevent progression after the proposal evidence changes.

Each accepted transition appends one canonical ledger entry with the previous digest, sequence, authority position, actor, instant and request commitment. The effect, consumption entry and attempt share one SQLite transaction. Verification recomputes entry and request digests, checks the M02 evaluation, checks source event positions and compares a recorded effect with the original proposed bytes. Retain the independently selected terminal digest outside the database for rollback detection at that point. The owner-custodied host, clock and current operator identification are assumptions of this synthetic profile.

The bounded lifecycle follows Allfather M09's exact artifact, decision and single-consumption contracts in `packages/allfather-control-substrate/src/m09/approval.ts`. Loopia M10's append, ordered stream and verification behaviors inform the ledger. SYNEQIS defines the local action vocabulary, database layout and canonical wire profile. The current product release incorporates the Rust sources. External dispatch, deadline renewal, multiple approval rounds and production identity are later work. [M10 DecisionLedger](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M10/DecisionLedger.php)

Run `syneqis-cli approval-demo --out NEW_DIRECTORY` from the installed development build to exercise request, independent decision, revocation, withheld evidence and historical verification.

## Capacity and replay

The decision ledger accepts up to 4,096 transitions in one authority store. A newly opened request reserves two more positions for its decision and possible consumption or revocation. An approval reserves one until consumed or revoked. Expired undecided requests no longer need a reservation. The writer accounts for all these obligations before commit. Exact retries reuse existing entries. Every authority transaction also checks the database page count and size against the 128 MiB closed-snapshot budget. Local publication requires 4 MiB of headroom before materializing files. A capacity refusal rolls back the transaction with `LIMIT`. Do not infer the result of an earlier attempt from this refusal.

Within one approval queue read, a fresh verification cursor follows the ordered chain from genesis through the last selected request. It checks every sequence, predecessor and entry across batches of at most 32 joined rows. The caller still needs to pass each independent case check, and a new queue read starts from genesis.

A separate native revision store holds original references and payloads. Its CLI checkpoint uses a single read transaction and supports up to 16,384 revisions and 128 MiB of combined reference and payload bytes. Import preflights new rows against those aggregate limits under the writer lock. Single-part cuts retain their original v1 digest. For larger cuts, assign consecutive complete rows to parts greedily, starting another part before either 4,096 rows or 64 MiB would be exceeded. The SHA-256 root preimage is the ASCII string `syneqis-native-record-checkpoint/v2`, a zero byte, the total row count and part count as unsigned 64-bit big-endian integers, then the ordered 32-byte v1 part digests using original global positions. Restore needs the independently retained root and an empty destination or its exact prefix. The Rust API exposes the complete cut as `checkpoint_all()`. Use `checkpoint(&limits)` to require one part under caller-selected limits.

## Linked ledger segments

`verify_decision_history` returns the ordered `History.segments` commitments after checking the original entries, authority positions, and links through the selected sequence. Each complete segment contains 256 entries. A shorter tail covers exactly the remaining entries at the selected cut. Extending a tail changes its commitment. The writer verifies the preceding history before opening a new segment. The original ledger entry format, per-entry digest, 4,096-entry limit and 128 MiB snapshot limit remain in force.

Retain the ordered list, sequence and final entry digest independently. On a closed recovery copy, `verify_recovery_segments` checks the exact terminal sequence and digest and compares the entire list, rejecting missing or reordered segments. The [effect observer](../../assurance/replay/README.md) can verify the last segment commitment separately.

To reproduce a segment commitment, concatenate the following bytes in order and compute SHA-256.

1. ASCII `syneqis-decision-segment/v1` followed by one zero byte.
2. The preceding segment digest, starting with SHA-256 of ASCII `syneqis-decision-segments/v1/genesis`.
3. First and last sequence numbers inclusive, each an eight-byte big-endian integer.
4. The entry digest immediately before this segment, starting with SHA-256 of ASCII `syneqis-synthetic-decision-ledger/v1/genesis`.
5. The final entry digest of this segment.

Use the 32 raw bytes of each digest. The final entry commits to all earlier entries through their verified predecessor links. Segmentation creates additional checkpoints within one store. It does not prune history or rotate databases.
