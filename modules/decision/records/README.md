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
