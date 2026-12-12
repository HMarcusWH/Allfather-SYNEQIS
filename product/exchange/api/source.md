# From the Track A inbox to an API event

The operator selects one local Track A inbox for each exchange. Use an inbox whose complete history includes every delivery, review and reliance decision in commit order. For capture and delivery, see `product/exchange/native_evidence/README.md` in the source checkout or `share/syneqis/track-a/README.md` in the installation.

## Read and replay

1. The launcher checks the installation against the operator’s manifest digest. The adapter checks the installed Track A checker, native verifier, recipient reader and profile against the manifest. The profile also needs its own expected digest over compact, sorted ASCII JSON.
2. One read transaction checks the version chains, acknowledgement commitments, review history, reliance decisions and global timeline. It ends before detached replay begins. Events committed later enter the next synchronization.
3. For each distinct version, the installed checker replays the packet and its corresponding anchors. The exit code must match the intake state and the complete canonical receipt must match byte for byte. A pending observation may therefore enter the feed with an explicit gap. Any rejected version stops the whole synchronization.
4. The adapter emits the local state at each historical position. A later challenge changes reliance at its own position. A correction starts the next revision with an open review and undecided reliance. Prior versions remain available.

A process can reuse up to 2,048 successful checks. Each key binds the complete native intent digest, checker digest, native verifier digest and expected profile digest. The cache keeps only digests. Every synchronization still checks the installation bytes and ordered inbox histories. A restart repeats detached replay.

## What may leave the source

The scoped event reports the observed call count, outcome, recognized execution reason, individual test outcomes and gaps, source receipt digest, version and historical review and reliance states. A withheld observer leaves the call count unknown. An unfamiliar execution reason appears as `UNMAPPED_REASON`. The external projection omits raw prompts, arguments, source IDs, native timeline commitments, execution traces, actors and free-text review reasons. Internal routing requires the tenant, workspace and audience.

A local `RECEIVED` intake, a partner delivery receipt, a review and an owner’s decision to rely on evidence are separate records. The projection preserves `partner_assessment=NOT_ASSESSED`, `authority_granted=false` and `retention=UNOBSERVED`. The synthetic inbox holds the packet and anchors together. Their consistency cannot establish independent custody or authenticate a real issuer.

## Snapshot limits

An inbox must have at least one committed delivery. Position-zero legacy histories lack a provable cross-case order and are refused, including after a later migration that preserves a position-zero baseline. The reader accepts up to 2,048 versions and 4,096 timeline events, with a combined 64 MiB limit on version contents, acknowledgements, review records and timeline records. SQLite pages may occupy at most 128 MiB. The checker retains its 1 MiB packet and 32 KiB anchor limits. Oversized histories fail closed. Keep earlier history intact for investigation.
