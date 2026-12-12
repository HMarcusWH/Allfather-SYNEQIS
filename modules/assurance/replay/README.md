# Independent observation of a local synthetic record

The standalone Python 3.11+ checker reads a closed Linux SQLite snapshot under reader custody. Supply the expected scope, request digest and exact terminal ledger checkpoint through an independently retained channel. Supply a snapshot SHA-256 as well when the observation must cover the original bytes of the ordinary audit. Use a single-file backup or a cleanly closed database with its WAL checkpointed.

```sh
syneqis-effect-check --snapshot authority.sqlite3 \
  --source-system demo --tenant synthetic --workspace council-lab \
  --request-sha256 "$REQUEST_SHA256" --sequence "$SEQUENCE" \
  --tip-sha256 "$TIP_SHA256" --snapshot-sha256 "$SNAPSHOT_SHA256"
```

On success the checker emits one JSON observation. It verifies the complete ledger hash chain and the selected request’s proposal bytes, ordered evidence digests, independent critic assessment records, frozen council result, eligible arbiter verdict, request, human decision and recorded execution payload. It checks scope, positions, recorded authority and capability findings, and the correspondence between successful ledger entries and materialized records. A count of zero establishes the absence of a local sink row for a known ledger request at that checkpoint. The state names the last successful transition. Unknown requests, divergent checkpoints and inconsistent evidence return a nonzero exit code with no observation.

The ledger commits successful transitions. Refused attempts have ordinary audit rows, so an approved request with a refused consume can produce an observed state of `APPROVED` and an effect count of zero. The optional independently retained snapshot pin covers those ordinary audit bytes and other stored metadata, including mission metadata and authority projections. Legacy arbiter history records predecessor and content digests. Without independently retained activation receipts the checker can verify the verdict’s declared policy lineage only. The observation does not reauthenticate historical principals, reconstruct every authority policy, establish the truth of submitted evidence, detect effects outside this sink or establish independent custody by itself.

The reader opens a single read-only, immutable transaction and accepts SYNA authority schema versions 5 through 10. Later versions add intake, publication, recurring schedules, configuration selections and briefing events. The reported effect count covers the selected approval and its synthetic execution sink. Bounds are 128 MiB per snapshot, 4,096 ledger entries, 128 historical arbiter-policy revisions, 16 citations and 32 reviewers. The [authority writer](../../decision/records/README.md#capacity-and-replay) enforces compatible sequence and snapshot ceilings before commit. Older or independently supplied snapshots can exceed either limit. The checker reports `LIMIT` on standard error in that case. A rejected snapshot supplies no count. Do not report it as zero.

## Verify linked ledger segments

Pass `--segment-root-sha256` with the lowercase hex digest of the final element of `History.segments` from the authorized Rust history check. The observer rebuilds every [256-entry segment](../../decision/records/README.md#linked-ledger-segments) from the selected snapshot, including the final partial segment, and compares the chained root at the exact requested sequence. On success the additional field `ledger_segments_sha256` lists the ordered commitments. Always supply the original terminal entry digest separately.

## Detached mission and policy receipts

The caller can add two independent checks to the command above.

- Pass `--proposal-basis-sha256` with the SHA-256 of the canonical `syneqis-proposal-basis/v1` document returned in `proposal_basis` at submission. The checker rebuilds that document from the mission creation and activation commands, objective hash, proposal digest, scope and original authority positions. This detects a later change to the mission even if the local creation hash also changes.
- Pass `--policy-activations FILE --policy-activations-sha256 SHA256` together. Collect one canonical `syneqis-policy-activation/v1` receipt from the trusted owner’s `install_arbiter_policy_with_receipt` for each newly activated revision. Preserve it immediately. An installation retry issues no new receipt. The owner can recover a marked receipt with `arbiter_policy_activation_receipt` using the original scope and revision. Legacy installations without a marker require the original detached receipt. For the selected scope and snapshot, join all receipt bytes in revision order with commas, wrap in `[` and `]` and add no whitespace or newline. Retain the SHA-256 of that exact UTF-8 array independently. The empty history is `[]`. The array may contain up to 128 revisions within 128 KiB.

A policy first applies to evaluations strictly after its receipt’s `after_position`. The checker verifies the complete activation inventory against the store, including the draft, authorization, predecessor, ordered boundary and any retained owner markers. It reports the active revision at submission and requires the verdict’s policy to remain active through the last successful request, approval or consumption. A later rotation preserves an earlier completed effect. Denial and revocation remain protective transitions.

The observation includes the supplied commitments only when checked. A caller requiring these assurances must supply both checks and retain the original receipts outside the observed database. An unpinned legacy observation offers no detached guarantee about later edits to the mission or the timing of owner activations.

## Closed-snapshot compatibility

| Reader | SYNA versions | What it checks |
| --- | --- | --- |
| Effect | 5–10 | One request and the corresponding local effect at the selected ledger cut |
| T04 release | 7–10 | Owner publication and audience projection from the original T04 release |
| Briefing feedback | 10 | The briefing-specific recipient history and resulting reliance decisions |

Each reader checks for the additive tables required at the declared version. Version 10 includes the briefing event table. A version change alone supplies no historical event. Retain the original snapshot, exact request, ledger and publication pins. After an upgrade, acquire a fresh file pin for the upgraded snapshot and compare the same historical result. Keep both file pins in separate observation records.

From the source checkout, run the process-level regressions against a built product CLI with `SYNEQIS_BIN_DIR=/path/to/bin python3 -B modules/assurance/replay/test_effect.py`.

## Recover the configuration used by a decision

Run `syneqis-cli adaptation-demo --out NEW_DIRECTORY` to create three
approved notes using the original, updated and restored `briefing` selections.
Use `NEW_DIRECTORY/authority.sqlite3` as the snapshot with source `demo`,
tenant `synthetic` and workspace `council-lab`. Supply one of the returned
`configured_requests` digests, the terminal `decision_sequence` and
`decision_tip_sha256` to the effect checker. The same terminal checkpoint
covers all three decisions.

For [configured submissions](../../decision/proposals/README.md#submit-a-proposal-that-depends-on-a-selected-configuration)
the checker verifies the slot history through the original submission, the
selection receipt, approved local effect, assessment declaration, read
permission and four retained content digests. It reports
`configuration_status=BOUND` and includes the reconstructed
`configuration_use`. A later activation or rollback leaves prior decisions
bound to their original receipt. A bare or historical v1 decision reports
`configuration_status=UNBOUND` with a null `configuration_use`.

The selection records establish the declared basis at submission. They
cannot show whether an external author actually followed a prompt. The
assessor declaration records supplied case totals. Independent evaluation
requires the separately retained suite and observations.
