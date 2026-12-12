# Local outcome feedback

## Run the complete local example

From the extracted `syneqis-product/` directory, run the following commands. Use a new output directory on each run.

```sh
work=$(mktemp -d)
bin/syneqis-feedback --out "$work/feedback" > "$work/result.json"
python3 -m json.tool "$work/result.json"
```

The fixture changes a competitor's offering from “Standard plan” to “Pilot plan”. Inspect `competition-briefing.json` to see both source revisions, then compare `written-effect.json` and `denied-effect.json` in the output directory. Only the approved request records a write.

| File | Outcome at that point |
| --- | --- |
| `report-1.json` | The measured outcome is `MET`. |
| `report-2.json` | The denied request adds one `UNOBSERVED` outcome. |
| `report-3.json` | A late correction changes the measured outcome to `NOT_MET`. |
| `report-4.json` | A dispute changes it to `DISPUTED`. The other outcome is still `UNOBSERVED`. |

## Trace the decision and publication

The N16 workflow records advisory feedback on an existing local decision. Its fixture captures an original and corrected observation through N09, builds their N12 competition briefing, submits that exact briefing as evidence in the native approval flow, and calls the independent N08 effect checker on the closed authority snapshot. Its accepted basis commits to the N12 briefing and both native capture identities, the N08 proposal and verdict, request and ledger checkpoint, and the observed local effect.

The approved N10 request reserves and publishes the exact briefing to the local full audience. The limited projection contains only scoped withholding metadata. The independent feedback readback verifies both projections against the consumed action, checks the publication receipt and authorization in the pinned snapshot, and verifies the recipient review, activation and subsequent withdrawal at their exact historical positions. It reports `HISTORICAL_ACTIVATION_OBSERVED` at the retained activation cut. The denied request reports release and reliance as `UNOBSERVED`.

The frozen window uses inclusive start and exclusive end. The observation time must be inside it. A later receipt stays in the journal and is marked late. A measured outcome requires a local effect, and a denied request may retain an unobserved or disputed outcome. A correction must name the exact predecessor and preserve the original measurement time. An identical retry recovers its original position. A reused ID with different content or a stale predecessor is refused.

Reports are recomputed by exact journal position. Each counted head retains its prior events, and late feedback or dispute changes only a later cut. The report is advisory and has no path to change approval, authorization, delivery or execution. The installer fixture supplies the frozen owner and source identities. General authenticated feedback intake and reviewer disposition remain open.

## Retained files

The output directory includes the briefing, native decision snapshot, both audience projections, `native-release.json`, `release-observation.json`, the two request and effect histories, `feedback.sqlite3` and all four reports. Recompute SHA-256 over the unchanged canonical report bytes when checking a retained digest. The fixture compares each report with the frozen outcomes register.

## Replay a publication across the first review

Run the following from the installation root to retain both native authority snapshots and inspect how the evidence changes.

```sh
work=$(mktemp -d)
bin/syneqis-feedback --replay-upgrade --out "$work/feedback" > "$work/result.json"
python3 -m json.tool "$work/feedback/publication-v9.json"
python3 -m json.tool "$work/feedback/release-observation.json"
```

The native fixture publishes a briefing in SYNA 9 and closes its database before copying it. The first valid review upgrades the working database to SYNA 10 and records the review in the same transaction. The original snapshot stays unchanged. Retain both SHA-256 values from the result independently of the files.

| Owner file | Pin in the result | Historical evidence |
| --- | --- | --- |
| `decision/publication-v9.sqlite3` | `publication_snapshot_sha256` | `publication-v9.json` verifies the original approved briefing, reservation, publication and projections. Recipient evidence is absent. |
| `decision/authority.sqlite3` | `decision_snapshot_sha256` | `release-observation.json` verifies the same publication and the later review, reliance activation and withdrawal. |

The effect checker replays the original request, sequence and ledger tip against each file. The fixture compares `written-effect-v9.json` and `denied-effect-v9.json` to their later counterparts, allowing only the snapshot digest to change. It also checks the publication receipt and both projections again against the original destination. Keep the owner directory private and in place. A publication-only observation cannot supply the recipient evidence required by a feedback basis.

See the [observer compatibility matrix](../../release/README.md#supported-snapshot-versions) for supported versions. From the source checkout, run `SYNEQIS_BIN_DIR=/absolute/path/to/syneqis-product/bin python3 -B tests/test_upgrade_compatibility.py` to check the native transition, retained audit prefix, independent replay and refusal of crossed pins and misleading version declarations.
