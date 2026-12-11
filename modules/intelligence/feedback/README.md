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
