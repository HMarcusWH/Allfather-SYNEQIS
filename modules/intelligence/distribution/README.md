# Local approved intelligence distribution

The N15 renderer reads the bounded version-1 N10 T04 publication through the installed release checker. The checker reconstructs the N05/N06 proposal, verdict, exact consumed approval, owner publication and selected frozen disclosure from the supplied closed SQLite snapshot and independent pins. N15 renders only the selected audience's allowed fields from the captured projection. The output retains an opaque commitment to the checked approval lineage and the selected disclosure, manifest and expected-set pins. It stays on standard output for local inspection.

## Render the limited audience

Supply the exact owner-side release checker inputs and an independently retained install-manifest digest.

```sh
bin/syneqis-intelligence-distribution \
  --install "$install" --manifest-sha256 "$install_pin" \
  --snapshot "$snapshot" --snapshot-sha256 "$snapshot_pin" \
  --plan "$approved_plan" --source-cut "$source_cut" \
  --request-sha256 "$request_pin" --sequence "$sequence" --tip-sha256 "$tip_pin" \
  --publication-sha256 "$publication_pin" --release "$owner_release" \
  --audience review-limited
```

The limited document includes the disclosed request and records the two withheld records and two withheld payload fields. It has no positive recipient reliance state in this profile. The renderer refuses full-audience reliance inputs supplied to this audience.

## Render the historical full audience

Select `--audience review-full` and supply the following additional inputs. The N10 observer retains the original native witness and the exact durable activation basis. The report digest comes from separately retained bytes, and the cut is the required historical position.

```sh
  --reliance-report "$native_witness" --reliance-report-sha256 "$witness_pin" \
  --reliance-observation v1_historical --reliance-cut "$required_cut" \
  --reliance-basis "$activation_basis" --receipt "$recipient_receipt"
```

The full document contains all three disclosed records. The selected N10 observation must be positively scoped at that exact historical cut, match an authenticated retained activation and bind a typed receipt for the same audience manifest. Withdrawn or insufficient evidence, a changed receipt, and a mismatched approval or cut cause refusal before rendering. The historical observation records the fixture's reliance at the requested cut. Production reliance, partner assessment, external delivery and general marketing templates have separate contracts.

Run `SYNEQIS_INSTALL="$install" python3 -B modules/intelligence/distribution/test_distribution.py` from a source checkout. The fixture uses the native installed recorder, release checker, verifier, recipient and authenticated N10 reliance witness, with the existing independent observers.
