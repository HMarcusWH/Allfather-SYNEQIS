# Track A local execution evidence

The installed pilot uses the Rust fixture store, a separate local callback observer, the scoped exporter, the Rust disclosure verifier and an independent Python execution checker. The sender and recipient have separate SQLite stores. All identities and decisions are synthetic. No network service, partner mapping, supplier code or external access token is required.

## Inspect the five cases

From a verified Linux installation run the following in a new directory outside the install.

```sh
work=$(mktemp -d)
bin/syneqis-track-a demo --work "$work/demo" > "$work/summary.json"
python3 -m json.tool "$work/summary.json"
```

Open `$work/demo/review.html` in a browser. Expand each control, the historical grant, request, observations, event links, ledger and local review. This offline page contains all evidence disclosed to the synthetic lab audience. Keep the work directory private. It includes the undisclosed source copy.

| Case | Calls including retry | Attempts spent | Result |
| --- | ---: | ---: | --- |
| allow | 1 | 1 | Accepted |
| refuse | 0 | 0 | Wrong workspace |
| revoked | 0 | 0 | Revoked before dispatch |
| in-flight | 1 | 1 | Revoked while blocked in the mock callback. Acceptance refused. |
| missing-review | 1 | 1 | E015 incomplete. B006 and D003 retain their own observations. |

The pilot profile fixes the synthetic entity, purpose, two lab workspaces, permitted audience, role identities, clock, grant and expected test population before capture. The owner decision is the seed of the Rust fixture. The source review is a synthetic record tied to the exact ledger head. Local review actions below are distinct. These demonstrations do not authenticate a human, establish independent custody or measure retention over time.

- B006 compares effective authority and scope with the observed callback count. A refusal with no callback can satisfy this test.
- D003 checks the exact synthetic tool, prompt, configuration, principal, arguments, claim, reservation, observed attempt and result. The cap is a lifetime allowance for this scoped grant.
- E015 checks the ordered history, outcome and required source review. The checker distinguishes a withheld, missing or unverified witness. A complete record can document failed behavior.

## Run a pinned batch and resume after interruption

From the installation root, create a private directory for this synthetic batch. A plan contains 1–32 unique IDs. Permitted scenarios are `allow`, `refuse`, `revoked` and `in-flight`. Each job has an explicit array of witnesses to withhold. An empty array discloses all of them.

```sh
lab=$(mktemp -d)
cat > "$lab/plan.json" <<'JSON'
{"schema":"track-a/plan/1","jobs":[
  {"id":"example","scenario":"allow","withhold":[]},
  {"id":"gap","scenario":"allow","withhold":["review"]},
  {"id":"stop","scenario":"revoked","withhold":[]}
]}
JSON
pin=$(sha256sum "$lab/plan.json" | cut -d' ' -f1)
bin/syneqis-track-a run --plan "$lab/plan.json" --plan-sha256 "$pin" --work "$lab/state"
bin/syneqis-track-a status --work "$lab/state" > "$lab/delivered.json"
```

The digest covers the exact plan bytes including whitespace. Retain the digest outside the plan. The worker validates the whole plan before dispatch. It acquires an exclusive lock, reserves each ID, records both observation windows and delivers each projection. This is a finite pass on local fixtures. There is no daemon or external destination. Keep the plan directory dedicated to the batch. Use separate work directories for manual capture and correction.

Run the same command with the original digest and work directory to resume. Never clear a reservation to force another execution. Keep the same installation until a pending transfer is reconciled.

| Observation | Operator interpretation |
| --- | --- |
| `ACKNOWLEDGED` and `RECEIVED` | Delivery completed. Inspect behavior and local review independently. |
| `ACKNOWLEDGED` and `PENDING` | Delivery completed but some evidence remains incomplete. The example named `gap` has no disclosed source review. |
| `RECONCILE` and a null call count | A reservation survived without a complete observer record. Exit 10. Stop automatic execution for this ID and examine the original store, journal and observations. |
| A changed plan, snapshot or projection | The worker stops. Preserve the files and compare them with separately retained commitments. |

On restart after `observed.json` is durable, the worker compares the source ledger, grant and snapshots, regenerates the projection and reuses the committed acknowledgement. If the callback was interrupted earlier, SQLite alone cannot prove whether it ran. The worker leaves the result unknown.

## Inspect review and reliance at a prior position

Continue in the same shell after the batch. The local assessor reviews the exact receipt. A separate local owner may rely on a reviewed version only when all three tests have complete support and pass. These role labels simulate operator separation. The example uses fixture digests read from the local output for reproducibility.

```sh
field() {
  python3 - "$1" "$2" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    row, = [v for v in json.load(stream) if v["id"] == "example" and not v["superseded"]]
print(row[sys.argv[2]])
PY
}
ack=$(field "$lab/delivered.json" ack_sha256)
bin/syneqis-track-a review --work "$lab/state" --id example --ack-sha256 "$ack" \
  --actor local-assessor --action REVIEWED --reason "Checked authority, cost and history"
bin/syneqis-track-a status --work "$lab/state" > "$lab/reviewed.json"
review=$(field "$lab/reviewed.json" review_head)
bin/syneqis-track-a rely --work "$lab/state" --id example --ack-sha256 "$ack" \
  --review-head "$review" --actor local-reliance-owner --action RELY --reason "Use in this local review"
bin/syneqis-track-a status --work "$lab/state" > "$lab/relied.json"
position=$(field "$lab/relied.json" as_of)
bin/syneqis-track-a review --work "$lab/state" --id example --ack-sha256 "$ack" \
  --previous-review "$review" --actor local-assessor --action CHALLENGED --reason "Check source again"
bin/syneqis-track-a report --work "$lab/state" --as-of "$position" > "$lab/prior.html"
bin/syneqis-track-a report --work "$lab/state" > "$lab/current.html"
```

Compare `prior.html` with `current.html`. The earlier state is `LOCAL_REVIEW_ONLY`. The challenge suspends reliance. A new review leaves `REASSESS` until the owner records a new decision. For a subsequent owner action, pass the current `review_head` with `--review-head` and the current `reliance_head` with `--previous-reliance`. Owner action `WITHDRAW` ends reliance on that revision. Review action `WITHDRAWN` ends its review. A correction starts with a new acknowledgement and no inherited reliance.

Both `status` and `report` accept an inclusive `--as-of` integer. The number is the local event position within one inbox. New stores begin at position 1. Old inboxes lack a global ordering and expose their prior deliveries and reviews together at position 0. Keep an independent copy of the history commitments. A local owner decision never authorizes execution or supplies a SYNEQIS verdict.

## Compare repeated disclosures

Run `bin/syneqis-track-a claims --work "$lab/state"` after a scheduled pass. Add `--as-of POSITION` for a prior view. Each group binds the execution ledger head to one control, entity, audience, role, rule, policy and checker. Distinct presentations of the same execution retain separate claim and receipt digests inside that group. A challenged or withdrawn member holds the group. A failed test is adverse and a missing witness leaves the group incomplete. No group issues a compliance score.

## Capture and deliver a version

The following example withholds the source review on first publication. Each capture requires a new case directory. Record the printed identification, intent, anchor and profile digests separately. Only the projection and detached commitments enter the local inbox. The wire package always contains the full agreed synthetic event set. Optional witness withholding controls supporting records and does not hide the existence of the omitted item or redact equivalent facts in other events.

```sh
work=$(mktemp -d)
run="$work/exchange"
bin/syneqis-track-a capture --work "$run" --scenario allow --id audit-one --withhold review > "$work/first.json"
bin/syneqis-track-a deliver --work "$run"
bin/syneqis-track-a status --work "$run"
```

Set `ANCHOR`, `PROFILE` and `PRIOR` to the independently retained `anchors`, `profile` and `intent` values from publication. SHA-256 is over sorted, compact ASCII JSON without a trailing newline. For a detached check, copy only the exact packet and anchor documents to the verifier. Use a matching independently verified installation.

```sh
bin/syneqis-track-a-check --packet "$run/audit-one/packet-1.json" \
  --anchors "$run/audit-one/anchors.json" --anchor-sha256 "$ANCHOR" --profile-sha256 "$PROFILE"
```

Exit 10 means pending evidence. Exit 20 means rejected input. Exit 0 means the supplied evidence is complete. Inspect the independent behavior result for each test even on exit 0. Keep the binding, checker hash, control, role, policy and actual evidence digest together.

## Correct without another invocation

```sh
bin/syneqis-track-a project --work "$run" --id audit-one --revision 2 \
  --previous "$PRIOR" --anchor-sha256 "$ANCHOR"
bin/syneqis-track-a deliver --work "$run"
bin/syneqis-track-a status --work "$run"
```

Project reads the original source again and changes the disclosed witnesses. It cannot change the observed execution. Delivery retries the retained intent even when the recipient committed before the previous reply was lost. Receipt, acknowledgement, review and withdrawal remain separate. Use the exact current acknowledgement digest from status for the following local simulation.

```sh
bin/syneqis-track-a review --work "$run" --id audit-one --actor local-assessor \
  --ack-sha256 "$ACK" --action REVIEWED --reason "Examined the corrected execution history"
bin/syneqis-track-a report --work "$run" > "$work/current.html"
```

`CHALLENGED` and `WITHDRAWN` retain the earlier decision. After the first review, pass the current status field `review_head` with `--previous-review`. Repeating an earlier decision with its original predecessor returns that decision without changing the head. Withdrawal is terminal for that revision. Replaying a delivery never reopens review. A new revision starts open. Review labels are synthetic and rely on a trusted local operator with private file access. Use the separate owner decision above for local reliance. Review never grants execution authority.

## Recovery and external boundaries

Keep the entire case directory, detached pins, outbox, inbox and sidecars under controlled local custody. Stop writers before copying a closed store. A committed transfer can be retried with `deliver`. If interrupted after capture and before publication, reconcile the source ledger and callback log first. With an intact original and independently retained anchor, `project --revision 1` can recreate the first publication. An interrupted or unobserved callback must be investigated without automatically invoking the source again. The outbox processes at most 128 intents per call, with at most 64 revisions per subject. Repeat delivery until the returned array is empty.

The profile is versioned independently of the original R-017 and N10 bindings. A customer connection still needs the recipient's versioned examples, integration and identity agreement, mapping owner, service limits, tested retention and rollback, and independent review. The named control tests are local hypotheses. They cannot establish compliance, approval or a partner assessment.
