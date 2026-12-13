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

## Select a profile and reconcile multiple disclosures

The manual commands also accept an independently pinned `track-a/expectations/2` document. Use a new directory for each profile. Keep the issuer, profile commitment, source anchors and release inventory under separate custody. The issuer is an expected identity in the local policy. A file digest alone cannot authenticate a real issuer.

The selected profile adds a version number, issuer, approved source owner and source reviewer, named submitter and reviewers, local authority policy digests, expiry, expected event sequences and a map from case labels to executions. Its three control tests can require additional supporting witnesses. It retains the fixed synthetic Rust request, control meanings, scope and disclosure policy. A change to those fields needs a separately supported verifier. Revision 1 of the example uses two new synthetic source identities. The original `profile.json` and its digest remain unchanged.

Run these Bash examples from the installation root. All examples use synthetic cases. The profile digest covers compact sorted ASCII JSON. Each authority digest covers the exact policy bytes.

```bash
umask 077
lab=$(mktemp -d)
run="$lab/track"
assets=share/syneqis/track-a
pin=c55908e61120206b9d2cfefc73fa681ff2b3c3ba7d4e4c8ac4f621f2f1c3d520
selected=(--profile "$assets/profile-v2.json" --profile-sha256 "$pin" --issuer synthetic-lab)
bin/syneqis-track-a capture --work "$run" "${selected[@]}" --id one --scenario allow > "$lab/one.json"
anchor=$(python3 -c 'import json,sys;print(json.load(sys.stdin)["anchors"])' < "$lab/one.json")
bin/syneqis-track-a capture --work "$run" "${selected[@]}" --id one-limited --scenario allow \
  --source-anchor-sha256 "$anchor" --withhold review
bin/syneqis-track-a capture --work "$run" "${selected[@]}" --id two --scenario allow
bin/syneqis-track-a deliver --work "$run" "${selected[@]}"
bin/syneqis-track-a claims --work "$run"
bin/syneqis-track-a-check "${selected[@]}" --anchor-sha256 "$anchor" \
  --packet "$run/one/packet-1.json" --anchors "$run/one/anchors.json"
```

The producer records a distinct capture ID before the first callback. Preparing `one-limited` reuses `one` and never dispatches. The two labels contribute one execution per control. Their E015 group retains the withheld review and remains incomplete. The independent capture `two` counts separately even when the fixture ledger and outcome are identical. The group key is private to the source. These local reports include evidence visible to the lab and must stay with its owner.

Use the same profile arguments for a corrected `project` or repeated `deliver`. Each correction gets its own acknowledgement and starts open. The scheduled worker and HTTP v1 adapter continue to use the original profile. They cannot ingest the selected profile.

## Register and review the selected receipt

The trusted local operator provisions the authority store and issues short-lived sessions. Keep session files outside the work directory and every backup. This example adapts the published lab-b policy to lab-a. Its resulting digest is pinned by the selected profile.

```bash
auth="$lab/authority.sqlite"
python3 - "$assets/lab-b-policy.json" "$lab/policy.json" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[2]).write_bytes(Path(sys.argv[1]).read_bytes().replace(b"lab-b", b"lab-a"))
PY
bin/syneqis-cli authority-local install-policy --db "$auth" --expected-generation new \
  --policy "$lab/policy.json" --policy-sha256 aaad97740cde5063cd94d5e9efb22286966a87cfeafc1ffb8a433187464b881c
for actor in submitter reviewer
do
  bin/syneqis-cli authority-local issue-session --db "$auth" --operator "$actor" \
    --ttl-seconds 300 --credential-out "$lab/$actor.session"
done
track_one_field() {
  bin/syneqis-track-a status --work "$run" | python3 -c \
    'import json,sys;print(next(x for x in json.load(sys.stdin) if x["id"]=="one" and not x["superseded"])[sys.argv[1]])' "$1"
}
review=(--work "$run" "${selected[@]}" --authority-db "$auth" --id one --ack-sha256 "$(track_one_field ack_sha256)")
bin/syneqis-track-a govern "${review[@]}" --action REGISTERED \
  --reason "Submit the exact local receipt" < "$lab/submitter.session"
bin/syneqis-track-a govern "${review[@]}" --action REVIEWED --previous-review "$(track_one_field review_head)" \
  --reason "Checked the execution and evidence gaps" < "$lab/reviewer.session"
prior=$(track_one_field as_of)
bin/syneqis-track-a govern "${review[@]}" --action CHALLENGED --previous-review "$(track_one_field review_head)" \
  --reason "Repeat the evidence check" < "$lab/reviewer.session"
bin/syneqis-track-a report --work "$run" --as-of "$prior" > "$lab/prior.html"
bin/syneqis-track-a report --work "$run" --evidence-at 2099-01-01T00:00:00.000Z > "$lab/expired.html"
```

Registration leaves review open. Each action replays the exact receipt and requires fresh N03 checks for the full lab audience and the requested operation. Registration requires `evidence.submit`. Review, challenge and withdrawal require `evidence.annotate` from a different, listed reviewer. Each event retains both authority positions, actor, policy digest, timestamp, acknowledgement and predecessor. Freshness at review uses the N03 clock. An incomplete or expired receipt cannot become reviewed. It can still be challenged. The old label-only review and reliance commands cannot act on these receipts.

The optional `--evidence-at` in status, claims and report evaluates expiry at a stated UTC instant. Without it, validity reflects the last recorded governance event, or remains unevaluated. The evidence expires at the exact declared boundary. This time is distinct from the historical execution grant and the operator's session expiry. A historical review conveys no current permission, partner decision or activation.

## Verify a stopped copy of the governed handoff

Stop writers and make coordinated, closed copies of both SQLite handoff stores and the relevant authority stores. Retain each complete file digest outside the copies. Compare a restored copy to those original digests. The following local rehearsal obtains the pins directly from the stopped files. Keep the exact checker installation and profile alongside the recovery record.

```bash
bin/syneqis-track-a audit-governance --work "$run" "${selected[@]}" \
  --inbox-sha256 "$(sha256sum "$run/inbox.sqlite" | cut -d' ' -f1)" \
  --outbox-sha256 "$(sha256sum "$run/outbox.sqlite" | cut -d' ' -f1)" \
  --authority-db "$auth" --authority-sha256 "$(sha256sum "$auth" | cut -d' ' -f1)"
```

Supply one `--authority-db` and matching `--authority-sha256` in the same order per workspace represented in the handoff. The audit requires closed, single-link files without SQLite sidecars, up to 128 MiB per file, 128 versions total and 4,096 timeline events. It checks the matching sent and received versions, acknowledgements, replayed receipts, history and historical policy and session evaluations. Any outstanding delivery blocks this completed-handoff check. The audit never invokes a callback or issues a new session. Keep the original source case directories and independent pins separately. This procedure covers the recipient handoff and its governance evidence. The API v1 estate backup and N03 authority restoration have separate procedures.
