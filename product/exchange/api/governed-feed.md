# Selected Track A evidence for a disconnected recipient

`bin/syneqis-governed-feed` exports one synthetic recipient's view of a stopped, fully delivered handoff. The recipient can read the file, return a delivery decision and attach a separately retained declaration to an exact local review. The local submitter and reviewer remain subject to N03. The exchange has no network endpoint and makes no changes to HTTP v1, the native stores or partner controls.

## Publish a scoped file

Use a verified installation. Run the selected profile capture, delivery and review examples in the Track A guide at `share/syneqis/track-a/README.md`. Stop writers. These Bash commands continue in the same shell with `lab`, `pin`, `run`, `auth` and `selected` from that guide. The examples compute pins locally for a disposable exercise. In a handoff, obtain the approved grant and pins through independent custody. A digest establishes byte equality. It cannot identify the author, prove their consent or establish the newest available state.

```bash
set -eu
umask 077
feed_tool=bin/syneqis-governed-feed
feed_hash() {
  sha256sum "$1" | cut -d' ' -f1
}
head -c 32 /dev/urandom > "$lab/seed"
cat > "$lab/share.json" <<EOF
{
  "schema": "track-a/sharing/2",
  "profile_sha256": "$pin",
  "seed_sha256": "$(feed_hash "$lab/seed")",
  "recipient": "peer-a", "tenant": "tenant-a", "workspace": "lab-a",
  "audience": "review-lab", "purpose": "execution-review", "view": "CONTROLS"
}
EOF
scope=(--workspace lab-a --recipient peer-a)
"$feed_tool" publish "${scope[@]}" --work "$run" "${selected[@]}" \
  --inbox-sha256 "$(feed_hash "$run/inbox.sqlite")" \
  --outbox-sha256 "$(feed_hash "$run/outbox.sqlite")" \
  --authority-db "$auth" --authority-sha256 "$(feed_hash "$auth")" \
  --grant "$lab/share.json" --grant-sha256 "$(feed_hash "$lab/share.json")" \
  --seed "$lab/seed" --out "$lab/delivery"
```

The producer runs the complete `audit-governance` check before selecting events. Supply a matching pair of `--authority-db` and `--authority-sha256` arguments per represented workspace, including workspaces omitted from this view. A missing authority, changed input, incomplete handoff or empty selection fails the export. Publication requires a fresh output directory name. An identical retry returns its original digest.

For a restored [coordinated cut](custody.md), check the detached plan digest and restored stores first. Set `run` to `$estate/handoff/track`, use `$estate/handoff/profile.json` and supply `$estate/handoff/authority/lab-a.snapshot` or the corresponding lab-b snapshot. Use the retained plan's profile, issuer, inbox, outbox and authority commitments. Keep private seeds, disclosure grants and recipient responses outside this estate and under separate custody. Retain the original seed to reproduce aliases.

Only send `delivery/record.json` to the selected recipient. Transfer its expected `feed_sha256` independently. Keep the grant, source identifiers, operator sessions and 32 random seed bytes private to the producer. The seed file must be owned by the invoking user with no group or public access. Use a separate seed per recipient. Each channel is scoped to the full grant including recipient, workspace, view and profile.

## Read and return a delivery decision

The receiver uses just the file, its pin, expected workspace, recipient and an explicit UTC instant. The following commands simulate both parties locally. Choose an event after inspecting the result. The exercise selects the most recent local review, including a historical one if a later challenge exists.

```bash
file="$lab/delivery/record.json"
input=("${scope[@]}" --feed "$file" --feed-sha256 "$(feed_hash "$file")" --at 2030-01-02T00:00:00.000Z)
"$feed_tool" read "${input[@]}"
event=$(python3 -c 'import json,sys
print(next(e["event_id"] for e in reversed(json.load(sys.stdin)["events"]) if e["change"]=="REVIEWED"))' < "$file")
mkdir "$lab/responses"
"$feed_tool" respond "${input[@]}" --receipts "$lab/responses" --event-id "$event" --delivery RECEIVED
reply="$lab/responses/$event/record.json"
returned=(--event-id "$event" --receipt "$reply" --receipt-sha256 "$(feed_hash "$reply")")
"$feed_tool" reconcile "${input[@]}" "${returned[@]}"
```

`read` shows the latest state and evidence per case. `distinct_executions` counts unique execution aliases across those cases. Preserve all gaps when comparing multiple disclosures of one execution. A pending observation stays pending even if another view is complete.

Select `RECEIVED` only after local acceptance for delivery, or `REFUSED` for a final refusal. Either decision may refer to an incomplete, historical or expired record. Each response directory retains one decision per event with atomic publication. Retrying the same decision is safe. A conflicting or damaged record causes refusal. Keep this directory intact, archive returned records and retain their pins separately. No central service prevents a second response in a different directory or detects deletion of all local history.

For subsequent deliveries include `--previous FILE --previous-sha256 PIN` with **each** read, response or reconciliation. The earlier header and every earlier event must match the new file's prefix. Preserve the last independently accepted file and digest before advancing. An altered grant or seed starts a new channel requiring separate approval.

## Optional recipient declaration

A recipient may supply a detached declaration only against a received `REVIEWED` event. This example demonstrates the binding for one local control.

```bash
cat > "$lab/declaration.json" <<EOF
{
  "schema": "track-a/declared-disposition/2",
  "event_id": "$event", "receipt_sha256": "$(feed_hash "$reply")",
  "reviewer": "peer-assessor", "control": "E015", "disposition": "ADVERSE"
}
EOF
"$feed_tool" reconcile "${input[@]}" "${returned[@]}" \
  --assessment "$lab/declaration.json" --assessment-sha256 "$(feed_hash "$lab/declaration.json")"
```

The declaration accepts `SUPPORTED`, `ADVERSE` or `UNKNOWN`. The result always marks its assurance as `PINNED_ONLY` and its reviewer as unauthenticated. A later case event, including a challenge, withdrawal or correction, makes the declaration historical. The same applies at and beyond evidence expiry. Supply a trusted evaluation instant and current independent pins for a current view. The exchange always leaves authority false, retention unobserved and partner assessment unset. It cannot activate a permission or record an authenticated partner decision.

## Wire contract

* JSON uses UTF-8, unique keys and integer numbers. All digests are lowercase SHA-256 hex. External pins cover exact file bytes except for the existing canonical profile commitment. Canonical JSON sorts keys, escapes non-ASCII and omits insignificant whitespace. The reference uses Python `json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")`.
* The `track-a/governed-feed/2` header consists of every root key except `events`. It names the channel, recipient, workspace, audience, purpose, view, edition, version, tests, sorted required witnesses, evidence expiry and fixed assurance limits. The `CONTROLS` view exposes behavior, sufficiency and gaps per control plus intake and an execution alias. `OBSERVATION` adds calls, outcome and a bounded reason code. Withheld observations have a null call count. Pseudonyms limit direct linkage. Common outcomes and ordering can still correlate small samples.
* Each event holds `event_id`, `case`, `revision`, `previous`, `change` and `basis`. The opaque case, execution, channel and basis values use domain-separated HMAC-SHA256 aliases. Each ID hashes canonical JSON of the array `[canonical_header_sha256, one_based_position, event_without_event_id]`. The case predecessor is null only on its first delivery. `DELIVERY` adds `evidence` and starts a new revision. Local review actions are `REGISTERED`, `REVIEWED`, `CHALLENGED` and `WITHDRAWN`. An independent reader can check the wire history and pin. Only the source owner can replay the private evidence and historical authorizations.
* The `track-a/delivery-return/2` record contains `schema`, `channel`, `event_id`, `delivery`, `authority_granted: false` and `partner_assessment: "NOT_ASSESSED"`. All declared structures reject extra fields. Recipient and reviewer labels match `[a-z][a-z0-9-]{0,47}`. Workspaces are `lab-a` and `lab-b`.
* Limits are 4 MiB per feed, 4 KiB per grant, response or declaration, 128 total deliveries, 64 revisions per case and 4,096 events. Each command returns JSON on success. Invalid data or a custody mismatch exits 20 with no JSON.
