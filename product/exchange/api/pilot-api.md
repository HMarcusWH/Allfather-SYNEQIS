# Serve a scoped governed feed on loopback

[OpenAPI 3.1](pilot-openapi.json) · [Recipient client](pilot-client.md) · [Governed record format](governed-feed.md)

The local service publishes a pinned synthetic Track A feed, accepts ordered delivery receipts from an intake role and permits a separate reviewer to return one declaration per eligible execution and target. Every declaration belongs to a specific feed and mapping. SYNEQIS retains control of assessment. The role check demonstrates possession of a local exercise credential. Human identity, separation between people, transport to a partner and service acceptance remain unverified.

## Start an exercise

Use a verified installation. Finish the [governed feed publication](governed-feed.md) first. Continue in the same Bash shell with `lab`, `feed_hash` and the exported file. Use a fresh private directory for this exercise. The commands generate a proposed mapping from the feed and calculate local digests for demonstration. Outside a disposable exercise obtain independently approved pins and distribute each role file under separate custody.

```bash
set -eu
umask 077
file="$lab/delivery/record.json"
scope=(--workspace lab-a --recipient peer-a)
view=("${scope[@]}" --feed "$file" --feed-sha256 "$(feed_hash "$file")")
plan="$lab/v2-map.json"
state="$lab/v2-state"
bin/syneqis-pilot-check example "${view[@]}" --interface loopback-feed-v2 \
  --valid-from 2000-01-01T00:00:00.000Z > "$plan"
shared=("${scope[@]}" --feed-sha256 "$(feed_hash "$file")" \
  --mapping "$plan" --mapping-sha256 "$(feed_hash "$plan")")
python3 - "$lab" <<'PY'
from pathlib import Path
import secrets
import sys
for role in ("intake", "reviewer"):
    with (Path(sys.argv[1]) / (role + ".token")).open("x") as stream:
        print(secrets.token_hex(32), file=stream)
PY
start_pilot() {
  printf '' > "$lab/ready.json"
  bin/syneqis-pilot-server serve --state "$state" --feed "$file" "${shared[@]}" "$@" \
    --intake-token "$lab/intake.token" --reviewer-token "$lab/reviewer.token" \
    --port 8788 > "$lab/ready.json" &
  pilot_pid=$!
  python3 - "$lab/ready.json" "$(feed_hash "$file")" "$(feed_hash "$plan")" <<'PY'
import json
from pathlib import Path
import sys
import time
for attempt in range(100):
    try:
        marker = json.loads(Path(sys.argv[1]).read_bytes())
    except (FileNotFoundError, json.JSONDecodeError):
        time.sleep(0.1)
        continue
    if marker == dict(port=8788, feed_sha256=sys.argv[2], mapping_sha256=sys.argv[3]):
        break
    raise SystemExit("Unexpected server snapshot")
else:
    raise SystemExit("No startup record")
PY
}
start_pilot
```

Continue with the [recipient client](pilot-client.md) in this shell. Use a dedicated port on a trusted host. The server binds only to `127.0.0.1` and serializes requests. Port zero selects an available port and the startup record reports its number. A successful start writes one JSON line. Startup or audit verification failures exit 20. The initial state directory must be absent. Its parent must exist. The service creates a private directory and exclusively locks it for its lifetime. Reuse the complete directory for retries and appended feeds.

The mapping must explicitly choose `loopback-feed-v2`. The offline mapping stays offline. The server checks the same witnesses, ownership, exclusions, role labels and control targets as the offline comparison. It checks the host UTC clock at startup and on every request. The mapping start is inclusive. Both mapping and evidence expiry are exclusive. A clock earlier than the last retained write stops service. The source owner must stop the service to withdraw the published snapshot. The service reads its feed once at startup and cannot detect withheld changes upstream.

## HTTP contract

Each request requires an exact `Host` of `127.0.0.1:PORT`, a single `Authorization: Bearer TOKEN`, `X-Feed-SHA256` and `X-Mapping-SHA256`. Both pins cover exact UTF-8 file bytes including any trailing newline. A local token file contains 64 lowercase hex characters and an optional newline. It must be an owner-only regular file outside the service state. Supply the characters alone in the header. Keep credentials out of URLs, logs and client databases. The service uses direct HTTP on loopback without TLS. Never expose it through a public proxy.

| Route | Role | Request and result |
| --- | --- | --- |
| `GET /v2/evidence` | Either | Read the complete feed exactly as pinned, at most 4 MiB. |
| `GET /v2/status` | Either | Compare ordered `receipts` digests and sorted current `reviews` digests with durable client history. Check `declaration_count` and `declaration_head` across every snapshot. |
| `PUT /v2/evidence/{event_id}/receipt` | Intake | Submit a `track-a/delivery-return/2` for the exact event, at most 4 KiB. |
| `PUT /v2/reviews/{execution}/{target}` | Reviewer | Submit a `track-a/pilot-return/1` for exactly one decision matching the path, at most 64 KiB. |

The service accepts JSON with unique keys and integer numbers. Send one `Content-Length` and `Content-Type: application/json` for PUT. Omit query strings, `Origin`, `Expect`, transfer and content encodings. Each successful request returns HTTP 200, both snapshot headers and `X-Pilot-Role` set to `intake` or `reviewer`. Verify those fields and all body commitments before recording success. Each PUT returns `record_sha256` over canonical JSON of the accepted request, with sorted keys, ASCII escapes, compact separators and no terminal newline. Every response describing decisions retains `authority_granted=false` and `partner_assessment=NOT_ASSESSED`.

The declaration count starts at zero. The initial head is the canonical digest of `[]`. Each first acceptance of a declaration updates the head to the canonical digest of `[previous_head, record_sha256]` and increments the count. Preserve the order of acceptance. A retry or change of snapshot leaves this history intact. The status array of current reviews is sorted separately.

Process deliveries in event order. A `RECEIVED` decision acknowledges durable import and `REFUSED` permanently declines that event. Either closes the delivery slot. A later correction creates another slot. After all events have receipts, the reviewer may submit `SUPPORTED`, `ADVERSE` or `UNKNOWN` for a currently eligible row. The reviewer field must match the mapped alias. Supply each reviewed event's original `RECEIVED` record in comparison order across all contributing case aliases. Any refusal on a contributing current revision holds that comparison. Pending evidence, missing review, challenge, withdrawal, exclusion or contradictory observations also hold it. A repeated delivery or declaration with identical canonical content returns its original digest. A changed decision conflicts.

| HTTP | Action |
| --- | --- |
| 400, 404, 413, 415 | Check the closed request shape, route, event, content type and size. |
| 401, 403 | Stop. Check role custody, token rotation, host time and validity windows. |
| 409 | Reconcile ordered receipts, previous decisions, current comparison and contributing imports. |
| 412 | Check both independent pins and the active snapshot. |
| 503 | Stop. Verify the retained service directory and role files. Run the offline audit before restarting. |

## Stop, audit and advance

After exercising the recipient, stop both parties. Keep the audit result outside the service directory in a fresh location.

```bash
kill "$pilot_pid"
wait "$pilot_pid" || test "$?" = 143
bin/syneqis-pilot-server audit --state "$state" > "$lab/v2-first-audit.json"
```

The audit reconstructs every feed cut, role change, receipt and declaration in order, verifies their commitments and returns the retained head, position, counts and latest pins. Retain this result, the exact files and the client's independent checkpoint before advancing. Each cut retains its extent and prefix commitment. The database stores the latest complete feed bytes. Keep prior exact source files separately. The latest-cut declaration count describes history even if the window has since expired.

To append a challenge or correction, export the same scoped channel, retain the new independent feed digest, update `file` and rebuild `shared` with that digest and the unchanged mapping pin. Use `start_pilot --previous-head "$head"` where `head` is the last independently retained audit head for this stopped state. Both `serve` and `audit` accept this optional exact checkpoint. A mismatch or missing history stops startup before any state change. Every preceding event and its order must match. A changed file with the same number of events is rejected. Previously accepted receipts survive. Prior declarations remain historical and the reviewer must evaluate the new cut. A changed mapping or channel needs a new, independently reconciled exercise.

Use distinct fresh tokens when rotating. Removing or changing a token file interrupts both roles. Restart with the selected private files. Retired token fingerprints cannot be reused within that state history. Back up the stopped directory with the matched recipient inbox and retain pins independently. A coherent rollback or loss of both sides can escape local checks. Verify the saved audit head and client checkpoint against external custody before restarting. A fresh state path starts a separate history.
