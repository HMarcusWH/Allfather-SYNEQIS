# Connect a partner inbox

[OpenAPI 3.1 contract](openapi.json) · [Reference connector](connector.md) · [Source verification](source.md)

A partner polls Allfather for evidence and returns a delivery receipt for each event. Both requests originate at the partner. The consumer can use its existing inbox, reviewer workflow and control catalogue. This release serves the synthetic Track A profile over loopback. Connecting a live account requires separately approved identity, transport, disclosure, retention and control mappings.

| Operation | Purpose |
| --- | --- |
| `GET /v1/evidence?limit=20` | Read the first page of observations for this connection. |
| `GET /v1/evidence?limit=20&cursor={next_cursor}` | Resume after the last committed page. |
| `PUT /v1/evidence/{event_id}/receipt` | Record a durable import or a terminal delivery refusal. |

## Connection and scope

The local base URL defaults to `http://127.0.0.1:8787`. Use a direct HTTP client on the same host. Send the exact host and port in `Host`. The service rejects `Origin`, `Expect` and `Transfer-Encoding` headers. A browser frontend should use its own backend connector.

Obtain the connection name and a private token file from the operator. Read the 64 lowercase hexadecimal characters without the final newline and use them in the `Authorization: Bearer <token>` header. Keep the token out of URLs, shell history, diagnostics and the partner database.

The server resolves the allowed audience and workspace from the connection. Require `X-Allfather-Connection` on **both** successful responses and compare it with the configured connection name before trusting the body. Keep checkpoints and event keys separate for each connection. A token rotation for the same connection preserves this identity. A new connection starts with its own empty checkpoint.

## Sync a page

Budget one GET and up to one PUT per event for each page. Choose a page limit at least one below the per-minute request budget. For example, a budget of 10 requests supports a page of nine new events. Leave room for retries and other consumers sharing that connection.

1. Read an ordered page. Omit the cursor on the first request. The allowed limit is 1–100 with a default of 20. Treat each cursor as an opaque value.
2. Validate each item, its event digest and its revision history. Preserve the immutable event under `(connection, event_id)`. A replay of identical evidence reuses the saved record.
3. Commit the import and stable receipt fields locally **before** sending the PUT. If the recipient permanently declines an event, retain the refusal decision first. An interruption or a temporary storage failure should be retried.
4. Check the returned connection, event ID, delivery decision and receipt digest. Save each verified acknowledgement immediately. On replay, reuse it for that exact event so a partial rate limit still allows progress. Advance to `next_cursor` only after handling every event on the page. A failed PUT leaves the previous checkpoint in place.
5. Continue while `has_more` is true. When caught up, retain the cursor even after an empty page. Resume from it when polling again.

A crash after a successful PUT can lose a reply. Repeat the same PUT with the stored fields. Each connection and event accepts one final receipt. An identical retry returns the original result. A changed receipt conflicts. The feed can deliver an event more than once. Count executions from their underlying evidence. Corrections and review events can refer to the same execution.

## Keep the decisions distinct

| Field | What it establishes |
| --- | --- |
| `observed.calls`, `observed.outcome` | The agent's observed behavior. Zero records no calls. A null count means that the observer evidence is unavailable. A refusal during a callback can record one call. |
| `controls` | Separate local tests for effective authority (B006), tool and attempt accounting (D003), and activity history (E015). A correct refusal can pass a test. |
| `intake` | The source marks evidence `PENDING` if any required witness has a gap and `RECEIVED` otherwise. This state says nothing about delivery to the partner. |
| `review`, `reliance` | The source's local states at the time of this event. A challenge can suspend local reliance. |
| `delivery` | The consumer's decision to receive or refuse this event. Either decision can return HTTP 200. |

Every missing role has the same gap code in each control that requires it. A control with gaps has `INCOMPLETE` support and `UNKNOWN` behavior. A control without gaps has `SUFFICIENT` support and can pass or fail. The consumer can receive an incomplete observation and ask its own reviewer to examine the gap. This exchange leaves partner assessment `NOT_ASSESSED`, retention `UNOBSERVED` and execution authority false.

### Corrections and review history

Within one connection, group by `case_id` and keep the latest event ID for each revision. The following example uses letters in place of full event IDs.

| Event | Change | Revision | `supersedes` | Meaning |
| --- | --- | ---: | --- | --- |
| A | DELIVERY | 1 | null | A withheld source review leaves E015 unknown. |
| B | DELIVERY | 2 | A | Corrected disclosure includes that review. The same execution now has sufficient evidence for E015. |
| C | REVIEW | 2 | B | A local reviewer records a decision. |
| D | RELIANCE | 2 | C | A separate local owner records reliance. |
| E | REVIEW | 2 | D | A challenge changes the current state. Earlier observations remain intact. |

A delivery starts a revision with review `OPEN` and reliance `UNDECIDED`. A correction increments the revision by one and points to the latest event of the preceding revision. A review or reliance change points to the prior event of its own revision and preserves the source receipt digest and observed behavior. Require each new review or reliance decision to concern the highest delivered revision. Recognize historical replays by their immutable event IDs. A later delivery supersedes earlier revisions without rewriting the existing observations. A positive reliance decision requires a completed intake, a positive review and three passing controls. A new review requires reassessment and a challenge suspends reliance. A withdrawn owner decision is final for that revision. If a link is missing or conflicts with retained history, pause and reconcile the local checkpoint.

## Receipt and digest rules

Send `application/json` with a byte-accurate `Content-Length` up to 1,024 bytes. Supply a stable recipient record ID of 1–64 ASCII letters, digits, underscores or hyphens. Use `RECEIVED` after a durable import and `REFUSED` for a terminal delivery refusal. Copy `source_receipt_sha256` exactly from the event. It identifies the source verifier receipt and can recur across several events.

The following Python example computes both commitments. Serialize arrays in order, sort object keys recursively and use compact ASCII JSON without a trailing newline. This profile rejects duplicate keys, floating-point values and extra fields. The digest detects changes to the encoded data. It cannot establish who issued the underlying evidence.

```python
import hashlib
import json

def digest(value):
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True,
                         separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()

def prepare_receipt(connection, item, external_id):
    evidence = item["evidence"]
    event_id = digest(evidence)
    if event_id != item["event_id"]:
        raise ValueError("Evidence digest mismatch")
    body = {
        "source_receipt_sha256": evidence["source_receipt_sha256"],
        "external_id": external_id,
        "delivery": "RECEIVED",
    }
    expected_id = digest([connection, event_id, body])
    return f"/v1/evidence/{event_id}/receipt", body, expected_id
```

For a digest-only test, use connection `pilot`, event ID `"1" * 64`, source receipt digest `"2" * 64`, external ID `inbox-42` and delivery `RECEIVED`. The expected `receipt_id` is `501d4100f996ebbed7825241ec45db1a1d551ad3ac8284626952a448753852c2`. These sample identifiers do not refer to an actual event.

## Error handling

| HTTP status | Consumer action |
| --- | --- |
| 400, 413, 415 | Check the cursor, fields, size and JSON encoding before retrying. Never silently reset a rejected cursor. |
| 401 | Stop polling and check the connection credential with the operator. |
| 404 | Check the connection and the event ID. The event is unavailable in this scope. |
| 409 | Compare the stored decision, source digest and external ID. Resolve the discrepancy before resuming. |
| 429, 503 | Honor `Retry-After` in seconds, bound the retry count and retain the prior checkpoint. For `SOURCE_REQUIRES_SYNC`, ask the operator to refresh the source. |
| No reply | Retry from the last durable state using identical receipt fields. |

Keep the last durable cursor on any error. For HTTP 503, distinguish these
bounded service codes before deciding whether another attempt is useful.

| Code | Recovery |
| --- | --- |
| `SOURCE_REQUIRES_SYNC` | Refresh the verified source with the operator's sync or bounded watch command. |
| `RECEIPT_REQUIRES_RECOVERY` | Stop delivery. Audit the exchange and reconcile its receipt history against the retained client cut before replay. |
| `STORE_UNAVAILABLE` | Check local availability, then retry with the same bytes within the operating budget. |
| Any other response | Retain the status only. Never echo the response body into diagnostics. |

The OpenAPI schema checks a single event. For a reviewed observation with
three passing controls, a `RELIANCE` event can use `LOCAL_REVIEW_ONLY`.
Changing only the disposition to `UNDECIDED` is invalid. A `REVIEW` event
with `CHALLENGED` review may use `CHALLENGED` reliance. Changing it to
`LOCAL_REVIEW_ONLY` is invalid. Validate the event digest and prior history
separately, including corrections, previous owner approval and withdrawal.
The contract tests compare both validators over 360 combinations with the
optional Draft 2020-12 validator.

## Operator checks

Run `syneqis-exchange-api audit --state "$STATE" --receipt-alert-seconds 300`
or supply the same threshold to `report`. The example threshold is local to
the invocation. Set the actual limit with the service owners. A delivery
remains outstanding until its first final receipt, including a refusal. Audit
computes the oldest pending age and maximum receipt delay in seconds across
the entire feed. The HTML view checks the same evidence and displays only
the newest 200 rows. A failed check publishes no report.

The grants are the intended connection list for a source. Each sync returns
the processed position, eligible count, new publications and outstanding
eligible events per destination. `CURRENT` means a verified retry,
`EXCLUDED` means no matching scope, and `PAUSED` means a matching destination
is inactive. With no active grants the sync stops. After a rotation, review
or correction, run sync again or keep a bounded watch running. Audit lists
the lagging source positions, including a newly authorized connection.
At 65,536 feed positions stop publication and retain the closed history.
The writer refuses an overflowing transaction in full. There is no automatic
segment rollover or partner-originated evidence write in v1.
