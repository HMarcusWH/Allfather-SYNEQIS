# Reference partner connector

[HTTP protocol](protocol.md) · [OpenAPI contract](openapi.json)

The reference connector pulls synthetic evidence into a private SQLite inbox and acknowledges durable imports. Use Python 3.11 or newer. The client talks directly to a server on `127.0.0.1` and follows no redirects. A delivery receipt records the import only. The partner retains control of its assessment.

## Run a bounded synchronization

Start the local exchange and authorize a connection. Set `TOKEN_FILE` to the private file issued by the server, `CONNECTION` to the matching connection name and `install` to the extracted product directory. The bearer file contains 64 lowercase hexadecimal characters with an optional final newline. Use a separate owner-only directory for the consumer database.

```sh
consumer=$(mktemp -d)
"$install/bin/syneqis-exchange-client" --port 8787 --connection "$CONNECTION" \
  --token-file "$TOKEN_FILE" --db "$consumer/client.sqlite" --limit 20 --max-pages 64
```

Repeat the client command with the **same database** to resume. After rotation, update the token file path and retain the same connection name and database. Tokens are read at request time and kept out of the database, URLs and command output.

The client defaults to 20 items per page and 64 pages per invocation. Supported limits are 1–100 items and 1–256 pages. Budget one GET plus one PUT per new event. For one full page in a fresh minute, keep the page size at or below the service request budget minus one. The client needs at least two requests per minute to deliver a new receipt. The result gives the number of items processed, new rows imported, pages fetched and whether more pages were advertised. A replay may process existing rows. Empty polls import zero rows.

| Exit | Meaning | Next step |
| --- | --- | --- |
| 0 | All fetched pages committed | Poll again immediately when `has_more` is true, or wait until the next polling interval. |
| 10 | HTTP 429, HTTP 503 or an interrupted initial import | For `IMPORT_REQUIRES_SYNC`, resume normal polling. Otherwise, honor the delay in `retry_after` seconds, or use a bounded backoff if absent. Check the source sync status for repeated 503 responses. |
| 20 | Local, transport, permission, contract or HTTP failure | Check the connection, state and retained source. Retry uncertain replies with the same database. Investigate conflicts before any reset. |

For 503 responses the client exposes only the following codes from a bounded JSON object. Other responses carry only status and a validated retry delay. Retain the same database throughout recovery.

| Code | Operator action |
| --- | --- |
| `SOURCE_REQUIRES_SYNC` | Ask the producer to recheck and synchronize the source before polling again. |
| `RECEIPT_REQUIRES_RECOVERY` | Stop receipt submission. Reconcile the service receipt ledger with its audit history and recover the matching copy before replay. |
| `STORE_UNAVAILABLE` | Retry within the agreed budget and inspect service storage if the error persists. |

## Inspect and preserve the consumer checkpoint

Stop the poller. Inspect the closed inbox without a token or network call.

```sh
"$install/bin/syneqis-exchange-client" --inspect --db "$consumer/client.sqlite" --connection "$CONNECTION"
```

The output counts imported events, confirmed replies, events covered by the poll cursor (`consumed`) and missing replies (`pending`). It also reports any open replay and a checkpoint digest. Preserve this digest under independent custody alongside the closed backup. The Python equivalents are `connector.inspect_history(database, connection)` and `connector.verify_history(db, connection)`. The latter reads a SQLite transaction opened by the caller.

The v2 consumer recomputes two ordered SHA-256 chains before each poll and receipt recovery pass. One covers the immutable event and original receipt fields. The other covers its contiguous prefix of verified acknowledgements. A separate digest binds the counts and both heads to the connection, saved poll cursor and any unfinished page endpoint. Local digests detect missing or altered rows. An independently retained digest is needed to detect replacement of the whole database with an older valid copy.

| Condition | Required response |
| --- | --- |
| `IMPORT_REQUIRES_SYNC` | The import is intact but no PUT reply was confirmed. Resume ordinary polling to retry the original receipt. |
| `SOURCE_BEHIND_INBOX` or `SOURCE_HISTORY_MISMATCH` | The server has lost or changed part of an imported page. Recover the exact feed before continuing. The error counts the positions awaiting cursor advancement. |
| `UNKNOWN_CONNECTION` | Recheck the selected database and connection name. |
| `CHECKPOINT_CHANGED` or `REPLAY_INCOMPLETE` | Stop competing writers. Finish outstanding receipt replay before polling. |
| `CHECKPOINT_MISMATCH` | Reconcile against a retained closed copy and independently held digest. Preserve the damaged database for investigation. |
| `UNSEALED_INBOX` | Keep the earlier consumer database offline. It lacks the original counts and ordered commitments. Follow the upgrade procedure below. |

### Upgrading an earlier receive-only inbox

Preserve the original closed database, sidecars and independent service history. Compare every saved event and acknowledgement with the verified original feed, including any partial last page. Resolve omissions with the recipient before upgrading. Only after reconciliation, use a **new** private database and poll the same connection from its beginning with the default receive-only policy. Earlier clients used the event ID as the receipt ID supplied by the recipient, so confirmed PUTs repeat their exact bodies. Check the old ordered events and confirmed replies against the reconstructed rows, compare the new checkpoint and service counts, then retain both copies separately. Never reset a cursor or initialize a new database to bypass an unknown gap.

## Restore receipts after a server rollback

A restored service can retain its evidence while losing receipts that the consumer already confirmed. Normal polling starts from the consumer's current cursor and can return an empty page in this situation. Restore and verify the source and feed first. Rotate the token for the same connection, stop ordinary polling and run a recovery pass against the existing consumer database.

```sh
"$install/bin/syneqis-exchange-client" --port 8787 --connection "$CONNECTION" \
  --token-file "$TOKEN_FILE" --db "$consumer/client.sqlite" \
  --replay-receipts --limit 20 --max-pages 64
```

The pass freezes the last locally confirmed event at startup. For each page the client checks the restored connection, event order, exact evidence, original receipt digest and previously verified acknowledgement before sending any PUT for that page. It reasserts the original receipt and checks the returned acknowledgement. A fork, changed receipt or missing source event stops the pass. Recover the matching source before retrying. No new import occurs. The original inbox, acknowledgements and poll cursor stay unchanged.

The result reports `replayed`, `pages` and `has_more`. An interrupted ordinary poll also reports `resume_poll` and the number of pending replies. Resume ordinary polling after replay finishes to check the remaining imported prefix. Repeat with the same arguments when `has_more` is true or after resolving a temporary failure. The separate `receipt_replay` table tracks confirmed requests within each page and the completed page cursor. A lost reply can safely repeat the same PUT. A completed pass clears its recovery position. Add `--restart-replay` to `--replay-receipts` to start over if the service rolls back again before completion.

Check the server's receipt counts after the pass. Resume ordinary polling to confirm any previously interrupted imports and fetch new events. The SDK equivalent is `connector.replay_receipts(transport, database, connection, limit=20, max_pages=64, restart=False)`.

## Read the local inbox

Use a private working directory and keep the database and SQLite sidecars in the same custody. The reference schema stores an immutable `evidence` JSON blob for each `(connection, event_id)`. The `seq` column records local import order. The `ack` column contains the exact verified acknowledgement or null for an interrupted import. The `progress` table stores a cursor per connection. Never advance it manually.

The following read-only query prints aggregate counts. An application can decode the evidence bytes in sequence to build its own views. Group one connection's history by `case_id` and revision. For current state use the highest delivered revision and the latest event of that revision.

```sh
python3 - "$consumer/client.sqlite" "$CONNECTION" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3, sys

uri = Path(sys.argv[1]).resolve(strict=True).as_uri() + "?mode=ro"
with closing(sqlite3.connect(uri, uri=True)) as db:
    count, confirmed = db.execute(
        "SELECT count(*), count(ack) FROM inbox WHERE connection=?", (sys.argv[2],)
    ).fetchone()
    print({"imported": count, "confirmed": confirmed, "pending": count - confirmed})
PY
```

## Embed the Python client

In a source checkout, add `product/exchange/api` to the application's module path. Call `connector.sync(connector.Loopback(token_file, port), database, connection, limit=20, max_pages=64)`. An adapter can instead implement `request(method, route, payload=None)` returning the authenticated connection name and decoded JSON on success. Use `contract.decode` on response bytes to reject duplicate object keys. Keep the transport bound to the approved service and propagate failures without logging credentials or payloads. External transport and real customer identity require separate integration approval.

Each page passes structural checks and digest verification. A database transaction checks ancestry across pages and commits the entire import before any receipt leaves the process. A failed PUT leaves the original event ID available for exact retry. Each verified response is saved individually, so a rate-limited poll can resume past previously confirmed events. The cursor moves only after all responses for a page are confirmed. An interrupted page must match the ordered inbox at the saved cursor. If the retry uses smaller pages, each verified subpage can commit its own cursor. New events wait until the entire retained prefix has been checked. Keep one writer per database. A concurrent commit stops the current pass.

Use a separate database for each independently administered server. Connection names must keep their scope for the lifetime of that database. A new customer or independently initialized server needs a separate history. Back up the entire closed database. Its local acknowledgement and cursor history cannot reconstruct a lost source.

## Record a terminal delivery refusal

The command-line default receives each event using its event ID. A Python adapter may instead pass a local decision function. The example takes a recipient-maintained list of declined event IDs.

```python
def decide(connection, item):
    event = item["event_id"]
    delivery = "REFUSED" if (connection, event) in declined else "RECEIVED"
    return delivery, event

connector.sync(transport, database, connection, decide=decide)
```

Keep the decision function deterministic and free of external side effects. It runs inside the import transaction and can run again if that transaction rolls back. The client validates and commits the selected delivery, external ID and source digest with the event before sending any receipt. A refusal retains the evidence for local history and reconciliation. Apply an approved retention policy before using this design outside the synthetic pilot. Retries and recovery reuse the saved bytes even if the local decision function changes. A changed disposition sent directly to the service conflicts. Both receipts leave assessment and authority unchanged.

### Use explicit delivery decisions on the command line

To make a terminal refusal, supply `--decisions FILE --decisions-sha256 SHA256` on a normal poll. The digest covers the exact UTF-8 bytes, including any newline. The JSON object has three fields. Set `schema` to `exchange/import-decisions/1`, `connection` to the exact connection name and `decisions` to an object mapping event IDs to `RECEIVED` or `REFUSED`. Obtain the IDs from the scoped feed. The file may be up to 1 MiB.

Include every new event on each requested page. If a decision is missing, that page rolls back before sending a receipt and reports `DECISION_REQUIRED`. Earlier pages remain committed. Supply the updated file and its independent digest on the next poll. Omitting both options selects the receive-all default for **new imports**. Existing imports always reuse their committed decisions. Inspection and receipt recovery reject a decision file.
