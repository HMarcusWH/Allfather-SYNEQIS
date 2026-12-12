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
| 10 | HTTP 429 or 503 | Honor the delay in `retry_after` seconds, or use a bounded backoff if absent. Check the source sync status for repeated 503 responses. |
| 20 | Local, transport, permission, contract or HTTP failure | Check the connection, state and retained source. Retry uncertain replies with the same database. Investigate conflicts before any reset. |

## Restore receipts after a server rollback

A restored service can retain its evidence while losing receipts that the consumer already confirmed. Normal polling starts from the consumer's current cursor and can return an empty page in this situation. Restore and verify the source and feed first. Rotate the token for the same connection, stop ordinary polling and run a recovery pass against the existing consumer database.

```sh
"$install/bin/syneqis-exchange-client" --port 8787 --connection "$CONNECTION" \
  --token-file "$TOKEN_FILE" --db "$consumer/client.sqlite" \
  --replay-receipts --limit 20 --max-pages 64
```

The pass freezes the last locally confirmed event at startup. For each page the client checks the restored connection, event order, exact evidence, original receipt digest and previously verified acknowledgement before sending any PUT for that page. It reasserts the original receipt and checks the returned acknowledgement. A fork, changed receipt or missing source event stops the pass. Recover the matching source before retrying. No new import occurs. The original inbox, acknowledgements and poll cursor stay unchanged.

The result reports `replayed`, `pages` and `has_more`. Repeat with the same arguments when `has_more` is true or after resolving a temporary failure. The separate `receipt_replay` table tracks confirmed requests within each page and the completed page cursor. A lost reply can safely repeat the same PUT. A completed pass clears its recovery position. Add `--restart-replay` to `--replay-receipts` to start over if the service rolls back again before completion.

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

Each page passes structural checks and digest verification. A database transaction checks ancestry across pages and commits the entire import before any receipt leaves the process. A failed PUT leaves the original event ID available for exact retry. Each verified response is saved individually, so a rate-limited poll can resume past previously confirmed events. The cursor moves only after all responses for a page are confirmed. Keep one poller per connection. A stale concurrent writer stops when the saved cursor has changed.

Use a separate database for each independently administered server. Connection names must keep their scope for the lifetime of that database. A new customer or independently initialized server needs a separate history. Back up the entire closed database. Its local acknowledgement and cursor history cannot reconstruct a lost source.
