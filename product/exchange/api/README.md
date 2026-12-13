# Connect a SYNEQIS inbox

[HTTP protocol](protocol.md) · [OpenAPI 3.1](openapi.json) · [Reference connector](connector.md) · [Source checks](source.md) · [Scheduled work](scheduling.md) · [Backup and restore](custody.md) · [Governed offline feed v2](governed-feed.md)

The [governed v2 service](pilot-api.md) adds a separate reviewer role, mapped comparisons, ordered receipts, updates and declaration history for a pinned selected Track A channel. See the [v2 client](pilot-client.md) and [v2 OpenAPI contract](pilot-openapi.json). For a disconnected transfer use the scoped file directly.

## HTTP v1

A SYNEQIS backend can pull evidence from Allfather and return delivery receipts using two operations. The backend keeps its own records, control mapping, reviewer workflow and decision authority. Both requests originate at the consumer. The service never needs credentials for the receiving system.

| Direction | Interface | Durable result |
| --- | --- | --- |
| Agent to Allfather | Local Track A capture and verified inbox | Original observations, revisions, reviews and challenges |
| Allfather to consumer | `GET /v1/evidence` | Ordered observations within the authorized source, workspace and audience |
| Consumer to Allfather | `PUT /v1/evidence/{event_id}/receipt` | One stable receipt per connection and event for a durable import or final refusal |

The public development build runs on Linux x86-64 with Python 3.11 or later. It accepts the synthetic Track A profile and binds only to loopback. A receipt can acknowledge incomplete evidence. It never grants authority, assesses a partner control or proves retention. The v1 service has no HTTP administration, execution or review route.

See installed `share/syneqis/exchange-api/pilot.md` for the offline mapping exercise and v1 service monitor.

## Rehearse the full exchange

Run these blocks in order in one Bash shell from the extracted product directory. Check the release digest and installation first. The example computes the manifest digest for a disposable local exercise. In an operator run, supply the independently retained digest.

```sh
set -eu
umask 077
lab=$(mktemp -d)
pin=$(sha256sum install-manifest.json | cut -d' ' -f1)
bin/syneqis-exchange-replay --work "$lab/rehearsal" --manifest-sha256 "$pin"
echo "$lab/rehearsal/exchange.html"
```

Open the printed HTML file locally. Expect five initial events split between two connections and four subsequent events covering correction, review, reliance and challenge. The connector resumes across a server restart. The result should show nine acknowledgements and zero duplicate imports. The rehearsal revokes its credentials.

## Connect your own test consumer

The following example creates a fresh source, retains only the lab A scope for this connection and requires a successful source check within five minutes. Keep token files outside the estate and its backups.

```sh
estate="$lab/estate"
state="$estate/api"
mkdir "$estate"
bin/syneqis-track-a demo --work "$estate/source" > "$lab/source.json"
exchange() {
  local action="$1"
  shift
  bin/syneqis-exchange-api "$action" --state "$state" "$@"
}
exchange init --manifest-sha256 "$pin"
exchange authorize --connection trial --tenant tenant-a --workspace lab-a \
  --audience review-lab --source pilot --ttl 3600 --max-age 300 --token-file "$lab/token"
exchange sync --source pilot --inbox "$estate/source/inbox.sqlite"
exchange serve --port 0 > "$lab/listener.json" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for attempt in {1..100}
do
  if test -s "$lab/listener.json"
  then
    break
  fi
  sleep 0.1
done
port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' "$lab/listener.json")
echo "Consumer endpoint http://127.0.0.1:$port"
```

Use the selected port and private token file with a backend that implements the [protocol](protocol.md), or run the included client. The first run below imports four records across two pages. The second poll reuses the saved checkpoint and imports zero. The fifth case belongs to lab B.

```sh
for poll in 1 2
do
  bin/syneqis-exchange-client --port "$port" --connection trial --token-file "$lab/token" \
    --db "$estate/client.sqlite" --limit 2
done
exchange audit
exchange report --connection trial --out "$lab/trial.html"
echo "$lab/trial.html"
```

The report is a local summary. Retain the source inbox, server state and client checkpoint separately from that view. Stop the demonstration when finished.

```sh
exchange revoke --connection trial
kill "$pid"
wait "$pid" || true
trap - EXIT
```

## Operating a continuing exchange

- Authorize a separate connection for each reader. Supported scopes are `tenant-a`, `lab-a` or `lab-b`, and `review-lab`. Repeat `--source` to name allowed inboxes. Use a unique stable source name for each history. Synchronize every named source after authorization.
- Use `watch --state DIR --source pilot --inbox PATH --cycles 60 --interval 10` with `bin/syneqis-exchange-api` to refresh a source. The default `--max-age 0` disables the age check and can yield an empty feed before first sync. A positive value requires recent checks. Investigate held or changed histories before retrying.
- The server defaults to port 8787 and 600 requests per connection per minute. Allow at least a GET and one PUT. For a sustained import choose a page size below the budget. The [connector](connector.md) records each durable receipt before advancing the page.
- Use `rotate --state DIR --connection trial --token-file NEW --ttl 3600` to issue a fresh credential, including after a revocation. Keep the same connection and client database. Rotation invalidates the old token. Revoke a retired connection. A new scope needs a new connection.
- Use `status` for current counts and `audit` for local consistency. Protect the host, directories and clock. A local chain alone cannot detect rollback of the entire estate. Keep the [recovery digest](custody.md) separately. Reconcile uncertain work before resuming the [worker](scheduling.md).
- The lab uses local HTTP and a private token file. Do not expose this listener externally. A live deployment needs an approved identity and transport boundary, partner-side mapping, retention terms, a real source of observations and independently checked receipt and recovery behavior.
