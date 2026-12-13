# SYNEQIS recipient reference API

This is a proposed local interface for the 37 integration points in the SYNEQIS remaining-work audit. It gives each point a typed observation, application rules, a version history, a receipt and a readback. The register identifies business functions. It does not establish a vendor API inventory. The path names, fields, roles, formulas and decisions here are design proposals.

The reference works with fictional records only. It does not connect to SYNEQIS, create tasks, send notices, contact suppliers, approve controls or grant access. The only HTTP traffic in the bundled exercise stays on 127.0.0.1. No production credentials or tenant data are needed.

## Developer handover

Follow the [developer guide](HANDOVER.md) to run the full rehearsal, copy the portable SDK or test a separate local implementation. The [operations contract](operations-openapi.json) adds six operations under `/integration/v1` for discovery, health, negotiation, readiness, diagnostics and reconciliation. These operations share the existing local roles and leave the 75 resource and discovery operations unchanged. Use [the sample mapping](example-profile.json) to enable strict profile checks. Existing exercises without a mapping keep their implicit defaults.

## Run the exercise

Use Python 3.11 or newer on Linux. The service, demo and tests use the standard library including SQLite. Start in the repository root or the extracted product root. These examples use Bash.

```sh
set -eu
if test -f product/exchange/reference/demo.py; then
  ref=product/exchange/reference
  reader=product/exchange/api/governed_feed.py
else
  ref=share/syneqis/reference
  reader=bin/syneqis-governed-feed
fi
lab=$(mktemp -d)
python3 -IB "$ref/demo.py"
python3 -IB "$ref/check_allfather.py" "$reader"
```

The demo starts a temporary server and exercises every route in dependency order. It checks a new submission, an exact retry, readback, two wrong-role requests and an empty payload for each resource. It then opens the same journal three times, reading back every receipt on each restart. With the bundled samples, the challenge holds 21 observations including the original evidence. The other 16 remain available. The corrected source lacks a required observation, so its intake is pending and the fictional recipient refuses delivery. No earlier assessment carries forward.

Open the [offline catalogue](generated/SYNEQIS-Endpoint-Catalogue.html) locally to search the 37 resources, follow dependencies and inspect fictional requests and results. The [OpenAPI proposal](generated/SYNEQIS-Reference-OpenAPI.json) describes 37 POST operations, 37 GET operations and one discovery operation. The response envelope is typed. The details object varies by domain. The [matrix](generated/routes.csv) lists dependencies and the [requests](generated/requests.json) follow submission order for the reviewed sample.

## Start a persistent local exercise

```sh
python3 -IB "$ref/reference_service.py" --state "$lab/state" --example reviewed
```

The default service listens only on port 8765 at 127.0.0.1. Use a private new exercise directory. The service prints the source pin, channel, startup journal digest and temporary role file path. Keep that file local. It contains disposable intake and reviewer tokens generated at startup. One operator controls both roles in this exercise. Stop with Ctrl+C. Restarting generates new tokens. Use only synthetic aliases. The role tokens show local possession and cannot establish a human identity.

For a client exercise, use a second terminal in the same directory. Set `ref` as above and `state` to the absolute directory containing the temporary role file from the running server. The client only contacts the local exercise. A second run checks idempotency.

```sh
python3 -IB "$ref/submit_examples.py" --state "$state"
```

**Discovery** uses GET `/reference/v1/openapi.json` with no authorization. Other requests must include `Authorization: Bearer <temporary role token>`, `X-Pilot-Channel` and `X-Feed-SHA256`. Use a direct HTTP client with the exact loopback Host header including port. Requests carrying Origin are refused. For POST, send UTF-8 JSON with Content-Type application/json and a fixed Content-Length of at most 16 KiB. The server rejects duplicate keys and floating point tokens. Use the role specified in the catalogue for both operations on a resource.

| Result | Meaning |
| --- | --- |
| 201 | The journal committed the observation. Check stage and holds before using it. |
| 200 | A read or exact retry returns the current evaluation of the same receipt. |
| 400, 413, 415, 422 | Check framing, size, media type, required fields and cross-record facts. |
| 401, 403 | Check the disposable token, route role and channel. |
| 404 | The path or the resource-specific receipt is unknown. |
| 409 | The feed pin, predecessor or dependency conflicts with recorded history. |
| 503 | Stop and inspect the local journal, writer or exercise clock. |

## Revisions and holds

- Start at version 1 with previous_sha256 set to null. To correct a record, keep its record_id, increment the version once and supply the immediately preceding receipt_sha256. A changed body with the same version conflicts. Each delivery decision stays fixed for its exact event. Record the latest delivery for every alias of an execution before reviewing it. A refusal holds that entire execution until the affected case has a new source revision and a new receipt. Another review of the same revision cannot clear a refusal.
- Supply the exact direct prerequisites named in the catalogue. The service checks every shared ancestor for agreement. A correction makes prior versions historical. Records that rely on those versions become held. Re-submit affected records as new versions in dependency order. The service never silently transfers a review.
- A receipt identifies a local observation. Its hash covers the schema identifier, channel, integration ID and canonical entry. The journal head also covers sequence, prior head, admission time, feed digest and the hash of each input. A read recomputes current holds, which can change after admission. RECORDED means that no local check currently holds this example. HELD preserves the observation for inspection. Both states carry authority_granted=false and partner_assessment=NOT_ASSESSED.
- IP-001 takes an explicit RECEIVED or REFUSED for the current event and returns a separate track-a/delivery-return/2 record. IP-002 may return a track-a/declared-disposition/2 record for an eligible current review. These detached records use their own digests, distinct from the journal receipt. The declarations are examples, never a partner assessment. This adapter covers the current event of each case. Allfather's ordered receipt protocol for every event remains a separate service.
- Restart with the same state and `--example challenged`, then `--example corrected`, to advance the source. The new feed must extend the exact prior history. The service conservatively holds all observations using an earlier feed pin, including unaffected cases on that feed. The other resources can remain available. Use the [offline migration procedure](HANDOVER.md#upgrade-a-stopped-journal) for an additive profile change. A changed scope needs separate exercise state.
- To use your own fictional track-a/governed-feed/2 file, replace the example option with `--feed FILE --feed-sha256 PIN --recipient ALIAS --workspace lab-a`. Obtain the expected pin independently. Use reviewed examples only with the matching fixture. The bundled generator pins the three example files in reference_contract.py.
- For a restart check, retain the latest journal_sha256 separately, then pass it to `--previous-head`. The service verifies the existing journal before accepting a source advance. A complete database rollback can escape detection without an independent checkpoint. Hashes are consistency checks. They do not prove authorship. The process compares time against earlier requests in memory and the last stored event on restart.

## Reproduce the checks

The compatibility script uses the existing Allfather reader for three snapshots. It reconciles the local returns and verifies that the old declaration becomes historical. The reader reports PINNED_ONLY and reviewer_authenticated=false. The optional schema check needs the Python jsonschema package with Draft 2020-12 support. Cross-record, count and time rules run in the service.

```sh
python3 -B "$ref/verify_contract.py"
python3 -IB "$ref/catalogue.py" "$lab/generated"
diff -ru "$ref/generated" "$lab/generated"
```

In a source checkout, run the public reference tests and regenerate the tracked examples after contract changes. Both the catalogue and schema come from the same definitions as the server.

```sh
python3 -B -m unittest discover -s tests -p 'test_reference_*.py' -v
python3 -IB product/exchange/reference/catalogue.py product/exchange/reference/generated
```

## Before a partner pilot

1. Agree on the supported transport, resource names, owner, intake and acknowledgement examples. Confirm whether each proposed reference maps to an API, export, SDK call or manual decision.
2. Replace fictional control bindings, identity aliases and assumed windows with the approved catalogue, role mapping, reviewer process and workspace rules. Obtain representative examples covering refusal and supersession.
3. Confirm the processing and retention terms for every disclosed field. Only the selected governed feed is checked against source bytes. Other hashes, aggregate counts, ownership, risk scores and delivery outcomes are supplied assertions. The fixed integer risk grid and all date conventions are local examples.
4. Exercise the agreed contract in a partner test environment. Test interruption, custody, retention, disposal and recovery under the operating procedures. Reconcile the frozen independent qualification campaign and formal review on the selected release.

This is a single-process local prototype. It has a 4,096-entry journal limit including profile and feed snapshots, a single scope, a single local reviewer alias, no production identity provider, no external monitoring and no deletion schedule. Its synthetic exercises provide engineering evidence only. It has not received partner or independent acceptance.
