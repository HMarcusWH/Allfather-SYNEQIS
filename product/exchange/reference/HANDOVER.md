# Build a SYNEQIS recipient against the proposed interface

Start with a disposable rehearsal. Then run the same conformance client against a separately started local implementation. All examples use synthetic records, one IPv4 loopback port and two temporary role tokens. SYNEQIS chooses its own native resources, identity bindings, assessment process and operational controls.

## Run the complete example

Use Linux, Bash and Python 3.11+ with SQLite. The runtime needs only the standard library. From a checkout or extracted development build, run the following commands. Use a working directory outside the installation for results.

```bash
set -eu
ref=product/exchange/reference
if ! test -f "$ref/rehearse.py"; then
  ref=share/syneqis/reference
fi
lab=$(mktemp -d)
python3 -IB "$ref/rehearse.py" --output "$lab/reports"
```

The optional output directory must be new. The rehearsal starts four short-lived services on ephemeral ports with the same journal, checks setup on each start, runs another process as the conformance client and reconciles the full current inventory. It removes the test state and role files. The five retained files contain a summary and four inventories. The journal heads belong to this run and include local admission times.

| Phase | HTTP checks in the conformance client | Expected reconciliation | Held baseline | Held current |
| --- | ---: | --- | ---: | ---: |
| Fresh reviewed feed | 231 | MATCH | 0 of 37 | 0 of 38 |
| Restart on same feed | 227 | MATCH | 0 of 37 | 0 of 38 |
| Challenge | 228 | HELD | 21 of 37 | 22 of 38 |
| Correction with missing evidence | 228 | HELD | 21 of 37 | 22 of 38 |

The 914 checks include discovery, validation, status codes, role separation, receipt identities, selected domain outcomes, retry, historical reads and stale inputs. A second IP-003 record has two versions. The journal retains 39 receipts, including 38 current and one superseded. This accounts for the extra hold. A successful rehearsal requires the challenged and corrected cases to remain held. A successful local run grants no authority and leaves independent qualification open.

## Choose the pieces to take

| Use case | Files and dependencies |
| --- | --- |
| Implement a local recipient in any language | [Resource OpenAPI](generated/SYNEQIS-Reference-OpenAPI.json), [ordered examples](generated/requests.json), [dependencies](generated/routes.csv), [catalogue](generated/SYNEQIS-Endpoint-Catalogue.html) and [behavior rules](README.md) |
| Use a typed Python client | Copy [syneqis_sdk.py](syneqis_sdk.py) and [syneqis_models.py](syneqis_models.py) together beside the importing program |
| Exercise your own implementation | Copy [conformance.py](conformance.py) with the two JSON files under `generated/`, preserving those paths. This client has no server or SDK imports |
| Test setup, migration and operational behavior | Use the full `reference/` directory, [example profile](example-profile.json) and [operations OpenAPI](operations-openapi.json) |

### Implement the resource contract

1. Serve the published document at `GET /reference/v1/openapi.json`. The client compares the canonical document digest and version. OpenAPI 3.1 schemas describe the JSON envelope. Also enforce the time, predicate, scope and cross-record checks in the [catalogue](generated/SYNEQIS-Endpoint-Catalogue.html).
2. Seed your local service with the exact [reviewed example](examples/reviewed.json). Use the 37 requests in their published order. Treat the dependency pins as direct references and require consistency of every common ancestor.
3. Bind each route to the specified role, channel and feed. Require one bearer value, `X-Pilot-Channel` and `X-Feed-SHA256`. Check the expected scope before reading a receipt or accepting an entry. Each sample uses a single process with disposable roles.
4. Commit a new version and its predecessor before returning 201. Return 200 on exact retry or retrieval. A changed entry needs the next version and the preceding receipt. Reject inconsistent history with 409. A restart must preserve all receipts, including historical versions.
5. Return the current stage and holds at read time. Following a source advance, keep affected old reviews historical. The detached delivery return and the optional declared disposition have separate hashes. The [reference guide](README.md#revisions-and-holds) explains when a declaration is eligible. The existing governed exchange separately accounts for each event in order.

The receipt ID is the lowercase SHA-256 of the canonical JSON array `["recipient-reference/1", channel, integration, entry]`. Integration IDs use forms such as `IP-001`. For these fixtures, canonical JSON uses ASCII escapes, sorted object keys, compact separators and integer numeric tokens. Reject duplicate keys. Never include the current time, changing holds or journal head in a receipt ID. The journal head separately identifies the whole history. Preserve its latest observed value outside the state directory to detect a full rollback.

## Connect and run the external suite

For a manual example, start this service from the same shell as the first block. The role file stays inside the private state directory. A new session always gets new values.

```bash
profile=f447ec3ce93aa196302897ecbc11dbc672bb9dccea73347a989b2e15584e6c5e
channel=980517a457fa0e031b69e98f8d355def680b34c7cfc85d461dc3f003b2878b6b
feed=04dce7d5fec515bca21f7f54822b913592475268fa82f594e2e99a4450309bf8
port=8765
printf 'Working directory %s\n' "$lab"
python3 -IB "$ref/reference_service.py" --state "$lab/state" --port "$port" \
  --example reviewed --profile "$ref/example-profile.json" --profile-sha256 "$profile"
```

In a second terminal set `ref`, `lab`, `port`, `channel`, `feed` and `profile` to the same values. Set `roles` to the printed `local_role_file` path. Keep the role file private. For your own local service, provide a mode 0600 JSON object with distinct `intake` and `reviewer` string values, each 64 lowercase hexadecimal digits. Use fresh synthetic tokens only. Never supply production credentials.

```bash
scope=(--port "$port" --channel "$channel" --feed-sha256 "$feed" --role-file "$roles")
config=(--config "$lab/reviewed.json" --role-file "$roles")
python3 -IB "$ref/connection.py" setup "${scope[@]}" --config "$lab/reviewed.json" \
  --profile-sha256 "$profile"
python3 -IB "$ref/conformance.py" "${scope[@]}" --phase fresh > "$lab/fresh.json"
head_pin=$(python3 -IB -c 'import json,sys;print(json.load(sys.stdin)["journal_sha256"])' < "$lab/fresh.json")
python3 -IB "$ref/connection.py" check "${config[@]}" --expect-head "$head_pin"
python3 -IB "$ref/connection.py" reconcile "${config[@]}" --inventory "$lab/fresh.json"
```

A recipient implementing only the 75 resource and discovery operations can run `conformance.py` directly. Setup and reconciliation additionally need the six operational routes below. Run `fresh` on a dedicated empty reviewed journal. If interrupted, keep the partial state for investigation and use a new disposable state for another fresh run.

Stop the service with Ctrl+C. Restart with the same state, profile and `--previous-head "$head_pin"`. Update the role file path and rebuild the shell arrays before each run. Use a new connection file when changing the port, feed or profile. Repeat the external suite using the appropriate known feed digest.

| Phase argument | Service example | Feed SHA-256 | Expected head for the client |
| --- | --- | --- | --- |
| `replay` | reviewed | Same as fresh | Required previous external checkpoint |
| `challenged` | [challenged](examples/challenged.json) | `cbe75355aa26fa49f95fff7dacf0a1eab05fe2faa35d5b72f59f23b93efe874a` | Head after the checked feed advance |
| `corrected` | [corrected](examples/corrected.json) | `47c92a7cbffe4f1630a390e42e73fb0f0340cb8b9b7ff7c360515c250ed2d02a` | Head after the next checked feed advance |

```bash
python3 -IB "$ref/conformance.py" "${scope[@]}" --phase replay --expect-head "$head_pin"
```

Use `--phase challenged` or `--phase corrected` for the later runs. Retain each new checkpoint before the next restart. The runner reads existing records before retrying them and checks historical receipts. It emits JSON and exits nonzero on failure. The phase tests cover the published fixtures. Custom profiles and cases need corresponding independent expectations.

## Use the typed SDK

The example below replays the first reviewed record after the fresh run. It runs in the second terminal with the reviewed service still active. Change the module path to use the two portable files in your own program.

```bash
python3 -IB - "$ref" "$lab/reviewed.json" "$roles" <<'PY'
from pathlib import Path
import json
import sys
ref = Path(sys.argv[1])
sys.path.insert(0, str(ref))
from connection import open_client
from syneqis_models import IP001, IP001Payload, Proposal
from syneqis_sdk import Receipt
client = open_client(Path(sys.argv[2]), Path(sys.argv[3]))
cases = json.loads((ref / "generated/requests.json").read_bytes())
entry: Proposal[IP001Payload] = cases[0]["body"]
saved: Receipt[IP001Payload] = client.submit(IP001, entry)
latest = client.read(IP001, saved.receipt_sha256)
print(saved.status, latest.stage, latest.holds, latest.journal_sha256)
PY
```

With just the two portable files, use the constructor below. Supply the separately verified pins and a mapping of disposable role values. The portable client also accepts a single role. The full setup tool checks both roles and the active mapping.

```python
from syneqis_sdk import Client
client = Client(port=port, channel=channel, feed_sha256=feed, tokens=roles).connect()
```

Pass a typed constant from `IP001` through `IP037` and its matching payload to `submit`. `read` accepts the same constant and a receipt digest. The SDK checks the selected resource, envelope, role availability, receipt digest and authority fields. Domain-specific `details` are JSON objects. Evaluate them separately against your acceptance criteria. On `Unavailable`, preserve the original entry and retry it unchanged after reconnecting. Inspect `Rejected.status` and `Rejected.code` for a refused request. Stop on `Invalid` or `Incompatible`.

## Configure mappings and compatibility

The [example profile](example-profile.json) binds one recipient, workspace, channel, audience, purpose, view, edition and feed version. Use a nonempty subset of B006, D003 and E015. Bind each selected control to the exact predicate and ordered required witnesses in the feed. A stronger witness requirement needs corresponding source evidence. Enable only the requirements, certification aliases and framework mapping you can account for. Keep intake, reviewer, auditor and review targets distinct. All values are fictional aliases. A profile cannot authenticate a human or install arbitrary predicates.

The file SHA-256 covers exact bytes, including whitespace. Obtain it independently and supply it at every startup. The profile version controls mapping history. The feed version describes the evidence. The resource version is currently `1.0.0`, with canonical OpenAPI SHA-256 `2bd7a9c140403c5044315bda6233f853fd9f1d04f0448a529893a4fa15fa241a`. Connection setup checks both OpenAPI documents and offers the installed version with its exact digest. The server selects a mutually supported pair and rejects incompatible offers. A new resource contract requires separately reviewed models, client and fixtures. There is no automatic downgrade.

Setup creates a new connection file only after both roles see a consistent state. It records the loopback port, channel, feed pin, optional profile pin and contract choice. It omits tokens and changing checkpoints. For existing implicit journals, omit the profile options on both service and setup. They use profile version zero.

## Upgrade a stopped journal

Stop writers and preserve the original state and the last independent journal head. Use the same feed for the entire migration. The following example adds one fictional review target to the explicit v1 mapping. Use a new or empty private directory as the destination.

```bash
python3 -IB - "$ref/example-profile.json" "$lab/v2.json" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_bytes())
data["version"] = 2
data["review_targets"].append("second-deputy")
with Path(sys.argv[2]).open("x") as out:
    json.dump(data, out, indent=2)
PY
next_pin=$(sha256sum "$lab/v2.json" | cut -d' ' -f1)
python3 -IB "$ref/reference_service.py" --example reviewed --migrate-from "$lab/state" \
  --state "$lab/upgraded" --previous-head "$head_pin" \
  --old-profile "$ref/example-profile.json" --old-profile-sha256 "$profile" \
  --profile "$lab/v2.json" --profile-sha256 "$next_pin"
```

The offline command verifies a copy, appends a binding event, replays the result and publishes a new journal without starting HTTP. Retain the returned `journal_sha256`. Restart the new directory with that head and the new profile. Create a fresh connection file and rerun `replay` with the new checkpoint. The receipt pins must survive. An inventory with the pre-migration head must report a mismatch. Keep the old directory stopped and intact. To abandon the rehearsal before new writes, reopen the old directory with its own profile and checkpoint. After new writes, reconcile the two histories before choosing a continuation.

For implicit state, omit both old-profile arguments and adopt explicit version 1. All prior records, including superseded versions, must fit the mapping. Later versions advance exactly one step and can add review targets or enable additional known controls. Removals, remapping, feed changes and skipped versions require a separately planned transition. The example computes a digest locally for reproducibility. Review real changes and obtain expected digests independently.

## Operate and troubleshoot

All routes below start with `/integration/v1`. Only health and discovery are public. Other routes use the same role, channel and feed headers as resource requests. The operations are read-only. POST requests use a fixed Content-Length and UTF-8 JSON.

| Method and path | What to check |
| --- | --- |
| GET `/health` | The HTTP process answers with UP. This says nothing about evidence or storage |
| GET `/openapi.json` | Verify the [operational document](operations-openapi.json) |
| POST `/negotiate` | Offer up to eight distinct versions with exact contract digests and a profile pin or null. A mismatch returns 409 |
| GET `/ready` | Check journal continuity, clock, capacity and feed expiry. Unavailability returns 503 |
| GET `/diagnostics` | Count current, held and superseded receipts for the caller's role. The journal head and free slots cover both roles |
| POST `/reconcile` | Compare the expected global head and complete current inventory for one role. The request limit is 512 KiB. Other POSTs use 16 KiB |

`connection.py reconcile` accepts a retained PASS report or an inventory with exactly `journal_sha256` and `current`. The latter is a list of objects containing `integration` and `receipt_sha256`. Include both roles and only current records. The CLI splits requests by role and verifies the returned differences against diagnostic digests. An empty inventory matches only a journal with no current receipts and the exact expected head. A match concerns the supplied checkpoint and inventory. Inspect historical versions using readback as well.

| Result or symptom | Next action |
| --- | --- |
| READY | Check diagnostics and compare receipts separately. Readiness alone says nothing about unresolved holds |
| MATCH | The supplied head and current receipts agree with no current holds |
| HELD | The inventory agrees but one or more receipts are held. Read each listed receipt and review its reasons |
| MISMATCH | Preserve both snapshots. Investigate the changed head and any missing or unexpected receipts before resuming |
| REFUSED, 401 or 403 | Check the private role file, selected session, channel and role. A restart rotates both tokens |
| 409 or 422 | Check contract, mapping, source pin, predecessor, dependency versions and required payload fields |
| 503 or interrupted request | Stop new submissions. Check storage, expiry, capacity, competing writers, time and last retained head. Read the receipt before retrying |

Only READY and MATCH exit zero in the connection CLI. A local journal holds up to 4,096 entries including feed and profile snapshots. Reserve enough space for new versions. A stopped service, external writer, clock regression or changed checkpoint needs investigation. Avoid resuming from a copied database without an independent head.

## Handover acceptance

- **Allfather** supplies the pinned proposal, synthetic fixtures, client, profile, recovery examples and reproducible test commands. In a checkout run `python3 -B -m unittest discover -s tests -p 'test_handover_*.py'` and the [reference tests](README.md#reproduce-the-checks). Compare `python3 -IB "$ref/generate_models.py"` and `python3 -IB "$ref/integration_ops.py"` output with the shipped models and operations document.
- **SYNEQIS engineering** maps each proposed resource to a native operation or explicit alternative, supplies the local adapter, confirms supported directions and runs the external client against its own implementation. Record the build revision, agreed pins, reports, rejected cases and deviations. The recipient proposal has no live submission or production callback.
- **SYNEQIS control and identity owners** approve control definitions, evidence requirements, disclosure and access rules. They implement authenticated identity and own all assessment decisions. A receipt is a record of delivery or observation.
- **Operations and independent reviewers** exercise interruption, recovery, retention and disposal under agreed service objectives. Reconcile the separate qualification campaign and formal assurance evidence against the chosen release before operational acceptance. The 914 HTTP checks cannot substitute for the 46 schedules and 286 expected facts.
