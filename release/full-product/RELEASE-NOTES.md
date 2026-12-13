# SYNEQIS 0.1.0 standalone development release

Use this Linux x86-64 build to trace evidence through a local decision, inspect the resulting records and replay the outcome. The examples run with synthetic data and no connection to earlier Allfather services.

## Recipient integration kit

The development distribution includes a proposed recipient contract for 37 integration points: 37 submissions, 37 readbacks, one resource discovery operation and six operational operations. These are local synthetic resources, not the existing SYNEQIS backend.

Start with `share/syneqis/reference/HANDOVER.md`. It includes the typed Python SDK, separate conformance client, example profile, compatible offline migration, connection setup, readiness and receipt reconciliation. The generated OpenAPI documents, request examples, route matrix and offline catalogue are included. The existing v1 and governed v2 interfaces are separate.

From the verified installation root, run:

```sh
lab=$(mktemp -d)
python3 -IB share/syneqis/reference/rehearse.py --output "$lab/reports"
```

Expect 914 HTTP checks across fresh, restart, challenge and correction phases. A challenge or incomplete correction holds affected observations rather than granting reliance. All results remain synthetic. The recipient owns native mappings, controls, assessment and production operation. The reference uses one selected scope per instance and loopback transport; the agreed native contract, deployment and independent qualification are not established by this exercise.

## Governed pilot API v2

Read `share/syneqis/exchange-api/pilot-api.md` and `pilot-client.md`. The local v2 service consumes a pinned scoped feed with a separate loopback mapping. It records ordered receipts and reviewer declarations, checks both histories through challenges and restarts and never grants partner authority. The installed `pilot-recovery.md` describes the stopped-pair exercise. Keep role files outside either store. Native account identity, the supported partner intake contract and independent acceptance remain open.

For the original service, the command-line client accepts an optional pinned intake decision file. See `share/syneqis/exchange-api/operations.md` to rehearse incident response and restoration with operator-selected limits.

## Partner exchange API v1

Run `bin/syneqis-exchange-replay` following `share/syneqis/exchange-api/README.md`. The local service exposes a connection-scoped evidence feed and idempotent delivery receipts. The example uses two workspaces, a correction, a challenge and a restart. The distribution includes the OpenAPI contract, resumable client, bounded worker, local HTML report and closed-store recovery commands. The listener remains local to the synthetic installation. Partner assessment and live service operation require separate acceptance.

The verifier tests now cover 4,096 records across four bounded packages and refusal above the single-manifest size limit. The RFSA witness can bind six bounded observations to the installation and host for byte-exact review replay. Independent review and qualification remain open.

## Track A development candidate

The offline pilot captures the historical grant, callback, attempt cost, outcome and required review. Run `bin/syneqis-track-a demo --work "$work/track-a"` with an existing private work directory. Open `$work/track-a/review.html`. See `share/syneqis/track-a/README.md` for detached verification, local delivery and corrections.

This candidate also adds multipart checkpoints above 4,096 records, read-only delivery reconciliation, durable acknowledgement identification, a batched forecast reader, versioned BI checks, optional activation evidence and typed research replay. The builder reuses the second clean release after verifying both builds and publishes the extracted-and-checked archive and checksum together.

## Operator changes

- Run `syneqis-track-a run` with a pinned plan of up to 32 jobs. A restart recovers completed observations and marks uncertain ones for reconciliation. Use `claims` to see repeated disclosures and `status --as-of` to inspect a local event position.
- A separate local owner may record reliance after review. Challenges suspend it. Earlier receipts remain readable. The authenticated evidence workbench also distinguishes delivery, review and reliance.
- Use `syneqis-feedback --replay-upgrade --out NEW_DIR` to compare a retained SYNA 9 publication with its SYNA 10 review history.
- Decision replay checks linked 256-entry segments under the original 4,096-entry limit. Marked policy activations can be recovered after rotation. Independently retain the expected digests.
- The research compiler compares retained plans and verifies reuse against uncached replay. Analytical changes cannot activate a policy.

## First run

After verifying and extracting the archive, open `share/syneqis/START-HERE.md`. The briefing example follows one change through approval, a denied request, two audience views and four successive feedback reports. The workbench guide in `share/syneqis/workbench/README.md` also includes a browser exercise with pending decisions.

Keep the archive checksum, `install-manifest.json` and a separately retained `product-build-receipt.json`. The manifest names the Git commit and tree and records the installed files and modes. Store working data outside the installation.

## Included workflows

| Area | What you can check locally |
| --- | --- |
| Evidence | Import, retry, source correction, offline verification, scoped disclosure, recipient review and recovery after interrupted exchange |
| Decisions | Owner-provisioned authority, proposals, council review, exact-action approval, a single local write across retry and independent ledger replay |
| Business intelligence | Company changes, historical relationships, fit, consent-aware drafts, limited and full audience views, outcome corrections and disputes |
| Assurance | Evidence-backed cases, findings, assigned tasks, local assessments, selected mathematical results, bounded experiments and finite model checks |
| Operations | Record checkpoints, upgrade and rollback, configuration history, authority snapshots and evidence custody recovery |

## Operating limits

- Use x86-64 GNU/Linux with glibc 2.39+, `/proc`, Python 3.11+ with SQLite and a local filesystem supporting locking and atomic no-replace publication. The workbench listens on loopback.
- Some operations need a host-issued session and independent input digests. Selected research examples also require the optional v1 schema set.
- The independent effect checker accepts a snapshot up to 128 MiB and a ledger of up to 4,096 entries. Authority recovery covers one scope, up to 1,024 configuration selections and a database up to 256 MiB. New decision writes reserve replay capacity. A refused observation leaves the outcome unverified.

## Separate qualification

The historical private P06 campaign covers 46 schedules and 286 expected facts against its own pinned tree and evaluator inputs. Its disposition is separate from these installed checks. Analytical results retain the assumptions and scope of their inputs.

Partner-native connectors and control interpretations, production activation, independent qualification and deployment correspondence remain open. Partner dispositions and certification require evidence from the responsible owners.
