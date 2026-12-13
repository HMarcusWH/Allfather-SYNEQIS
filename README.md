# Allfather-SYNEQIS

SYNEQIS 0.1.0 is a standalone Linux development build for tracing a decision from its evidence to its outcome. It combines the Allfather decision engine, business intelligence workflows, a local browser workbench and independent checks. The examples use synthetic records and local SQLite stores. They run without the earlier Allfather services or a partner connection.

**[Install the build](docs/product-install.md)** · [Run the first case](docs/installed-development-build.md#follow-a-briefing-from-capture-to-feedback) · [Find a command or guide](docs/README.md) · [Release notes](release/full-product/RELEASE-NOTES.md)

## Plug in a SYNEQIS backend

[Run the local exchange](product/exchange/api/README.md) · [Read the HTTP contract](product/exchange/api/protocol.md) · [OpenAPI 3.1](product/exchange/api/openapi.json)

A consumer pulls authorized observations with `GET /v1/evidence` and confirms each import or refusal with `PUT /v1/evidence/{event_id}/receipt`. The reference client retains its inbox and resumes after interruption. The development service runs on loopback with synthetic Track A data. SYNEQIS retains its own review and assessment decisions.

For a reviewed Track A case, use the [governed v2 service](product/exchange/api/pilot-api.md), [v2 OpenAPI contract](product/exchange/api/pilot-openapi.json) and [recipient client](product/exchange/api/pilot-client.md). The client checks the complete history of receipt and reviewer returns on each sync. A challenge or correction requires a fresh comparison. Operate both sides on a trusted local host with synthetic data. The [operational exercise](product/exchange/pilot/operations.md) checks the v1 response process. The [private campaign verifier](qualification/campaign/README.md) checks independently supplied evidence at one selected release.

Explore the [proposed recipient API](product/exchange/reference/README.md) for 37 integration points. Each local resource accepts a synthetic observation and returns its current review state. The [offline catalogue](product/exchange/reference/generated/SYNEQIS-Endpoint-Catalogue.html) and [OpenAPI document](product/exchange/reference/generated/SYNEQIS-Reference-OpenAPI.json) describe our proposal. Native SYNEQIS interfaces and decisions require partner confirmation.

Start the [developer handover](product/exchange/reference/HANDOVER.md) with `python3 -IB product/exchange/reference/rehearse.py`. It runs a typed client setup, independent HTTP client checks, receipt reconciliation and three restarts against a disposable synthetic service. The guide explains how to replace the service with your own loopback implementation.

## Trace an agent execution

From the extracted installation run the [Track A pilot](product/exchange/native_evidence/README.md).

```sh
pilot=$(mktemp -d)/pilot
bin/syneqis-track-a demo --work "$pilot"
echo "$pilot/review.html"
```

Open the printed path in a browser. The offline review links a scoped request, grant history, actual callback count and terminal result to three separate local control tests. It includes pre-dispatch and in-flight revocation, retries and missing evidence. The [public replay](qualification/core/README.md) checks the installed program and independently replays the resulting receipts.

| Control in this pilot | Evidence to inspect |
| --- | --- |
| B006 | Whether authority and the observed call count agree |
| D003 | Which exact operation and reservation consumed the attempt |
| E015 | Whether the history, observed outcome and source review are complete |

For a repeatable exercise, [run a pinned batch](product/exchange/native_evidence/README.md#run-a-pinned-batch-and-resume-after-interruption), then [compare historical and current reliance](product/exchange/native_evidence/README.md#inspect-review-and-reliance-at-a-prior-position). A lost response can be reconciled without issuing the original request again. The [integration guide](docs/track-a-integration.md) identifies which decisions belong to SYNEQIS and the independent reviewer.

## Follow one decision

A competitor changes its offering from “Standard plan” to “Pilot plan”. SYNEQIS keeps both observations, builds a briefing and submits the exact bytes for review. The demo records one approved local write and one denied request. It then tracks what each audience received and how later feedback changed the assessment.

From the extracted `syneqis-product/` directory, run this self-contained example.

```sh
work=$(mktemp -d)
bin/syneqis-feedback --out "$work/feedback" > "$work/result.json"
python3 -m json.tool "$work/result.json"
```

The summary reports four feedback records. The last report has one disputed outcome and one unobserved outcome. To see which action actually ran, compare `written-effect.json` and `denied-effect.json` in `$work/feedback`. The [walkthrough](docs/installed-development-build.md#follow-a-briefing-from-capture-to-feedback) connects those files to the source revisions and each report.

## Choose a workflow

| Goal | Where to start |
| --- | --- |
| Inspect the exact evidence or decide a pending request in a browser | [Local workbench](apps/workbench/README.md) |
| Verify a mathematical result and follow its approval through a retry | [Council example](docs/installed-development-build.md#bring-a-mathematical-receipt-to-council) and [independent effect check](docs/installed-development-build.md#observe-an-approved-local-write) |
| Trace disclosure, acknowledgement, review and withdrawal | [Audience release](modules/release/README.md) and [evidence governance](product/evidence_governance/README.md) |
| Check the installation, upgrade records or recover a store | [Operations and recovery](ops/product/README.md) |
| Understand what ships and which decisions still require independent evidence | [Product roadmap](docs/product-roadmap.md) and [claim limits](docs/claim-ceilings.md) |

## Build from source

Use a full Git checkout on x86-64 GNU/Linux with Python 3.11+, a C linker and the pinned Rust/Cargo 1.85.1 toolchain. Install the toolchain and GNU target before going offline. Run these checks at the repository root.

```sh
python3 -B tools/check_public_bootstrap.py --workspace
cargo +1.85.1 build --workspace --release --frozen --offline --target x86_64-unknown-linux-gnu
cargo +1.85.1 test --workspace --frozen --offline --target x86_64-unknown-linux-gnu
```

Cargo builds the native components. To include the Python commands, examples and guides, [build the complete distribution](release/full-product/README.md). Development changes go through pull requests to protected `develop`. Release promotion goes from `develop` to `main`. See [contributor instructions](AGENTS.md) and the [workspace manifest](build/product-workspace-v1.json).

## Scope and source use

The local release does not authorize live operations, external delivery or partner writes. Independent qualification and partner-native acceptance remain open. The [original D0 freeze](docs/build-freeze.md) and [packet index](build/packet-index.json) describe the historical engineering assignments.

This repository is public for development and CI. The original product code has no public license grant. Upstream material retains its stated terms in the [third-party notices](THIRD_PARTY_NOTICES.md). Keep supplier archives, partner records, credentials, private evaluations and coordinator ledgers outside this repository.
