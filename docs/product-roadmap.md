# SYNEQIS product roadmap

[Documentation](README.md) · [Implementation order](build-order.md) · [Release notes](../release/full-product/RELEASE-NOTES.md)

The 0.1.0 standalone development build runs local decisions, evidence exchange, business intelligence and selected mathematical checks from a single installation. The [first case](installed-development-build.md#follow-a-briefing-from-capture-to-feedback) follows a corrected observation through publication and feedback. The release uses synthetic examples and owner-provisioned local state.

The implementation plan lists **52 work packages in 16 waves**. Some packages describe qualification or future partner integration. The product manifest lists **25 Rust workspace members** plus the other files shipped in the distribution. These counts answer different questions. The [guide index](README.md) maps installed commands to their documentation.

## How a decision reaches the ledger

| Stage | What the local implementation records | What can stop progression |
| --- | --- | --- |
| Identify and store (CORE, N01–N02) | The [wire format](../crates/wire/), [typed identity](../modules/kernel/) and [record store](../modules/storage/) preserve a six-field native reference, exact payload bytes and import order. | The same identity arrives with different bytes. |
| Authorize and propose (N03–N04) | [Current authority](../modules/authority/identity/README.md) checks the session, scope and agent contract. The [proposal](../modules/decision/proposals/README.md) fixes the mission, body and ordered evidence citations. | Expired session, wrong workspace, missing evidence or a restricted revision. |
| Review and arbitrate (N05) | Independent critics contribute assessments. The [arbiter](../modules/decision/adjudication/README.md) records a verdict against the frozen council result and applicable policy. | A block or hold prevents the proposal from reaching approval. |
| Decide and consume (N06–N07) | A separate human decides the [exact action](../modules/decision/records/README.md). The original requester can [consume](../modules/execution/) a current approval once. The synthetic append and its ledger entry commit together. | Denial, revocation, substitution or loss of evidence eligibility. |
| Verify (N08) | An [independent reader](../modules/assurance/replay/README.md) checks a closed snapshot against the request and retained ledger position. It reports the last successful state and physical effect count separately. | A divergent checkpoint or inconsistent snapshot prevents a verified observation. |

The [wire tests](../crates/wire/tests/public_wire_contracts.rs) exercise identity, digest profiles and envelope binding. Run `cargo +1.85.1 test --frozen --offline -p syneqis-wire --test public_wire_contracts`. The [record trace](../tests/test_public_record_trace.py) follows a synthetic producer record through scoped export to a separate verifier.

## What the release supports

| Area | Available locally | Boundary or remaining work |
| --- | --- | --- |
| Track A exchange | [Scoped HTTP feed, delivery receipts and client](../product/exchange/api/README.md), [bounded worker](../product/exchange/api/scheduling.md) and [closed-store recovery](../product/exchange/api/custody.md). | The profile uses local synthetic observations. Live mappings, service identity, transport, retention and acceptance require the partner and system owners. |
| Recipient integration kit (NATIVE reference) | [Proposed contract, SDK and conformance client](../product/exchange/reference/HANDOVER.md), with 37 resources and 81 proposed operations including discovery and operational checks. | One synthetic scope per instance; loopback, bounded profiles and copy-only migration. Partner implementation, real control semantics and independent acceptance remain open. |
| Evidence and disclosure (P02–P05, N09–N10) | [One-shot and finite recurring intake](../modules/intake/monitoring/README.md), corrected source revisions, [two audience projections](../modules/release/README.md), versioned intake, acknowledgement, review, supersession and explicit reliance transitions. | The fixed T04 and briefing profiles have distinct inputs. General transports, arbitrary release versions and live partner receipts require additional work. |
| Operator and assessment (N11, I01–I04) | [Loopback workbench](../apps/workbench/README.md), [evidence cases](../product/evidence_governance/README.md), findings, tasks, [assessments](../product/assessment/README.md), [recurring exchange](../product/exchange/recurring/README.md) and [bounded local reads](../product/operations/bounded_read/README.md). | Native control interpretation and partner authorization need partner-supplied cases and decisions. |
| Business intelligence (N12–N17, N19) | [Company changes](../modules/intelligence/competition/README.md), historical relationships, fit, audience-specific previews, [feedback](../modules/intelligence/feedback/README.md) and consent-aware drafts. | Preparation stops before external delivery. Live source ingestion and full donor feature parity are outside this release. |
| Configuration and recovery (N18, N20–N22) | [Versioned selection and rollback](../modules/governance/configuration/README.md), [trial replay](../modules/evolution/README.md) and [store-specific recovery](../ops/product/README.md). | Each store has its own recovery inputs. A trial result cannot activate a change. |
| Research and assurance (R00–R06) | [Research receipts](../research/contracts/README.md), exact examples, bounded analyses, [finite RFSA checks](../formal/rfsa/README.md) and [comparative scoring](../qualification/comparative/README.md). | Findings apply to the specified inputs and assumptions. Broader proof families, implementation correspondence and deployment correspondence require their own evidence. |

Five installed operations can supply mathematical receipts to council. [Encabulator](../math/encabulator/README.md) checks an affine certificate and rational addition. [FFBBP](../math/ffbbp/README.md) checks a common channel and a binary decision-error bound. [Permansson](../math/permansson/README.md) solves and checks a finite residence example. A result can support a proposal. The subsequent approval still binds an exact action.

The [Track A local execution profile](../product/exchange/native_evidence/README.md) ties the original fixture, actual callback observer, scoped export and distinct test decisions to local publication and replay. The [installed replay](../qualification/core/README.md) adds positive, withheld and changed-input checks. Their public examples carry no private qualification credit.

## Track A recovery and review

The [integration guide](track-a-integration.md) maps the three test cases to the evidence a recipient needs. The worker reserves each planned source ID before invocation, reconstructs a finished observation after interruption and holds an unknown outcome for reconciliation. The local timeline separates delivery, review and reliance. The authenticated N10 workflow also supports [late-trust review and exact receipt registration](../product/exchange/recurring/README.md#register-and-adjudicate-local-evidence).

For a schema transition, [replay the briefing](../modules/intelligence/feedback/README.md) against both the publication snapshot and the later review history. See [decision capacity](../modules/decision/records/README.md) for linked segment commitments and [policy activation](../modules/authority/identity/README.md) for recoverable receipts. The [research compiler](../analysis/epistemic-compiler/README.md) compares plan revisions and checks reuse against uncached results.

## Open qualification and integration work

- **Independent qualification.** Preserve the [historical D0 inputs](build-freeze.md), failed observations and private reviewer custody. The P06 campaign has 46 schedules and 286 expected facts. The [release index](../release/full-product/README.md#verify-completion-and-prepare-the-independent-review) binds separately supplied observations to a completed build and keeps omissions visible. The [claim limits](claim-ceilings.md) apply separately to each qualification item.
- **Partner integration (NATIVE).** Obtain versioned partner examples, expected control interpretations and acceptance decisions from SYNEQIS. Local synthetic acknowledgements and reviewer actions cannot supply them.
- **Deployment.** Verify the selected host, identity provider, operating limits, source and delivery routes, and recovery procedures before any separately authorized activation. Current public workflows exclude live provider calls, production data and partner writes.

## Development and promotion

Submit product changes through pull requests to protected `develop`. For each implementation change, identify the source revision and paths, destination module, intended behavior, source-use terms and runnable acceptance case. Follow the [agent instructions](../AGENTS.md). Use the [release procedure](../release/full-product/README.md) for a clean build and promotion to `main`.

**Public source references.** [Loopia projection and scope](https://github.com/HMarcusWH/allfather-loopia-p01/blob/main/PROJECT_BOUNDARY.md) · [FFBBP](https://github.com/HMarcusWH/FFBBP) · [PermanssonLean](https://github.com/HMarcusWH/PermanssonLean) · [Riemann Encabulator](https://github.com/HMarcusWH/Riemann-Encabulator-2) · [Zeta verification records](https://github.com/HMarcusWH/zeta-23-lean/tree/main/verification)

## Replay the public baseline

The [baseline receipt](../build/lineage/baseline.json) binds the integrated public D0 source at `e282b0fc3cebb0c30a1c1f8854a9f8af4c7c4dd0`. From a full checkout, check the inventory or reproduce the build on Linux x86-64.

```sh
python3 -B tools/replay_public_baseline.py --check-source build/lineage/baseline.json
baseline_work=$(mktemp -d)
python3 -B tools/replay_public_baseline.py > "$baseline_work/replay.json"
```

The replay builds the pinned revision in two fresh directories and compares all eight release artifacts. The recorded compiler and Cargo identities identify the original build environment. To compare a replay on that environment directly with the committed bytes, run `python3 -B tools/replay_public_baseline.py --check-build build/lineage/baseline.json`. The pinned historical checkout contains zero Rust test cases. New public regressions run against their own revisions.

## Product workspace

The [versioned workspace manifest](../build/product-workspace-v1.json) binds each Rust package to its in-tree location and declared local dependencies. Update it alongside Cargo when adding a product module. The normal build runs `python3 -B tools/check_public_bootstrap.py --workspace` and checks the resolved packages against that manifest. The standalone verifier may link only to wire, which has no dependencies. The original D0 declaration graph and its byte pins are checked with `--declarations` at the historical declaration revision.

To reproduce a product revision, run the same lineage tool with the product profile. It compares every top-level release binary and library from two fresh offline builds against the product manifest, and records the full source inventory and the number of passing Cargo tests.

```sh
REV=$(git rev-parse HEAD)
receipt=$(mktemp)
python3 -B tools/replay_public_baseline.py --product "$REV" > "$receipt"
python3 -B tools/replay_public_baseline.py --product "$REV" --check-source "$receipt"
```
