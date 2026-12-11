# SYNEQIS product roadmap

Integrate product work through pull requests to the protected `develop` branch of `HMarcusWH/Allfather-SYNEQIS`. The release will deliver the Allfather decision engine, BI workflows, evidence handling and selected mathematical methods as one installable product built from its own source tree. A release test will run the installed product with the earlier subsystem deployments offline.

The [implementation order](build-order.md) lists all 52 packages, their prerequisites, product directories and first observable tests across 16 waves.

## First two packages

1. **BASE — reproduce the public starting point.** Record the public Git revision and tree, the files used to build it, the locked toolchain and the resulting release artifacts. Verify that another checkout of that revision derives the same inventory and reproduces the recorded artifacts under the same build conditions. This covers the six-crate public workspace. Keep the D0 declaration pins and historical packet release manifest bound to their original revisions.
2. **CORE — establish the record boundary the rest of the product will share.** Start in `crates/wire`, whose value, digest, identity, reference and record implementations already serve both the CLI and verifier. Exercise their public entry points with synthetic examples for accepted records, malformed bytes, wrong digest profiles and broken references. A producer and a separate verifier should agree on the identity and interpretation of the same bytes. Dependents use these types and checks directly.

The first [public wire contract tests](../crates/wire/tests/public_wire_contracts.rs) cover canonical bytes, reference identity, digest profiles and envelope binding. Run them with `cargo +1.85.1 test --frozen --offline -p syneqis-wire --test public_wire_contracts`. The [public record trace](../tests/test_public_record_trace.py) follows a request from a durable synthetic producer through scoped export to a separately launched verifier. It compares all six identity fields, the exact member bytes and the disclosed payload digest.

### Replay the public baseline

The [baseline receipt](../build/lineage/baseline.json) binds the integrated public D0 source at `e282b0fc3cebb0c30a1c1f8854a9f8af4c7c4dd0`. From a full `develop` checkout, check the inventory or reproduce the build on Linux x86-64.

```sh
python3 -B tools/replay_public_baseline.py --check-source build/lineage/baseline.json
python3 -B tools/replay_public_baseline.py > public-replay.json
```

The second command builds the pinned revision in two fresh directories and compares all eight release artifacts. The recorded compiler and Cargo identities identify the original build environment. To compare a replay on that environment directly with the committed bytes, run `python3 -B tools/replay_public_baseline.py --check-build build/lineage/baseline.json`. The pinned historical checkout contains zero Rust test cases. New public regressions run against their own revisions.

## Product workspace

The [versioned workspace manifest](../build/product-workspace-v1.json) binds each Rust package to its in-tree location and declared local dependencies. Update it alongside Cargo when adding a product module. The normal build runs `python3 -B tools/check_public_bootstrap.py --workspace` and checks the resolved packages against that manifest. The standalone verifier may link only to wire, which has no dependencies. The original D0 declaration graph and its byte pins are checked with `--declarations` at the historical declaration revision.

To reproduce a product revision, run the same lineage tool with the product profile. It compares every top-level release binary and library from two fresh offline builds against the product manifest, and records the full source inventory and the number of passing Cargo tests.

```sh
REV=$(git rev-parse HEAD)
python3 -B tools/replay_public_baseline.py --product "$REV" > /tmp/syneqis-product-replay.json
python3 -B tools/replay_public_baseline.py --product "$REV" --check-source /tmp/syneqis-product-replay.json
```

### Native identity and storage

The [identity kernel](../modules/kernel/) preserves the six-field wire reference, optional workspace and native version spelling. It distinguishes B01 TypeScript and B02 PHP digest operations and gives new product callers typed IDs. The public [Loopia source revision](https://github.com/HMarcusWH/allfather-loopia-p01/tree/f0a622f5ae12d52438a654ef82eed34f84c47e77) supplies the lowercase UUIDv4 convention. Existing references are decoded with the original wire contract.

The [storage module](../modules/storage/) owns the local SQLite session used by both producer and recipient. Their original databases retain their respective schemas. A dedicated record store adds ordered batch import and readback of native revisions. The producer fixture observes a persisted pre-claim revocation before creating any effect. Mapping the remaining donor tables, production identity and the decision lifecycle remain open.

### Native research contracts

The [R00 receiver](../research/contracts/) checks a research submission against separately supplied commitments for its catalogue and checker report. The standalone `syneqis-research-check` command verifies the bindings to the submitted request, result, evidence and residuals within the supported input schema. The crate includes a runnable finite-count example. An exhausted or incomplete run retains its reported status.

### Evidence access and exact computation

The [native identity module](../modules/authority/identity/) evaluates a recorded operator’s `evidence.read` permission using an independently pinned snapshot of the M02 tables. `syneqis-cli inspect-access` opens the store read-only and returns the historical match or refusal at the supplied instant. The owner-provisioned local session service authenticates current synthetic operators. Its M03 registry evaluates two agent contract profiles under the same writer transaction. Run `syneqis-cli capability-demo --out NEW_DIRECTORY` to inspect the durable outcomes. The [N04 mission and proposal module](../modules/decision/proposals/) freezes a proposal with its exact ordered evidence citations. The installed `syneqis-cli mission-demo --out NEW_DIRECTORY` exercises admission, duplicate submission, evidence withholding and current authority refusals. A separate database reader can reconcile each outcome with the recorded operator evaluation and inspect the original submission after restart.

The [N05 council and arbiter](../modules/decision/adjudication/) record independent assessments against the frozen N04 proposal. The arbiter binds the council result, evidence and scope to a recoverable verdict. A blocked proposal stops. A favorable proposal can move to N06 for human approval of a specific action.

[N06 decision records](../modules/decision/records/) bind the human decision to the exact submitted action and current verdict. [N07 execution](../modules/execution/) commits the synthetic local record in the same transaction as its ledger entry. [N08 replay](../modules/assurance/replay/) takes a separate SQLite snapshot, scope, request digest and expected ledger checkpoint. The installed regression follows five math receipts through these stages. Each receipt yields one effect across retry for its approved request and zero for each of four refused requests.

[N09 scoped scheduled intake](../modules/intake/monitoring/) accepts an approved schedule for one local M15 evidence revision and one due window. A repeated tick can recover the original capture after restart. A separately approved correction preserves its predecessor. The installed regression checks each of the five math receipts as an original source. Recurring schedules, direct P01 intake and configured source transports require further migration.

N10 has a first bounded [local audience release slice](../modules/release/), which pins two deterministic D0 projections in one native exact-action approval. The owner-side release command reserves and confirms the same group under live scoped authority, with bounded same-session recovery and separate historical observation. This is not a general release service. The fixed full and limited T04 projections now enter a native P05 schema-2 inbox using separately pinned typed receipts; synthetic local acknowledgement remains separate. The first governed recipient review slice reuses N03 current authority and persists initial disposition in a recipient-owned ledger without promoting reliance. The bounded same-evidence correction slice appends an authorized successor while preserving initial review and receipt history. The bounded producer-side corrected release links two immutable source revisions to separately approved publications and independent versioned verification; the bounded recipient-side slice explicitly admits version 2, separately reviews it and records authorized local supersession. A stacked bounded reliance candidate adds explicit local activation, targeted and protective withdrawal, authenticated historical inspection and independent installed replay; native CI, protected integration and operational qualification remain open. N18 can advance in parallel on tenant configuration history. [Implementation order](build-order.md)

The installed [FFBBP operations](../math/ffbbp/) check total variation under a common channel and the binary decision-error bound. The [Permansson residence solver and checker](../math/permansson/) produce and verify a finite-horizon strategy witness. Both receipts can enter N04 and N05 as exact scoped evidence. The installed integration test reopens the decision databases and verifies the cited bytes. Wider inference, strategy and proof families remain in the migration register.

The [Encabulator checker](../math/encabulator/README.md) replays the six rules of a bounded affine minimum certificate and implements the donor’s bounded exact rational addition contract. Its example, source provenance and Apache-2.0 notices ship in the [offline development distribution](product-install.md).

## Work that opens after CORE

| Workstream | Source and work inside SYNEQIS | First observable result |
| --- | --- | --- |
| Evidence, storage and recovery | Extend the existing source, export and recipient crates. Keep durable intake, version history, human review and scoped disclosure available to other product modules. | Restart after an interrupted handoff, replay it, and recover one durable result with its original evidence and review history. |
| Allfather decision engine | Move or rebuild the mission and evidence model, council deliberation, arbiter, human approval, action execution and decision ledger. The Loopia projection's `app/Workflow`, `app/Jobs` and conformance tests supply observable behavior. The actual decision and approval logic belongs in the product. | Run one synthetic mission from proposal through an approved local action. Replay the decision and its recorded outcome. A denied action leaves no execution effect. |
| Business intelligence and operator interfaces | Rebuild ingestion, analytical jobs and reporting over product-owned records. Use the projection's `app/Ingestion`, `app/Product`, `frontend` and acceptance cases to identify user-visible behavior. Connect CLI, UI and scheduled jobs to the shared decision and evidence code. | An operator can follow a report back to its source observations, examine the decision it informed, and recover the history after restart. |
| Research and formal assurance | For each selected paper, identify the definition or theorem, assumptions, implementing module and independent checker. Public starting points include FFBBP's formal foundations and examples, PermanssonLean's strategic and probability modules, Encabulator's finite certificate checks, and Zeta's manuscript-to-Lean correspondence and verification records. | Reproduce a documented example under its stated assumptions and challenge it with a counterexample, rejected witness or out-of-domain input. Record the exact scope of each result. |

Storage and standalone research checks can progress alongside decision-engine work once their CORE inputs are available. Reports and interfaces that consume decisions follow the corresponding decision records. For each implementation PR, record the source revision and paths, the destination module, the public behavior to preserve or derive, and a runnable acceptance case. Check source-use terms before publishing an implementation drawn from another repository.

**Public source references.** [Loopia projection and scope](https://github.com/HMarcusWH/allfather-loopia-p01/blob/main/PROJECT_BOUNDARY.md) · [FFBBP](https://github.com/HMarcusWH/FFBBP) · [PermanssonLean](https://github.com/HMarcusWH/PermanssonLean) · [Riemann Encabulator](https://github.com/HMarcusWH/Riemann-Encabulator-2) · [Zeta verification records](https://github.com/HMarcusWH/zeta-23-lean/tree/main/verification)

## Release and partner testing

Build the complete product from a clean checkout. Install it on a clean host, restore representative synthetic records and exercise the ordinary CLI, UI and job paths. Keep the verifier independently runnable against exported evidence. Partner-native intake and control mapping require examples and expected interpretations supplied by SYNEQIS. The final handoff should give SYNEQIS the build identity, installation instructions, supported platform, reproducible test commands and the remaining claims for independent qualification.
