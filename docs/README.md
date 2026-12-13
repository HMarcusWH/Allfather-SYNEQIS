# SYNEQIS documentation

[Start at the repository](../README.md) · [Install or build](product-install.md) · [Run the examples](installed-development-build.md) · [Read the release notes](../release/full-product/RELEASE-NOTES.md)

Use the guide links in a source checkout. In an extracted distribution, start at `share/syneqis/START-HERE.md`. The **Installed guide** column gives the directory under `share/syneqis/` containing each `README.md`, or the file itself. Commands listed together with `syneqis-cli` share that prefix when only the subcommand is shown. Run installed commands from `syneqis-product/` using `bin/`. Keep output and credentials outside the installation.

For a release owner, the [integration kit assembly and delivery checklist](../release/full-product/README.md#assemble-the-integration-kit) identifies the exact installed paths, matching source and retained verification records. The recipient [handover guide](../product/exchange/reference/HANDOVER.md) is the developer entry point.

## Decisions and evidence

| Task | Command or interface | Installed guide |
| --- | --- | --- |
| [Connect an evidence inbox](../product/exchange/api/README.md) and [inspect the contract](../product/exchange/api/openapi.json) | `syneqis-exchange-api`, `syneqis-exchange-client`, `syneqis-exchange-replay` | `exchange-api/` |
| [Explore 37 proposed recipient resources](../product/exchange/reference/README.md) | `python3 -IB share/syneqis/reference/demo.py` | `reference/` |
| [Rehearse the developer handover](../product/exchange/reference/HANDOVER.md) | `python3 -IB share/syneqis/reference/rehearse.py` | `reference/HANDOVER.md` |
| [Schedule work](../product/exchange/api/scheduling.md) and [restore the exchange](../product/exchange/api/custody.md) | `syneqis-exchange-worker`, `syneqis-exchange-custody` | `exchange-api/` |
| [Review an agent trace](../product/exchange/native_evidence/README.md) | `syneqis-track-a`, `syneqis-track-a-check`, `syneqis-core-replay` | `track-a/` |
| [Import, checkpoint and restore exact revisions](installed-development-build.md#import-and-inspect-a-native-revision) | `syneqis-cli record-import`, `record-checkpoint`, `record-restore` | `START-HERE.md` |
| [Provision an operator](installed-development-build.md#provision-local-operator-authority) and [submit a scoped decision](installed-development-build.md#run-a-scoped-decision-on-owner-provisioned-state) | `syneqis-cli authority-local`, `operator-decision` | `START-HERE.md` |
| [Review evidence and decide a request in a browser](../apps/workbench/README.md) | `syneqis-workbench`, `syneqis-cli approval-case` | `workbench/` |
| [Count effects at a retained ledger position](../modules/assurance/replay/README.md) | `syneqis-effect-check` | `assurance/` |
| [Schedule a capture or correction](../modules/intake/monitoring/README.md) | `syneqis-cli intake-schedule` | `intake/` |
| [Check an export independently](runbook.md#inspect-one-exported-record) and [verify publication](../modules/release/README.md) | `syneqis-verifier`, `syneqis-release-check` | `release/` |
| [Manage reviewed evidence, cases and tasks](../product/evidence_governance/README.md) | `syneqis-evidence-governance` | `evidence-governance/` |
| [Inspect assurance views](../product/evidence_governance/assurance-views.md) and [recompute assessments](../product/assessment/README.md) | `syneqis-assurance-views`, `syneqis-assessment` | `evidence-governance/assurance-views.md`, `assessment/` |
| [Recover a local exchange](../product/exchange/recurring/README.md) or [replay a bounded read](../product/operations/bounded_read/README.md) | `syneqis-local-exchange`, `syneqis-bounded-read-replay` | `exchange/`, `bounded-read/` |

For the native interfaces, follow [identity and authority](../modules/authority/identity/README.md), [mission and proposal](../modules/decision/proposals/README.md), [council and arbiter](../modules/decision/adjudication/README.md), then [exact approval and consumption](../modules/decision/records/README.md).

## Business intelligence

| Task | Command or interface | Installed guide |
| --- | --- | --- |
| [Compare captured company observations](../modules/intelligence/competition/README.md) | `syneqis-competition`, `syneqis-cli observe-competition` | `competition/` |
| [Rebuild history](../modules/history/README.md), [project relationships](../modules/intelligence/twins/README.md) and [inspect an operating model](../analysis/entity-operating-model/README.md) | `syneqis-history`, `syneqis-history twins`, `syneqis-eom` | `history/`, `twins/`, `entity-operating-model/` |
| [Evaluate fit](../modules/intelligence/qualification/README.md) and [prepare a consent-checked draft](../modules/intelligence/outreach/README.md) | `syneqis-cli qualify-prospect`, `prepare-outreach` | `qualification/`, `outreach/` |
| [Render an approved audience view](../modules/intelligence/distribution/README.md) | `syneqis-intelligence-distribution` | `intelligence-distribution/` |
| [Trace feedback, corrections and disputes](../modules/intelligence/feedback/README.md) | `syneqis-feedback` | `feedback/` |

## Research and assurance

| Task | Command | Installed guide |
| --- | --- | --- |
| [Check a research submission](../research/contracts/README.md) or [compare two results](../research/opica/README.md) | `syneqis-research-check`, `syneqis-opica-compare` | `START-HERE.md`, `research/opica/` |
| [Verify finite probability](../math/ffbbp/README.md), [a strategy witness](../math/permansson/README.md) or [an affine certificate](../math/encabulator/README.md) | `syneqis-ffbbp-check`, `syneqis-permansson`, `syneqis-re2-check` | `ffbbp/`, `permansson/`, `encabulator/` |
| [Check premises](../analysis/epistemic-compiler/README.md), [observation scope](../analysis/observer-logic/README.md) or [a diagnostic](../analysis/mcm-hmwh/README.md) | `syneqis-epistemic-compiler`, `syneqis-observer-logic`, `syneqis-local-diagnostic` | `analysis/epistemic-compiler/`, `analysis/observer-logic/`, `analysis/mcm-hmwh/` |
| [Replay routing](../analysis/racr/README.md), [a transition path](../analysis/transition-path/README.md) or [a finite queue](../analysis/artificial-life/README.md) | `syneqis-racr`, `syneqis-tpt`, `syneqis-software-queue` | `racr/`, `transition-path/`, `analysis/artificial-life/` |
| [Score forecasts](../analysis/forecasting/README.md) or [compare strategies](../analysis/strategic-core/README.md) | `syneqis-forecast-score`, `syneqis-strategy-compare` | `analysis/forecasting/`, `analysis/strategic-core/` |
| [Evaluate a change](../modules/evolution/README.md), [replay experiments](../research/experiments/README.md) or [score a comparison](../qualification/comparative/README.md) | `syneqis-evolution`, `syneqis-experiment-replay`, `syneqis-comparative-score` | `evolution/`, `experiments/`, `comparative/` |
| [Check the finite model and local traces](../formal/rfsa/README.md) | `syneqis-rfsa-local-effect`, `syneqis-rfsa-core` | `rfsa/` |

## Operations and development

| Task | Command or interface | Installed guide |
| --- | --- | --- |
| [Inspect selection history](../modules/adaptation/README.md) and [roll back a configuration](../modules/governance/configuration/README.md) | `syneqis-cli adaptation-demo`, `syneqis-configuration` | `adaptation/`, `configuration/` |
| [Audit an install or migrate a record store](../ops/product/README.md) | Source check `ops/product/check_install.py`, installed `syneqis-native-record-upgrade` | `ops/` |
| [Snapshot or restore authority and configuration](../ops/product/authority-recovery.md) | `syneqis-authority-recovery` | `ops/authority-recovery.md` |

The [roadmap](product-roadmap.md) explains scope and open work. The [build order](build-order.md) maps project identifiers to dependencies. For reproducibility, use the [release procedure](../release/full-product/README.md). The [original handoff runbook](runbook.md), [freeze](build-freeze.md) and [claim limits](claim-ceilings.md) distinguish historical packet checks from release and partner qualification.

## Trace a release and inspect its limits

- [Track A operator walkthrough](../product/exchange/native_evidence/README.md#run-a-pinned-batch-and-resume-after-interruption) covers interrupted capture, retries, review, challenge and local reliance. It also ships as `share/syneqis/track-a/README.md`.
- [Partner handoff and qualification](track-a-integration.md) separates reproducible local behavior from the evidence that integration owners still need to supply.
- [Scoped metadata](../crates/export/scoped-metadata.md) explains the owner-held alias mapping and the information that record counts and links still disclose.
- [Verifier coverage](../crates/verifier/coverage-memory.md) explains the tested package sizes and object limit.
- [Installed replay](../qualification/core/README.md) and [release reproduction](../release/full-product/README.md) cover independent checks, test omissions and the route from development to release.
