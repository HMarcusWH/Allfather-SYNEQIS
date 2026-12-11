# Product implementation order

This plan groups 52 work packages into 16 waves. The table records dependencies, intended code locations and the first observable check for each package. Some destinations are planned. Use the [roadmap](product-roadmap.md) for current support and open work, or the [guide index](README.md) to run a workflow.

A package can start after its own prerequisites land. A first test covers only part of a package's contract. The [workspace manifest](../build/product-workspace-v1.json) identifies the Rust packages and files in the actual distribution.

| Wave | Package | Requires | Product destination | First test |
| --- | --- | --- | --- | --- |
| 1 | BASE | Entry package | `build/lineage/` | Rebuild a pinned public checkout twice and compare every release artifact and tracked source file. |
| 2 | CORE | BASE | `crates/wire/` | Decode canonical records, reject malformed ones and check identity across a producer and an independent verifier. |
| 3 | N01 | BASE, CORE | `modules/kernel/` | Round-trip typed entity, scope and time identifiers without changing their digest. |
| 3 | P02 | CORE | `crates/source/` | Restart a producer after a reservation and show one durable outcome for the same request. |
| 3 | P04 | CORE | `crates/verifier/` | Verify a synthetic export offline, then alter one member and check the rejection. |
| 3 | R00 | CORE | `research/contracts/` | Bind an analytical claim to its input domain, evidence, versioned checker and reproducible example. |
| 4 | N02 | N01, CORE | `modules/storage/` | Interrupt a local write or data migration, reopen the store and recover a consistent version. |
| 4 | P03 | P02 | `crates/export/` | Export a defined scope twice and reproduce its members and digest without including foreign records. |
| 4 | R01-FFBBP | R00 | `math/ffbbp/` | Replay a small finite-probability example and check normalization and observation limits. |
| 4 | R01-PERM | R00 | `math/permansson/` | Compare a finite strategy example with its independently computed solution and reject an invalid witness. |
| 4 | R01-RE2 | R00 | `math/encabulator/` | Replay an exact arithmetic certificate and reject a modified certificate. |
| 5 | N03 | N01, N02 | `modules/authority/identity/` | Exercise authorized and denied operations across synthetic tenants, workspaces and actor identities. |
| 5 | P05 | P03, P04 | `crates/recipient/` | Reopen an inbox and reproduce its version, receipt, correction and review history. |
| 5 | R02-AEC | R00, R01-RE2, R01-FFBBP, R01-PERM | `analysis/epistemic-compiler/` | Compose two independently checked claims and identify which conclusion loses support when a premise changes. |
| 5 | R02-MCM | R00, R01-RE2, R01-FFBBP, R01-PERM | `analysis/mcm-hmwh/` | Trace a diagnostic recommendation to its observations and record how a revised observation changes it. |
| 5 | R02-OOL | R00, R01-RE2, R01-FFBBP, R01-PERM | `analysis/observer-logic/` | Exercise the same observation under two scopes and retain the scope of each resulting claim. |
| 5 | R02-RACR | R00, R01-RE2, R01-FFBBP, R01-PERM | `analysis/racr/` | Run an analytical routing example on either side of its documented residual threshold. |
| 5 | R05 | CORE, R00, P02, P03, P04 | `formal/rfsa/` | Link one formal obligation to its model, checker and corresponding runtime observation. |
| 6 | I01 | P05, N03 | `product/evidence_governance/` | Follow one item through evidence intake, reviewer action and supersession with its prior history intact. |
| 6 | N04 | N01, N02, N03, CORE, P04 | `modules/decision/proposals/` | Create a mission and proposal with explicit evidence and surface a missing prerequisite. |
| 6 | NATIVE | P05 | `product/exchange/native_evidence/` | On partner-supplied examples, compare versioned native records and control interpretations with the agreed expectations. |
| 6 | P06 | P05 | `qualification/core/` | Reproduce positive and negative evidence cases on a clean installation using the normal CLI. |
| 6 | R02-ALIFE | R02-AEC | `analysis/artificial-life/` | Evaluate a bounded simulation example and expose the assumptions that delimit the result. |
| 6 | R02-FORECAST | R02-AEC, R02-RACR | `analysis/forecasting/` | Record a forecast before its outcome, then reproduce its score and calibration report. |
| 6 | R02-TPT | R02-AEC, R02-RACR, R01-PERM | `analysis/transition-path/` | Check a finite transition-path example against a reference result and an out-of-domain case. |
| 6 | R03 | R00, R01-RE2, R01-FFBBP, R01-PERM, R02-MCM, R02-RACR, R02-AEC, R02-OOL | `research/opica/` | Combine the results of two independent checkers while retaining each input and its assumptions. |
| 7 | I03 | P06, I01 | `product/exchange/recurring/` | Replay a recurring exchange against a local fixture and verify deduplication, ordering and receipts. |
| 7 | N05 | N03, N04 | `modules/decision/adjudication/` | Run council review and arbitration on a proposal and retain each recommendation and the adjudicated decision. |
| 8 | I04 | P06, I03 | `product/operations/bounded_read/` | Exercise a bounded read against a local fixture and verify allowed scope and rejection outside it. |
| 8 | N06 | N02, N03, N04, N05 | `modules/decision/records/` | Bind human approval to an exact proposed action, persist the decision and reject a substituted action. |
| 8 | R02-STRATEGY | R02-MCM, R02-FORECAST, N05 | `analysis/strategic-core/` | Compare courses of action under stated assumptions and trace the selected option to its evaluation. |
| 9 | N07 | N03, N06, CORE, P02 | `modules/execution/` | Execute an approved local operation once and show that replay and denial do not create another effect. |
| 10 | N08 | N02, N06, N07 | `modules/assurance/replay/` | Reconstruct proposal, approval and effect from stored records after restart. |
| 11 | N09 | N03, N04, N07, N08 | `modules/intake/monitoring/` | Schedule and retry a synthetic intake job while preserving deduplication and tenant scope. |
| 11 | N10 | N04, N06, N08, CORE, P03, P05 | `modules/release/` | Produce audience-scoped releases and trace each output back to its approved decision and evidence. |
| 11 | N18 | N03, N06, N08 | `modules/adaptation/` | Version tenant-specific configuration and prompts and replay a prior decision with its original version. |
| 12 | N11 | N03, N05, N06, N08, N10 | `apps/workbench/` | Let an operator inspect evidence, approve or deny a proposal and recover its history through the UI. |
| 12 | N12 | N05, N09, N10 | `modules/intelligence/competition/` | Produce a competition brief from synthetic observations and trace each finding to its source. |
| 12 | N13 | N02, N04, N09, N10 | `modules/intelligence/twins/` | Rebuild the same entity and relationship view from an ordered set of versioned facts. |
| 12 | N14 | N04, N05, N09, N10 | `modules/intelligence/qualification/` | Recompute a synthetic lead qualification using the recorded inputs and policy version. |
| 12 | N15 | N05, N06, N10 | `modules/intelligence/distribution/` | Render an approved intelligence item for two audiences and verify their distinct disclosure bounds. |
| 12 | N17 | N03, N06, N07, N10 | `modules/intelligence/outreach/` | Prepare an outreach draft from scoped records and exercise consent, withdrawal and denial locally. |
| 12 | N20 | N03, N06, N07, N18 | `modules/governance/configuration/` | Apply a versioned configuration change under an authorized decision and recover the previous version. |
| 12 | N21 | N02, N06, N07, N08, N18 | `modules/evolution/` | Evaluate a proposed system change and record acceptance or rejection against a fixed comparison. |
| 13 | N16 | N08, N10, N12 | `modules/intelligence/feedback/` | Trace a feedback item to the decision it evaluated and recompute a subsequent report. |
| 13 | N19 | N02, N04, N08, N12 | `modules/history/` | Recover the history as of a chosen time without showing evidence recorded later. |
| 13 | N22 | N08, N09, N10, N11 | `ops/product/` | Install, back up, restore and exercise the supported product interfaces on a clean host. |
| 13 | R02-EOM | R02-AEC, CORE, N13 | `analysis/entity-operating-model/` | Summarize an entity operating model and recover the observations supporting a displayed conclusion. |
| 13 | R04 | R00, R02-MCM, R02-RACR, R02-AEC, R02-OOL, N21 | `research/experiments/` | Reproduce a bounded experiment and retain failed trials alongside successful ones. |
| 14 | R06 | CORE, R02-MCM, R02-RACR, R02-AEC, R02-OOL, R04, P06 | `qualification/comparative/` | Score a candidate against an independently held comparison and report unobserved cases explicitly. |
| 15 | I02 | I01, R06 | `product/assessment/` | Trace a synthetic risk or supplier assessment to current evidence, a recorded decision and its review. |
| 16 | SHIP | All earlier packages except NATIVE | `release/full-product/` | Install one release with legacy deployments offline and run the decision, evidence, BI and verifier paths. |

I03 and I04 can be developed using local fixtures. NATIVE and partner activation require SYNEQIS inputs. The standalone development build and the partner’s final qualification have separate completion records.
