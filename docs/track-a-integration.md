# Track A integration and evidence boundaries

[Installation](product-install.md) · [Run the five cases](../product/exchange/native_evidence/README.md) · [Check an installation](../qualification/core/README.md) · [Release procedure](../release/full-product/README.md)

## What the pilot demonstrates

Allfather can record what a synthetic agent was allowed to do, observe the actual invocation, and give a local recipient a verifiable account of the outcome. The local recipient can acknowledge the submission, challenge the observation and withdraw reliance. The demonstration uses fictional grants and clocks and a separate SQLite inbox. It makes no requests to a SYNEQIS endpoint.

The [exchange service and reference client](../product/exchange/api/README.md) connect this inbox to a separate consumer on the same host. The server independently replays the source records and projects a scoped observation for each delivery, review and reliance change. The consumer imports a page, sends a stable receipt per event and checkpoints the page. A changed receipt conflicts. The partner owns the final control mapping and any assessment.

Use the [OpenAPI document](../product/exchange/api/openapi.json) for the routes and the [protocol guide](../product/exchange/api/protocol.md) for ordering, retry and digest rules. The exchange accepts delivery decisions only. Capture and administration stay on the operator side.

| Local test | Comparison | What a reviewer can conclude |
| --- | --- | --- |
| B006 | Effective grant, workspace, decision and observed calls | Refusal before dispatch should yield zero calls. A revocation inside the callback can stop acceptance after one call. |
| D003 | Principal, operation, prompt, parameters, configuration, reservation and attempt charge | Retry should reuse the original attempt. A lifetime grant allowance does not establish a time-based rate limit. |
| E015 | Ordered activity, observed calls, ledger head and source review | A missing review leaves the activity test incomplete. Complete activity history alone cannot establish retention. |

## Read the evidence in order

1. **Capture.** The source retains the owner decision and grant before invoking the fixture. The callback observer records the first attempt and retry. A reservation without a completed observation must be reconciled.
2. **Verify.** The detached checker verifies the profile and anchor digests, materializes only the scoped wire objects and invokes the Rust verifier. It also checks the typed events and the separate ledger, review and observer evidence. Inspect each control even if the package is complete.
3. **Deliver.** The outbox retains the exact projected bytes. A lost response is retried against the same intent. A pending observation may have a committed acknowledgement.
4. **Review.** Review and reliance are distinct decisions. A challenge suspends reliance. A new review requires a fresh owner decision. An earlier position still shows the historical decision.
5. **Compare.** The local claims view groups equivalent execution evidence for the same control and rule. Inspect each contributing receipt and any gap. The view assigns no certification score.

The [operator walkthrough](../product/exchange/native_evidence/README.md#run-a-pinned-batch-and-resume-after-interruption) reproduces these steps. The [governed exchange](../product/exchange/recurring/README.md#register-and-adjudicate-local-evidence) separately exercises authenticated case registration and late trust for the N10 fixture. A lab actor label cannot substitute for a session in that workflow.

## Handoff decisions for integration owners

| Owner | Evidence needed before an external pilot |
| --- | --- |
| Control owner | Confirm the catalogue edition, exact tests, evidence roles, exclusions, validity and the policy for conflicting grant states. |
| SYNEQIS intake owner | Review the proposed v1 exchange against a fictional submission, acknowledgement and refusal from the target system. Specify correction ancestry, retry and duplicate rules, and how to obtain an independently reviewed disposition. |
| Identity owners | Bind the source, tenant, workspace, agent, reviewer and service identity to purpose and audience. Exercise retirement, ambiguous identity and cross-workspace refusal. |
| Disclosure owner | Approve the payload and metadata allowed for each audience. Specify who may reconcile [source-held aliases](../crates/export/scoped-metadata.md) and how long those mappings may live. |
| Service and records owners | Approve freshness and expiry, consent, backlog limits, stop conditions, credential rotation and alert routing. Rehearse restore and custody transfer, storage, retrieval, disposal and holds using the selected environment. |
| Independent reviewer | Select the exact revision and evaluator, preserve prior failures and separately check the 46 schedules and 286 facts. Review the formal model assumptions against the deployed system. |

Do not send source directories, source databases, private lookup tables, credentials or independent reviewer material to an intake endpoint. The local HTML report contains the evidence disclosed to the lab audience and requires the same care as the underlying packet.

## Historical and current evidence

[Issue 2](https://github.com/HMarcusWH/Allfather-SYNEQIS/issues/2) records the historical owner and baseline gate. [Issue 3](https://github.com/HMarcusWH/Allfather-SYNEQIS/issues/3) records the initial wire plan. The public declaration and wire changes subsequently entered Git through [PR 1](https://github.com/HMarcusWH/Allfather-SYNEQIS/pull/1) and [PR 4](https://github.com/HMarcusWH/Allfather-SYNEQIS/pull/4). Those Git events establish source history only. The original owner and independent review records remain separate.

For a new build, retain the exact source SHA and tree, toolchain, two-build receipt, archive SHA-256, installation observation, manifest pin, host observation and public replay result. Record omissions alongside passing tests. Inspect the [claim limits](claim-ceilings.md) before attributing any independent qualification or current reliance. Keep controlled evidence outside the public repository.
