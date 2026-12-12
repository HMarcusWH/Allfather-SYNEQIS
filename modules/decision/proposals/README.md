# Local mission and proposal admission

This crate freezes a synthetic proposal and its evidence for later adjudication. The operator calls the local authority service. Its transaction checks the current operator session and policy, evaluates the agent contract on submission and commits the resulting attempts and records together. The low-level Rust routines take the owner's existing writer connection and assume that authority check. The database is local and owner-custodied.

| Command | Required operator permission | Durable result |
| --- | --- | --- |
| Create mission | `mission.create` | Draft with objective, creator and exact agent, contract ID and version assignment |
| Activate mission | `mission.activate` | One activation of that draft |
| Attach evidence | `evidence.submit` | Exact checked EVIDENCE reference, payload, independently supplied raw SHA-256 pin and mission |
| Restrict evidence | `evidence.annotate` | One terminal WITHHELD or QUARANTINED annotation on the exact attached item |
| Submit proposal | `proposal.submit` | Frozen content, canonical envelope, submission digest and ordered citations |
| Read a pinned record | `evidence.read` or `proposal.read` | Audit position and exact committed bytes or refusal |

A mission needs an active status before it can receive evidence or proposals. In this profile the mission creator submits the proposal. Other operators with separately assigned permissions can activate the mission, attach evidence or record a restriction. Per-mission delegated proposal authors remain future work. The agent's contract supplies the permitted synthetic tool, operation, action class, output and data scope. The two available profiles produce an internal research note or a replay test assessment.

Each citation names a six-field native EVIDENCE reference and a raw payload SHA-256 digest. The receiver checks the reference's source, tenant, workspace, kind and mission binding. The evidence pin must match the registered payload. The ordinal starts at zero and commits to the caller's declared citation order. Repeating a citation, selecting another revision or using an item from a different mission gives a refusal. A submission needs at least one usable citation. For an item-specific refusal the attempt identifies the first blocking reference in declared order.

The input bounds are 16 citations per proposal, 64 KiB per proposal body, 1 MiB per evidence payload and 4 KiB per mission objective. Commands within those bounds produce an audit entry under the same authority position as the operator decision. The entry includes its target, caller, scope and canonical request bytes. Free-form material enters the attempt as a digest. The committed domain record separately preserves its original bytes. The submission digest is SHA-256 over the canonical envelope. The envelope includes the actor, scope, stable IDs, contract version, five use labels, content length and digest, and ordered evidence commitments.

An identical successful retry reports the original digest. A changed body, author, assignment or citation basis cannot overwrite the existing ID. Submission rechecks current authority and evidence restrictions on every retry. A blocking annotation or revoked authority prevents a new admission and leaves the earlier submitted artifact available for authorized historical review. The recorded outcome concerns eligibility for review. Council review, arbitration, human approval and execution are later work packages.

The Loopia M04 mission and frozen-envelope behavior and M05 evidence readiness are the sources of these bounded product semantics. The local API uses mission-bound exact native citations. Source registration, general-purpose evidence bundles, the remaining evidence quality states and business proposal families are outside this profile. [M04 proposals](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M04/Proposals.php) · [M05 readiness](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M05/Readiness.php)

Run `cargo test --frozen --offline -p syneqis-proposals` for the transactional domain regressions. The [local authority](../../authority/identity/) provides the supported governed entry points.

## Detached replay commitments

On successful submission, the Rust admission result carries
`proposal_basis`, canonical `syneqis-proposal-basis/v1` bytes. These bind
the scoped mission objective, creation intent, activation intent and
submission digest to their original authority positions. A retry yields
the same document. Denied submissions carry no basis. Retain the SHA-256
of the original document outside the authority store for independent
effect replay. The existing submission envelope is unchanged.

The owner may call `LocalAuthority::install_arbiter_policy_with_receipt`
to obtain a detached `syneqis-policy-activation/v1` document at the same
time as policy installation. Its `after_position` is the highest authority
evaluation already recorded in the locked transaction. The new policy
applies to subsequent positions. A successful retry returns the existing
head and no fresh receipt. Retain original activation receipts in revision
order as a canonical JSON array and keep an independent SHA-256 commitment
to that complete array. The owner can retrieve the original receipt for a marked activation with
`arbiter_policy_activation_receipt`. A legacy proposal time alone cannot
establish activation. Missing receipts leave that history unobserved.
