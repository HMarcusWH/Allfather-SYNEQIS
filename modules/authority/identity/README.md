# Operator authority and agent contracts

The identity module answers two different questions. [Historical replay](#replay-an-operators-evidence-read-permission) checks a recorded permission at its capture time. [Current authority](#n03-local-current-authority-development) evaluates a live local session when the operator makes a request. A past match cannot authorize a new action.

## Replay an operator's evidence-read permission

`replay_evidence_read` evaluates the M02 permission `evidence.read` for an operator at a recorded instant. It reads an immutable N02 `EVIDENCE` record and checks the N01 source, tenant and workspace against its reference and payload. The caller supplies the record reference and its expected raw SHA-256 from a trusted source outside the store. The historical actor ID identifies the subject whose membership is being examined. Authentication of a current caller, capture provenance and completeness of the supplied table projections belong to the caller. The output describes the historical match and cannot be presented as an executable grant.

The product snapshot format `syneqis-m02-evidence-read/v1` records `observed_at`, `scope` and six bounded arrays of projected table rows. The [synthetic capture](tests/fixtures/evidence_read.json) shows the required fields. Use a single consistent database cut at the observation time. A different requested instant returns `InconsistentCut`. Independent references, exact input bytes and a trusted external digest preserve the basis for repeating the evaluation.

An active operator must belong to the requested tenant. The workspace must also be active in that tenant. Eligible memberships name that operator and workspace, have active status and satisfy `valid_from <= observed_at < valid_until`, with an open end for null. An active held role must explicitly grant `evidence.read`. Matched role IDs are sorted and deduplicated. All six table arrays are required, including empty ones. The reader validates every projected row before returning a finding. It checks the donor column widths, status and principal-type vocabularies, timestamp syntax, and primary keys, including the role and permission pair. An inconsistent tenant on a membership selected for the operator and workspace invalidates the capture.

The public source baseline is Loopia revision `f0a622f5ae12d52438a654ef82eed34f84c47e77`. The M02 guard implements the refusal order and active-membership predicate. Its permission register defines `evidence.read` and the identity migration defines the six source tables. [AccessGuard.php](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M02/AccessGuard.php) · [Permissions.php](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M02/Permissions.php) · [001_identity_scope.sql](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/database/migrations/001_identity_scope.sql)

### Inspect an archived snapshot

Supply the independently selected record reference and trusted raw digest, the expected source and workspace, the historical operator ID, and the exact observation time. The subject's authentication must be established outside this command wherever a caller needs it.

```sh
syneqis-cli inspect-access --db records.sqlite3 --identity capture-ref.json \
  --source-system demo --tenant north --workspace lab --operator auditor \
  --as-of 2030-01-01T12:00:00.000Z --snapshot-sha256 "$TRUSTED_CAPTURE_SHA256"
```

A successful replay emits a `HISTORICAL_REPLAY` JSON object containing the scope-bearing reference, the verified raw digest, the subject and the observation time. `MATCHED` includes the matched role IDs. `DENIED` includes the M02 refusal code. Both represent completed evaluations and exit with status 0. An invalid pin, an unavailable or mismatched basis, malformed inputs and I/O failures produce a nonzero exit and a diagnostic on standard error.

## N03 local current authority (development)

The `local` Rust module evaluates current M02 permissions for synthetic operators on an owner-controlled host. It derives the bounded role/membership/permission semantics from the same Loopia revision named above, without treating a historical replay as an authentication event. No external authentication provider or service principal is implemented. No real tenant data, partner activity, network operation or execution grant is enabled.

A trusted local host, not an untrusted request, opens a dedicated SYNA SQLite database, explicitly installs a current policy under an independently supplied raw SHA-256 pin, and issues a short-lived random bearer secret after identifying the operator outside the service. The secret proves possession of a local session, not a person's real-world identity. The administrative handle and its private database directory must remain under that host's exclusive custody. Arbitrary code with the same filesystem or process access is outside this boundary.

The current policy schema is `syneqis-m02-local-policy/v1`. It uses the six-table projection and exact three-part scope from the example above, with that schema name and **without** `observed_at`. It represents one source/tenant/workspace, validates all rows, refuses foreign or dangling memberships, duplicate keys, invalid intervals and unsupported permissions, and is distinct from historical evidence. It supports a closed subset of the donor M02 permission vocabulary used by the local decision modules. The M03 registry below stores capability contracts separately within the same database.

- `install_policy` requires an exact raw pin and expected current generation (None at genesis). Policy revisions are append-only and cannot change the store's scope. A replacement invalidates every earlier session. The trusted owner must approve the actual policy contents; a digest alone does not grant authority.
- `issue_session` accepts an active local operator and a TTL of 1–3600 seconds. A 256-bit random secret is returned only to the trusted issuer, and only its SHA-256 is stored. The host must transport and retain that secret securely. No secret is placed in the public example, audit finding or CLI arguments.
- `evaluate` derives the operator from the credential, checks revocation, policy generation, validity and exact requested scope, then active membership and explicit role permission. The service uses its SQLite UTC clock rather than accepting a requester-supplied time. Recorded time provides a clock rollback fence, subject to owner-controlled storage and host clock integrity.
- revoke_session is terminal for that session and preserves the first revocation on retry. It is an owner operation, not a request available to a session holder.

Every well-formed evaluation with an installed policy commits its positive or negative finding with the actual current policy generation, digest, scope and timestamp in one SQLite write transaction. Refusal is not a database error. An operational/storage error returns no finding. The receipt is data only: may_request is not a capability, approval, effect, or a promise of future permission. Later action owners must evaluate current authority at their own governing transaction boundary, not cache this result.

The M02 store has four history tables with append-only triggers and covering timestamp indexes. The clock fence seeks four indexed maxima rather than scanning accumulated history. A query-plan regression requires those four indexed searches. SQLite is the local durable mechanism; administrator-level database tampering and rollback, credential transport, real account login, OS service separation and independent qualification remain outside the local trust boundary. See [authority recovery](../../../ops/product/authority-recovery.md) for the supported configuration and decision checkpoint.

The historical and local tests include wrong-secret, wrong-scope, excluded permission, terminal revocation, expiry, policy replacement, foreign database and history controls.

## N03 local agent contracts

`LocalAuthority` registers agents and checks current capability contracts in the same SQLite transaction as M02 authentication. A contract belongs to the source, tenant and workspace of the installed policy and to exactly one agent. A human operator session needs `valkyrie.register` to register an agent, `valkyrie.administer_contract` to draft or change its state, and `valkyrie.read` to inspect a proposed use. The agent and its administrator have distinct IDs. The public Loopia implementation at the pinned source revision supplies the lifecycle and tool-right semantics. [Registry](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M03/Registry.php) · [Eligibility](https://github.com/HMarcusWH/allfather-loopia-p01/blob/f0a622f5ae12d52438a654ef82eed34f84c47e77/app/Substrate/M03/Eligibility.php)

Register an agent, draft version 1, activate the contract, then activate the agent. Later drafts take consecutive version numbers and fresh contract IDs. Changing state requires the expected current state. Activating a newer version supersedes the previous active version atomically. Activating a future-dated version takes its predecessor out of service immediately. Eligibility begins at `valid_from` and ends before `valid_until`. Suspension blocks use and revocation is terminal. Old drafts and suspended versions cannot take over after a higher version has been active.

| Agent role | Fixed contract profile | Tool and operation | Action class | Permitted output |
| --- | --- | --- | --- | --- |
| Researcher | ResearchNote | `evidence_catalogue/read` | `OBSERVE` | `INTERNAL_RESEARCH_NOTE` |
| Reviewer | ReplayAssessment | `replay_catalogue/inspect` | `ANALYZE` | `REPLAY_TEST_ASSESSMENT` |

Both profiles are limited to `SYNTHETIC_TEST_FIXTURES` and require evidence capture on compatible use. Each check supplies the agent, contract ID, version and all five use labels. `Governed::Denied` reports a refusal by M02. `Governed::Completed` carries the M03 result, including either `Compatibility::MatchesProfile` or `Compatibility::Refused`. A match describes a proposed use at the recorded instant. Mission admission, approval and execution each require their own decision boundary.

`capability_commands` retains the operator evaluation, requested command, target, canonical detail bytes and result. Draft details encode the requested version as decimal text to preserve the entire signed input range. Agent and contract state events keep their originating evaluation position. `capability_checks` retains each well-formed request tuple and its outcome, including requests refused by M02 before registry lookup. Operational errors roll back the transaction. Each row joins to `authority_evaluations` for the operator, policy pin, time and scope.

## Owner database versions

The native opener checks the SQLite application ID and exact schema. A new owner store starts at SYNA 9. Opening a supported SYNA 1–8 store adds the missing tables through version 9 in one writer transaction. The migration preserves policies, sessions, revocations, audit positions, contracts and proposal history. A mismatch aborts the upgrade. The first valid briefing review adds version 10 inside its own transaction. The opener validates existing versions 9 and 10 without downgrading them.

The [effect reader](../../assurance/replay/README.md) accepts versions 5–10. The T04 publication reader accepts versions 7–10. The recipient inbox and reviewer database use their own schema versions.

Run the [installed capability demo](../../../docs/installed-development-build.md#exercise-a-versioned-agent-contract) to inspect stored matches and refusals. In a source checkout, `cargo test --offline --frozen -p syneqis-identity` covers lifecycle, stale versions, concurrent writers, denied requests and schema migration.

## Governed mission and proposal requests

Use the `LocalAuthority` mission, evidence and proposal methods to authenticate each request and record its domain result in the same writer transaction. Proposal submission checks the mission creator and the assigned agent contract. Scoped reads also check the current operator permission. A proposal read verifies its original submission digest and content. An evidence read verifies its reference and payload digest and honors current restrictions. The [proposal module](../../decision/proposals/) describes the supported commands, limits and evidence commitments.

## Governed council and arbiter requests

`LocalAuthority::adjudicate` evaluates the authenticated operator and commits the command with its authority decision in one writer transaction. Opening or freezing a council requires `hmwh.initiate_review`. Recording a recommendation requires `hmwh.assess` and the current M03 replay-assessment profile. Independent review in this local profile requires a distinct proposal author and critic, a distinct producing and reviewing agent, and a reviewer agent registered by the current critic. Delegation of a registered reviewer identity is outside this profile. Running the arbiter requires `arbiter.evaluate`. The two write permissions `hmwh.assess` and `arbiter.evaluate` extend the local permission vocabulary.

`LocalAuthority::inspect_adjudication` accepts the proposal ID, its original digest, the record kind and the expected council-result or verdict digest. A fresh `hmwh.read` or `arbiter.read` decision gates each read. Successful inspection returns the exact original envelope bytes and original authority position. Wrong pins and refused access return an audited receipt without the record bytes. Historical inspection confers no progression or execution authority.

### Recover an owner activation receipt

The owner can install up to 128 arbiter policy revisions per store. A further activation returns `LIMIT` without changing the head. An exact retry returns the existing head and adds no marker.

Both installation methods record one immutable `policy_change.activate` marker with reason `OWNER_ACTIVATED` in the same transaction as the selected policy revision. The marker has no operator, session or matched roles and grants no permission. Its position immediately follows the last evaluation covered by the old policy. An installed successor can only be proposed after that marker. This places each marker between its draft and the next installed draft.

Use `LocalAuthority::arbiter_policy_activation_receipt(&scope, revision)` to read the canonical receipt again. The owner must retain the [separate inventory digest](../../assurance/replay/README.md#detached-mission-and-policy-receipts) for independent replay. A legacy interval without a marker returns `None`. Preserve its original detached receipt because the proposal position alone cannot recover the activation time.

## Exact local approval and verified history

`LocalAuthority::approval` accepts a pinned proposal and verdict, the original proposal payload as the proposed local record, and its independently expected raw digest. An authenticated independent human can grant, deny or revoke the request. The originating operator can consume a current exact grant once. `verify_decision_history` uses a separate `decision.verify_integrity` permission to verify the hash chain through a chosen sequence and digest. The [decision records module](../../decision/records/) documents supported transitions and current authorization checks.

## Scheduled local evidence reads

`LocalAuthority::monitor` registers an approved and consumed local schedule under `intake.register_local_schedule`. Each tick requires the owner’s current `evidence.read` permission. A single writer transaction checks the scoped operator and session, applies the [monitoring profile](../../intake/monitoring/), and records the disposition.

## Recipient-owned N10 reviewer authority

`local::recipient_review::RecipientReviewAuthority` uses the N03 policy, session and evaluation logic in a separate recipient-owned database (SYRV). The recipient owner binds it to an existing P05 schema-2 inbox and pins a policy for the synthetic T04 scope. An owner-side SYNA database cannot substitute for either store.

| Step | Permission | What is recorded |
| --- | --- | --- |
| Initial review | `recipient.review.full` or `recipient.review.limited` | The actor, audience, exact intent, receipt and disposition |
| Correction | `recipient.correct.full` or `recipient.correct.limited` | An immutable successor on the same evidence |
| Supersession | `recipient.supersede.full` or `recipient.supersede.limited` | Explicit selection of a reviewed release version |
| Reliance | `recipient.reliance.activate.full`, `recipient.reliance.withdraw.full` or `recipient.reliance.inspect.full` | A full-audience activation, withdrawal or historical observation |

The initial review transaction derives the actor from the current session, checks the immutable P05 intent and receipt, and appends the authority evaluation, review and attempt together. Insert guards reject a review without a grant for the same audience and fixture scope. Policy replacement and session revocation use the same writer lock. The authenticated time comes from the N03 clock, independently of the synthetic event timestamp.

SYRV versions 1–4 introduce the four steps in order. The current opener verifies and upgrades supported earlier schemas. A review-only policy grants no correction or reliance permission. See the [release and recipient guide](../../release/README.md) for the separate receipt and acknowledgement rules, two-version history and withdrawal checks.
