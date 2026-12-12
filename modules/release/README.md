# Audience release and recipient decisions (N10)

Choose the profile that produced your files. Both run locally with synthetic data. They use different disclosure policies, stores and verification inputs.

| Profile | Entry point | Full audience | Limited audience |
| --- | --- | --- | --- |
| [Competition briefing](#local-competition-briefing) | `syneqis-feedback --out NEW_DIRECTORY` | Exact company briefing | Scope and withholding metadata |
| [T04 evidence](#publish-the-t04-evidence) | `syneqis-cli release-demo --out NEW_DIRECTORY` | Request, checkpoint and outcome | One request with two fields withheld |

## Supported snapshot versions

| Observer | Store and versions | Evidence it can establish |
| --- | --- | --- |
| `syneqis-effect-check` | SYNA 5–10 | The selected local decision and effect at the retained approval ledger sequence and tip |
| `syneqis-release-check` | SYNA 7–10 | T04 publication and projection against the owner’s original source, request, ledger and publication pins |
| `syneqis-feedback --replay-upgrade` | SYNA 9 | N12 briefing publication, including the approved projections and their receipt. No recipient history exists at this cut. |
| `syneqis-feedback` with or without `--replay-upgrade` | SYNA 10 | N12 briefing publication, recipient review, activation and subsequent withdrawal |
| N16 advisory feedback journal | SYNF 1 | Each feedback report through its exact journal position. Earlier bases without release observations remain unobserved. |

These ranges describe the accepted schema versions for each profile. The observer still checks its required tables, inputs and pins. Each closed SYNA file has its own whole-file SHA-256. Keep the original file and its pin even after an upgrade. Retain the same request, approval checkpoint and publication receipt when replaying the earlier decision. No observer grants permission to rely on an item.

## Follow the T04 records

| Step | Result and boundary |
| --- | --- |
| [Publish](#publish-the-t04-evidence) | Reservation and confirmation record an owner-side publication. Only the selected audience subtree belongs with that recipient. |
| [Verify and receive](#verify-and-receive-version-1) | A typed verifier receipt binds the package and inputs. The recipient keeps the original intent and receipt. A pending receipt cannot be acknowledged. |
| Acknowledge | A separate local acknowledgement identifies the received intent. It does not create trust, review, reliance or permission to resume. |
| [Review](#review-a-received-item) and [correct a review](#correct-a-review-of-the-same-evidence) | A correction appends a new disposition on the same evidence. The previous review remains readable. |
| [Publish version 2](#publish-a-corrected-version) and [select the successor](#receive-and-supersede-a-version) | A corrected source requires a new approved release and a separate receipt. Only explicit supersession changes the selected version. |
| [Activate or withdraw reliance](#activate-inspect-or-withdraw-reliance) | A separate authorized event determines scoped reliance on the eligible full-audience basis at a specified point in its history. |

Paths beginning with `tools/`, `modules/` or `crates/` refer to the source checkout. To replay the sequence from that checkout, set `install` to the absolute installation root, use the matching compiler and run `python3 -B tools/check_installed_research.py "$install"`. The suite supplies the individual demonstrations with their required inputs.

## Local competition briefing

The briefing profile accepts the exact canonical N12 report for the fixed
synthetic council workspace. Its separately approved action binds both audience
outputs. The full audience receives the original bytes. The limited audience
receives a fixed scope-only withholding record. Approval, reservation and
publication retain distinct native history.

`syneqis-cli briefing-release-demo --out DIR --evidence REPORT --evidence-sha256 PIN`
exercises this profile against the exact report produced by the local competition
fixture. A recipient distinct from the requester and signer reviews the actual
full projection, activates scoped reliance and separately withdraws it. Each
transition has its own N03 permission and append-only event. The first valid
recipient review adds the v10 briefing event table to the existing v9 authority
store under the same writer transaction. The old approval checkpoint is checked
again after reopening. The N16 observer independently binds the approved action,
published bytes and recipient history to the closed snapshot. It reports the
historical activation cut and the later withdrawal.

To retain the publication as it stood before recipient review, use
`syneqis-cli briefing-release-demo --retain-publication-snapshot --out DIR --evidence REPORT --evidence-sha256 PIN`.
The native fixture closes its connections after confirming publication and
saves the original v9 bytes as `publication-v9.sqlite3` in the owner-private
directory. The receipt includes `publication_snapshot_sha256`. Only the
working `authority.sqlite3` advances to v10. Both files stay with the owner.
The [feedback upgrade example](../intelligence/feedback/README.md#replay-a-publication-across-the-first-review)
checks both snapshots and keeps the original projections in place.

## Publish the T04 evidence

This profile uses the public D0 T04 synthetic producer. The
exact source cut from producer release `n10-fixture` is pinned and retained as
N04 evidence in the same source-system, tenant and workspace. No arbitrary
source cut or live business input is accepted.

The release planner prepares two deterministic D0 projections in memory. Both
use the same source identities and bounds. The full audience retains the
request, checkpoint and outcome; the limited audience receives only the
request, with its operation and configuration fields withheld. Common header
metadata and omission identities remain visible by design. The expected
synthetic case remains the same for both audiences.

The exact native proposal contains the original cut digest and each audience's
policy, expected-set and prepared manifest digests. The council and arbiter
lead to a separate synthetic human approval. One N06 local record consumption
commits the exact descriptor; retry recovers that same effect. A separate
authenticated `release.publish_local` command commits a reservation and then
revalidates the exact consumed request, original session, current signer,
producer contract, verdict and cited source before publication. Reservation
and confirmation are distinct append-only records. Publication holds the
same owner SQLite writer lock through the local file operation and exact
readback, and the previous reservation survives a failure to commit the
confirmation. Restart within the original active session can reconcile the
complete existing group without replacing it. Absent or changed completed
files are never regenerated silently. An unresolved group remains unresolved.

Run `syneqis-cli release-demo --out NEW_DIRECTORY`. The output directory is
owner-private. Only the individual `release/review-full` or
`release/review-limited` subtree is an audience artifact. Never distribute
the authority DB, source DB, source cut, approved plan or sibling audience
directory to a recipient. The owner-side independent checker uses the
existing standalone effect checker and D0 disclosure verifier with externally
retained pins. It does not report P05 acknowledgement, verified trust,
completeness, production authorization or external delivery.

The native `LocalAuthority` command governs release. The trusted owner controls the private destination parent and filesystem. Schema 7 introduced the publication tables. A matching digest alone cannot authorize publication. Recovery requires the original operator session, a live signer and a still-eligible approval. Preserve an ambiguous reservation and its files while reconciling it. Never turn an uncertain publication into a second request.

The owner-side checker takes the independently retained whole SQLite
snapshot pin, source cut, request, approval-ledger checkpoint and publication
receipt pin. It recomputes the exact two fixed audience policies, expected
sets, permitted source projections and omission/transform accounting. It
rejects extra files outside the manifest-controlled bundle as well as inside
it. The result covers publication provenance and the captured files. Recipient receipts have their own verification and intake steps below. Arbitrary audience policies, cross-session recovery and external transport are outside this profile.

## Independent fixture inventory

The owner-side checker additionally binds both audience policies, expected
sets, manifests and all disclosed member bytes to a frozen inventory
independently reconstructed from the pinned T04 cut. The reference
reconstruction is `python3 -B tools/replay_n10_projection.py SOURCE_CUT`
from a source checkout. It explicitly enumerates the expected three
events, both field policies, withheld records, payload digests, transforms,
and canonical manifest rather than importing exporter code. The installed
smoke test compares those independently calculated commitments with the
checker's frozen expectations and actual bytes.

The checker captures exactly the expected audience directory (including
its directory inventory) through descriptor-relative reads, rejects
unexpected or missing files/directories, symlinks, multiply linked files
and nonregular entries, and sends a private copy of the captured bytes to
the standalone verifier. The owner selects a trusted local parent and
retains the independent SQLite and ledger pins. The observation applies
only to the captured bytes, not future changes to the directory. Coverage
counts describe the three fixed fixture events; they do not establish
external origin trust, recipient acknowledgement, or general policy
qualification. The existing independent verification and negative tests
remain required.

## Verify and receive version 1

The `verify-n10-v1` route issues a typed v1 receipt.
It accepts only the two independently pinned public T04 packages and their
separately supplied policy, disclosure and expected-set documents. It uses
the frozen fixture clock 2030-01-02T09:31:00.000Z. The legacy R-017 profile
and its expected inputs are unchanged. Without an external handoff the
receipt is unverified for trust and the process returns 10. A supplied
handoff requires its own independently retained canonical wire SHA-256 pin.
The full audience can meet the finite fixture evidence checks; the limited
audience has two required records withheld and its coverage and checkpoint
link remain incomplete even with an accepted fictional handoff. No native
preimage replay, general authority, production trust or compliance result is
inferred.

`syneqis-cli n10-intake` receives the actual typed receipt and independently
retained canonical receipt digest, not a disclosure-only report. Use a
separate recipient-owned database. P05's original transaction, idempotency
and receipt-binding implementation is reused. Its explicit schema-2 profile
stores the canonical tuple (original NativeRef, audience, release lineage,
release version) in `key_json`; the original source reference is unchanged.
Both audiences use the same schema-2 database. The legacy schema-1 inbox
is not automatically converted or reinterpreted. The fixed release lineage
is `n10-t04-release`, version `1`. Replaying identical bytes returns the
original intent; changed verification inputs under that same key retain a
conflict observation. Use the [version 2 route](#receive-and-supersede-a-version) for corrected publications.

`syneqis-cli n10-local-ack` consumes a separately supplied typed Ack and
its canonical digest through the existing P05 acknowledgement gate.
Only RECEIVED can be acknowledged; PENDING cannot. The native record field
is restricted to the explicitly fictional `local-synthetic-<intent_id>`
identity. Acknowledgement is append-only, idempotent and distinct from review,
trust, correction, withdrawal and resume. This is not a partner-native
acknowledgement. The recipient authority records review and later changes separately.

From the source checkout, set `OWNER_DIR` to the output of `release-demo` and `REFERENCE_DIR` to a new directory. The following command computes ten expected typed receipts and verifies the two independent policy pins.

```sh
python3 -B tools/check_n10_intake.py --release "$OWNER_DIR/release" --work "$REFERENCE_DIR"
```

With `--cli "$install/bin/syneqis-cli"`, the observer also executes both real processes,
compares their receipts to the reference, opens the two audiences in the same
P05 inbox, exercises restart, conflict, substitution and acknowledgement
refusals, and independently reads back the SQLite records. The test
constructs fictional external trust/ack inputs; in actual operation the
separate custodian supplies these exact inputs and pins. The installed smoke
invokes this observer on the generated N10 release. No external traffic,
production credentials or partner writes are admitted.

### Receipt and inbox validation

The N10 typed store independently checks the fixed receipt profile, exact
external receipt pin and optional typed handoff/pin before preparing an
append. The validated row is carried into one transaction and consumed by
the append operation. The ordinary audience opener does not admit new
intents; direct transaction append without this checked basis is refused.
Legacy schema-1 behavior is unchanged. The native store also restricts
acknowledgements to the explicit synthetic local record identity. Legacy
review, correction and withdrawal entry points refuse the N10 namespace
until its own audience-bound reviewer authority is implemented. These are
defensive product API invariants under the existing trusted local process
and custodian assumptions, not isolation from malicious in-process code or
a substitute for independent receipt custody.

A schema-valid handoff without `valid_until`, or expiring at or before the
frozen observation clock, remains unverified for trust. Its actual pin
and pending intake are retained; it is not an invalid evidence package.

The schema-2 receiving database uses the separately frozen initializer
`crates/recipient/migrations/002_n10_intake.sql`, SHA-256
`9d9b473e2057fe77710d8cb2d33b687dd0536828e3a788c666b9266ddbb9695c`. The shared SQLite worker admits this exact additional script,
retaining both historical migration digests. The v1 schema is not migrated
or reinterpreted. Regression checks exercise both initializers, reject
altered script bytes, and reject opening either inbox under the other profile.

## Review a received item

The initial review command lives in the native `RecipientReviewAuthority`
inside N03 and consumes the checked P05 basis from
`crates/recipient/src/governed_review.rs`. The two explicit role permissions
are `recipient.review.full` and `recipient.review.limited`. The trusted
recipient owner selects the existing schema-2 inbox and separately pins the
recipient policy. The owner provisions current N03 sessions. The reviewer ID
is derived from the session, never supplied in a review request. A policy
replacement invalidates older sessions and each audience is evaluated
independently.

The fixed sibling `<inbox>.n10-review.sqlite3` is the recipient review ledger
and N03 authority database for this profile. SYRV schema 1 introduced the initial review tables. The current opener checks and upgrades supported earlier layouts through schema 4.
It binds the selected inbox's canonical path and device/inode. Aliases and
other database profiles are refused. The existing inbox is read-only during
review and still refuses legacy N10 review writes. Under the trusted local
owner/private-directory assumption, its version-1 intake row is immutable.
All current authority checks, review/attempt append and readback use one
recipient authority writer transaction. No reusable authorization finding
or caller-created typed Review is accepted by the write route.

An initial review is unique to the exact audience, release lineage/version
and immutable intake identity, with the fixed `n10-t04-required-events:v1`
binding. The supplied receipt digest must match the admitted receipt;
coverage and evidence status are recomputed. The full trusted fixture can
receive a scoped-support disposition; the limited and untrusted fixtures
cannot. Human disposition does not confer current reliance (UNKNOWN),
native assessment (null), formal closure or deployment correspondence.
The review document's event time is frozen for the synthetic fixture;
current session/policy evaluation uses the N03 SQLite clock. Retry by the
same currently authorized actor and exact request returns the original
review; another actor or a changed request records a conflict.

`n10-review-demo` is an installed synthetic witness, not a production
login or partner operation. The independent installed observer
`tools/check_n10_review.py` supplies two pinned reviewer policies and
actual P05 receipts, then independently reads the review/authority history.
It tests positive and denied requests, cross-audience substitution,
revocation, current policy replacement, exact retry, concurrent submission,
incomplete/untrusted evidence and legacy direct-write refusal. Existing
The P05 inbox and acknowledgements remain unchanged. Review history lives in a separate recipient authority database.

## Correct a review of the same evidence

SYRV schema 2 is additive: the entire schema-1 inventory (including the
initial review insert guard) is checked before upgrade; its records are
unchanged. The native correction command uses the same recipient authority
and writer transaction, with separate explicit permissions
`recipient.correct.full` / `recipient.correct.limited`. Old review-only
policies confer no correction authority. Current policy replacement and
revocation are serialized by the same authority writer lock.

Each request names the exact audience, intent, admitted receipt and pin,
predecessor review ID and independent digest, new human disposition and
reason. The original reviewer need not be the correcting reviewer: the
correcting actor must hold the explicit current audience correction
permission. That policy choice is limited to this synthetic profile.
The command reconstructs the original review and all retained successors
against the immutable P05 basis and their retained authority/request
records before appending. The review ID is deterministic over the intent,
binding, predecessor ID, predecessor digest and sequence. One direct
successor is permitted per predecessor. An exact historical retry returns
that successor after current authorization, without moving the head; a
changed non-head request records a conflict. The fixed fixture permits up
to 64 corrections; exceeding this bound refuses instead of truncating
history. The synthetic review event clock is strictly ordered separately
from the actual N03 evaluation clock.

The initial review, receipt, acknowledgement, trust, coverage, evidence
status and claim ceilings are not overwritten. A corrected disposition
cannot promote incomplete or unverified evidence, and current reliance
remains UNKNOWN. The legacy P05 mutation interface stays closed.

The installed `n10-correction-demo` receives the earlier actual P05
receipts and independently constructed prior-review pins. Its separate
observer `tools/check_n10_correction.py` checks the earlier 24-case
initial review witness first, then 24 correction attempts with four
successors across the full/limited/untrusted cases. It verifies competing
concurrent requests, restart, exact historical retry, cross-audience
predecessor substitution, policy refusal, no evidence promotion and
immutability of the prior rows. Native regressions exercise expiry,
injected transaction failure and the additive schema upgrade.

## Publish a corrected version

The fixed T04 source correction retains the original refused request,
checkpoint and outcome at native version 1. In the existing source
database, `fixture-correct-t04` requires the exact original cut and its
pin, validates the original stored rows, computes a corrected native
request preimage (configuration cfg-b rather than cfg-a), and atomically
appends the three native version-2 rows at positions 4–6. The original
historical event time and foreign-workspace refusal survive; the
correction limitation explicitly records that no new execution occurred.
No grant, claim, reservation, mock call or execution is created by the
source correction. Ordinary fixture writes and historical reads retain
their v1 contract; exact correction retry returns the same cut. Both
source pins and the source limitation transformation are independently
reconstructed in `tools/replay_n10_v2.py`.

The owner-local v2 release plan binds the corrected cut, both independently
frozen audience projections, the lineage and the actual v1 request,
approved descriptor and durable publication receipt commitments.
`LocalAuthority::release` retains all existing current authorization,
signer, producer and exact-action checks. It additionally checks the
historical prior approved effect, exact original source, publication
receipt and intact prior group before reserving or publishing v2. A
different request cannot reserve another successor for the same exact
predecessor plan. Missing prior files are not regenerated. This is a
bounded owner publication link, not recipient supersession.

`syneqis-cli release-version-demo --out NEW_DIRECTORY` exercises both
versions through the same native mission/approval/publication database,
with a separately attached corrected evidence reference and new approval.
The old publication remains intact. The independent installed observer
checks both source cuts, the exact approved plan and publication records,
and both owner-local effects. `verify-n10-v2` accepts only the new fixed
expected/manifest/policy pins and returns the existing typed v1 receipt
shape. The full audience with eligible fictional trust can satisfy the
finite checks; limited coverage remains incomplete. The old v1 receipt
profile and P05 admission remain unchanged and refuse v2 substitution.

A source correction or publication does not authorize execution or establish recipient acceptance. The recipient selects a successor in a separate transaction.

### Check the corrected publication

The versioned observer shares the descriptor-relative capture implementation
of the installed v1 release checker. It supplies independently reconstructed
inventories, compares exact captured bytes, refuses links, special files
and surplus names, and stages private checked copies for further verifier
and recipient observation. Both corrected audiences exercise the original
eight adverse cases plus an extra unmanifested FIFO.

For this fixed T04 scope and lineage, the independently pinned corrected
source cut identifies logical release version 2. Existing schema-7 immutable
evidence and reservation authority records encode the slot. The native
writer transaction checks that slot independently of the action digest,
and rejects a second reservation even when its v1 predecessor was genuinely
approved and published under a different request. This retains historical
v1 behavior and avoids retroactive schema reinterpretation. An ambiguous
existing slot fails closed. A new native race test uses two real v1
publications and different v2 descriptors; only one successor can reserve
and publish, with exact retry.

## Receive and supersede a version

The explicit `n10-intake-v2` and `n10-local-ack-v2` routes select a
separate fixed version-2 receipt profile and native source reference.
The existing schema-2 P05 inbox supports all four audience/version
keys without a schema migration; the old v1 routes do not admit v2.
A new receipt is independently admitted, not inherited from its
predecessor. A v2 intake may arrive without a prior v1 intake; that is
not supersession. Same-version receipt substitutions remain conflicts,
and a separate local acknowledgement is required for each received
version. A pending limited or untrusted receipt cannot be acknowledged.

Native current review and correction commands take an explicit release
version. Version 1 retains the original API, identity, evidence binding,
request commitments and event times; version 2 uses
`n10-t04-required-events:v2` and its own ordered synthetic review clock.
No review or correction automatically changes source-version selection,
evidence status, assessment or reliance. Existing review/correction
permissions remain audience-scoped; the version is bound to the exact
intent and receipt rather than inferred from the receipt.

SYRV schema 3 is additive to the exact checked schema 2. Supersession
is a separate native operation requiring current
`recipient.supersede.full` or `recipient.supersede.limited` authority,
the fixed same-audience v1 and v2 intents, both exact receipt pins, both
current reviewed heads, and eligible successor origin trust under the
bounded fixture. The event and authority/attempt records commit together.
A reviewed incomplete limited successor may be explicitly selected,
but it remains incomplete and pending. An untrusted successor is
refused. The original source selection event is unique to the pair;
exact currently authorized retry returns its original bytes and
authority position, while altered requests conflict. No existing row
is rewritten. Subsequent corrections are separate historical events;
the supersession records the heads as they were at its authority
position, not an automatically updated reliance judgment.

The recipient event does not itself independently authenticate the
owner's publication: that field remains NOT_ASSESSED. The v2 verifier
and installed owner-side publication observer have their own bounded
contracts. The new installed recipient observer reconstructs the
versioned identity, actual receipt, acknowledgement, review and
supersession records across the two audiences. It also checks
untrusted-origin refusal, cross-version substitutions, concurrency,
restart, direct reuse of consumed authority and immutable history.
Supersession alone leaves reliance unknown. Activation and withdrawal use the separate full-audience operations below.

The versioned recipient observer now reconstructs each initial review and
correction request, including the selected route version, exact offered
intent, receipt and predecessor commitments, human disposition and reason.
It independently reconciles every creation, retry and refusal with its
durable request digest, authority position, actor, permission, scope,
policy generation and policy digest, and original session interval.
Eleven targeted mutations of a disposable SQLite backup must be refused
by the same observer. The real append-only records remain untouched.
Versioned receiving uses the privately captured publication copies.

## Activate, inspect or withdraw reliance

The pure preparation and replay contract lives in
`crates/recipient/src/governed_review/reliance.rs`. Preparation is
read-only: the exact admitted full-audience receipt, eligible fictional
trust handoff and independent pin, supported-scoped review and pin, and
actual durable synthetic acknowledgement and pin must agree. The P05
readback captures the immutable intent and acknowledgement in one
schema-checked read transaction. No existing P05 table is changed.

The synthetic evaluation cut is 2030-01-02T09:37:00.000Z; validity ends
at the earlier of handoff expiry and 2030-01-02T09:40:00.000Z. These are
fixture data times, not real N03 authentication time or an assertion of
operational trust.

The pure reducer accepts strictly ordered, bounded facts in the selected
authority-position prefix. Receipt, acknowledgement, review and
supersession alone remain UNKNOWN. Positive scoped reliance requires
an explicit activation of the eligible current reviewed basis; v2 also
requires the exact supersession pin. Review correction, outgoing
supersession and expiry stale an activation without rewriting it.
Withdrawal targets an exact prior activation and basis; withdrawing an
old activation does not withdraw a newer one. A protective withdrawal
can prohibit first activation of a never-activated eligible current
reviewed basis, without inventing an activation. The same review cannot
be reactivated; a genuinely new reviewed basis still needs explicit
authorization. Later history outside a historical cut is not evaluated.

The transaction implementation lives in
`modules/authority/identity/src/local/recipient_review/reliance.rs`.
SYRV schema 4 is additive to the exactly checked schemas 1–3. The
recipient-owned N03 authority and reliance event/attempt rows use the
same writer transaction. The native API exposes separate permissions:
`recipient.reliance.activate.full`, `recipient.reliance.withdraw.full`
and `recipient.reliance.inspect.full`. Protective withdrawal uses the
withdraw permission, not an activation permission. Each accepted write
reconstructs the historical review chain, source selection, receipt,
trust, acknowledgement and basis commitments and the relevant
authenticated authority evaluations. A reauthorized identical retry
returns its original event without reactivation. Refusals retain their
attempt, while transactional failures roll back evaluation, event and
attempt together. Historical inspection is itself authenticated and
cannot inspect a cut after its own authority evaluation.

The installed `n10-reliance-demo` is a synthetic end-to-end witness,
not a public operational API or permission. The independent
`tools/check_n10_reliance.py` observer derives its expectations from
actual v1/v2 admitted receipts, separately pinned trust, durable
acknowledgements and a pinned policy. It reconciles 17 attempts, seven
events, 16 observations and six adverse mutations of a disposable
database copy; native tests cover transaction rollback, concurrent
activation/retry, restart, expiry, withdrawal and v3 migration.
Existing observers retain their earlier case inventories and must find
zero new reliance records before this explicit witness.

### Scope of the observation

The recorded state concerns one synthetic full-audience basis at a specified point in time. It cannot establish production permission, independent authentication of the publication, a partner assessment or product qualification. The profile assumes a trusted local owner. Arbitrary database administrator changes, rebinding a restored inbox, additional audiences, later release versions and live partner operation require separate controls.
