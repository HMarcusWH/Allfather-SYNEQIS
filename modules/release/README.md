# N10: bounded audience-scoped release

This first native slice uses the existing public D0 T04 synthetic producer. The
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

The pure preparation and low-level local I/O APIs are not authority
interfaces; the native LocalAuthority command governs the release workflow.
The trusted owner controls the private destination parent and filesystem.
The new schema-7 tables are additive to the admitted schema-6 store. A
matching digest alone does not grant release authority. This first profile
requires the same original operator session and live signer and a still
eligible approval. Recovery after the authorization window expires is not
automatically a new permission. Do not retry ambiguous publication as a new
request or delete existing material to make it pass.

The owner-side checker takes the independently retained whole SQLite
snapshot pin, source cut, request, approval-ledger checkpoint and publication
receipt pin. It recomputes the exact two fixed audience policies, expected
sets, permitted source projections and omission/transform accounting. It
rejects extra files outside the manifest-controlled bundle as well as inside
it. This checks persisted publication provenance and the captured files;
it is not recipient acknowledgement, proof of current reliance or A07
qualification. Arbitrary audience policies, cross-session recovery,
P05 recipient receipts and external transport remain open.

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

## P05 receiving profile: first N10 slice

A distinct `verify-n10-v1` route now issues the existing typed v1 receipt.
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
conflict observation. New release versions and predecessor adoption are
not yet implemented.

`syneqis-cli n10-local-ack` consumes a separately supplied typed Ack and
its canonical digest through the existing P05 acknowledgement gate.
Only RECEIVED can be acknowledged; PENDING cannot. The native record field
is restricted to the explicitly fictional `local-synthetic-<intent_id>`
identity. Acknowledgement is append-only, idempotent and distinct from review,
trust, correction, withdrawal and resume. This is not a partner-native
acknowledgement. R06's authorized audience-specific review, supersession,
withdrawal, and release-version correction lifecycle remain open.

The public development reference and installed observer are in
`tools/check_n10_intake.py`. The reference-only invocation computes ten
expected typed receipts and verifies the two independent policy pins:

```sh
python3 -B tools/check_n10_intake.py --release OWNER_DIR/release --work NEW_REFERENCE_DIR
```

With `--cli INSTALLED/bin/syneqis-cli` it executes both real processes,
compares their receipts to the reference, opens the two audiences in the same
P05 inbox, exercises restart, conflict, substitution and acknowledgement
refusals, and independently reads back the SQLite records. The test
constructs fictional external trust/ack inputs; in actual operation the
separate custodian supplies these exact inputs and pins. The installed smoke
invokes this observer on the generated N10 release. No external traffic,
production credentials or partner writes are admitted.

### Receiving-boundary hardening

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
