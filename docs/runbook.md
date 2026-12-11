# Local handoff and independent verification

Use this runbook for the original D0 synthetic T01 and T04 producer cases and the R-017 review fixture. For the 0.1.0 distribution, start with [installation](product-install.md) and the [standalone walkthrough](installed-development-build.md).

| Route | Inputs and result |
| --- | --- |
| [Public record trace](#inspect-one-exported-record) | A source checkout and the two built binaries suffice. The test creates synthetic records and verifies their identities after export. |
| [Disclosure check](#check-a-disclosed-bundle-against-a-retained-manifest-digest) | A bundle, policy and independently retained manifest digest check the selected disclosure. |
| [R-017 handoff](#exercise-the-r-017-handoff) | The coordinator supplies the engineering kit, reviewed build identity and designated filesystems for this fixed profile. |
| [Versioned audience release](../modules/release/README.md) | The N10 examples use separate verifier profiles and typed receipts for each audience and release version. |

Keep the producer database, recipient inbox, exported files and independently held verification inputs in their respective locations.

## Build the two executables

From the product checkout, use the locked Rust/Cargo 1.85.1 x86-64 GNU/Linux toolchain. Run the verifier as a separate process. The verifier executable links only its own library and wire. The CLI uses the [versioned product workspace](../build/product-workspace-v1.json).

```sh
cargo build --release --offline --frozen --target x86_64-unknown-linux-gnu -p syneqis-verifier --bin syneqis-verifier
cargo build --release --offline --frozen --target x86_64-unknown-linux-gnu -p syneqis-cli --bin syneqis-cli
CLI="$PWD/target/x86_64-unknown-linux-gnu/release/syneqis-cli"
VERIFIER="$PWD/target/x86_64-unknown-linux-gnu/release/syneqis-verifier"
```

## Inspect one exported record

Run this command on an exported directory with the source record’s six-field NativeRef saved as JSON in `IDENTITY`. The verifier reads the bundle once and checks manifest membership, scope, identity and disclosed integrity before returning the matching record. Its output contains the full `source_ref`, the SHA-256 of the exact member bytes (`sha256-raw-v1`) and the SHA-256 of the canonical disclosed payload (`syneqis-wire-v1`). Compare these observations with the producer record and the intended disclosure. Origin, expected coverage and review require their own verification inputs.

```sh
"$VERIFIER" inspect-record --bundle "$BUNDLE" --identity "$IDENTITY"
```

A matching record returns exit 0. An absent identity or invalid package returns exit 20 with a diagnostic. The public process test builds its own synthetic inputs. After building both binaries as above, run it from the checkout.

```sh
python3 -B tests/test_public_record_trace.py
```

## Store and inspect an immutable native revision

On the local Linux host, set `DB` to a dedicated product record store, `IDENTITY` to a JSON file containing the six-field NativeRef and `PAYLOAD` to the file to preserve. The CLI accepts bounded binary payloads. Record import retains the exact input bytes, including the original spelling of the reference. Repeating both files returns the existing revision. Different bytes under an existing identity cause a conflict. A new native version gets its own position in import order.

```sh
"$CLI" record-import --db "$DB" --identity "$IDENTITY" --payload "$PAYLOAD"
"$CLI" record-inspect --db "$DB" --identity "$IDENTITY"
```

Inspection opens the store read-only and returns its position, six-field identity, byte count and the raw SHA-256 of each retained file. A differently formatted selector resolves the same identity. The Rust `RecordStore::import` API imports a batch in one transaction. The [process tests](../tests/test_native_record_store.py) exercise retries, a conflict, a backup restored to another file and a synthetic producer envelope.

## Check a disclosed bundle against a retained manifest digest

The standalone verifier accepts the canonical manifest SHA-256 and the disclosure policy that the recipient obtained separately. Use the lowercase `bundle_digest.hex` from the retained export receipt or another independently recorded manifest digest. The profile reads one bounded capture and checks its binding to that digest, the policy, audience, member bytes, record identities and disclosed payloads. It accepts transform version 1 and requires the exporter’s exact `POLICY_FIELD` marker for payload fields outside the allow-list.

```sh
"$VERIFIER" verify-disclosure-v1 --bundle "$BUNDLE" --disclosure "$DISCLOSURE" --manifest-sha256 "$MANIFEST_SHA256"
```

Exit 0 reports the profile name, canonical manifest and policy digests, member count and whether the captured members contain all declared link targets. A scoped export can omit a link target and still pass its disclosure check. An invalid binding, disallowed disclosure or inconsistent member returns exit 20. The report establishes the disclosed bytes under the supplied inputs. Source origin, expected coverage and an R-017 review receipt require their own evidence.

## Install the wire schemas in a release

For a complete product build, supply `--wire-archive` during [staging](product-install.md#stage-an-existing-build-manually) so the install manifest includes the schemas. The following command prepares a separate schema tree for engineering checks. Do not add files to a completed installation.

On the Linux build host, set `ARCHIVE` to the operator-supplied v2.2 build ZIP and `RELEASE_ROOT` to the release being assembled. The packet index pins the source archive and names the fifteen files installed under `schemas/v1`. Run the staging command from the checkout.

```sh
mkdir -p "$RELEASE_ROOT/schemas"
python3 -B tools/stage_wire_schemas.py --archive "$ARCHIVE" --output "$RELEASE_ROOT/schemas/v1"
```

The command checks the fourteen contract schemas and their shared definitions, resolves their references locally, and publishes the complete directory in one operation. Its JSON output records the archive SHA-256, each installed file’s SHA-256 and the number of resolved references. Keep this output with the build evidence. An existing destination causes the command to fail. Installed consumers can read the schemas offline without the source archive. The release owner controls distribution of the staged files.

## Exercise the R-017 handoff

Set `PACKET` to the extracted engineering kit. Set `INPUT` to a new directory name for the independent fixture inputs. Set `BUNDLE` to a new directory name on the adopted publication filesystem, `INBOX` to a fresh recipient database on the adopted storage filesystem, and `RECEIPT` to a new local file in a trusted working directory. The fixture input helper obtains the expected set, clock and trust bindings from the pinned engineering releases. It checks the source and package digests before preparing the inputs.

```sh
python3 -B "$PACKET/operator_inputs.py" --out "$INPUT"
"$CLI" export --snapshot "$INPUT/complete-snapshot.json" --disclosure "$INPUT/disclosure.json" --expected "$INPUT/expected.json" --out "$BUNDLE"
AT=$(cat "$INPUT/as-of.txt")
"$VERIFIER" --bundle "$BUNDLE" --expected "$INPUT/expected.json" --policy "$INPUT/policy.json" --as-of "$AT" --disclosure "$INPUT/disclosure.json" --trust "$INPUT/complete-trust.json" > "$RECEIPT"
"$CLI" review --bundle "$BUNDLE" --receipt "$RECEIPT" --expected "$INPUT/expected.json" --policy "$INPUT/policy.json" --trust "$INPUT/complete-trust.json" --at "$AT" --verifier-release syneqis-d0-verifier-2.4 --subject "$INPUT/subject.json" --db "$INBOX"
```

The first intake of the complete, independently trusted fixture returns `CREATED` and `RECEIVED`. Repeating the final command in a fresh process returns EXISTING with the same intent and receipt digest. With the omitted-review fixture, use its matching snapshot, trust file, a fresh destination and a fresh database. The verifier exits 10 with a receipt and intake stays PENDING. Exit 20 returns a diagnostic. Acknowledgement and an explicit reviewer disposition require their own durable records. The native partner receipt remains pending.

## Replay the two producer cases and recipient lifecycle

A07 runs the engineering packet on the recorded integration base and submitted revision. Supply the designated directories for the publisher and SQLite storage. This command builds both binaries from the selected commits, runs fixture, export, the separate verifier and review, and writes new diagnostic evidence. The listener observes a real local callback and opens the producer database while the callback is blocked. The SQLite readbacks cover process restarts, rollback, replay, acknowledgements, corrections and withdrawal.

```sh
python3 -B "$PACKET/handoff.py" candidate --repo "$PRODUCT" --base "$BASE" --revision "$REVISION" --publication-parent "$EXPORT_FS" --storage-parent "$INTAKE_FS" --out "$OBSERVATIONS"
```

T01 records one claim, one reservation, one callback and one accepted outcome. T04 records zero of each, with an explicit wrong-workspace refusal. Their scoped exports disclose one request apiece. Their expected sets fall outside the pinned R-017 verifier profile, which returns a binding diagnostic. The independent reviewer retains the source observations, exported bytes, verifier receipts or diagnostics and recipient readbacks with the build identity. Full qualification requires the remaining scenario matrix, independent clean-host egress observation and separate native review.

### Recover an interrupted synthetic reservation

Run `cargo test --frozen --offline -p syneqis-cli --bin syneqis-cli interrupted_reservation_reopens` to exercise the public producer API against SQLite. The test closes the original owner after callback entry and before a durable observation, reopens the store and calls `run_fixture_attempt` followed by `record_outcome`. Independent SQLite readback shows one reservation and one immutable `UNKNOWN` outcome linked to it. A second recovery returns the same bytes. The unattended fixture command exits 20 with `INVALID_TRANSITION` and leaves the stored rows intact. The durable prefix alone cannot establish whether the first producer has stopped.

### Observe revocation before a fixture claim

Run the following check after building the CLI. An independent SQLite connection supplies a synthetic revocation on the matching fixture grant. The ordinary scoped request then records `EXECUTION_GRANT_REVOKED` at `SCOPE_CHECK`, with zero dispatch claims, reservations, callbacks or accepted outcomes. A second process returns the same snapshot. If the grant was revoked after a recorded acceptance, replay returns the original observation and performs no further callback.

```sh
python3 -B tests/test_public_revoked_fixture.py
```

This exercises the pre-claim boundary of T07 using the existing T01 request. The snapshot retains that request’s case ID. The test supplies a persisted lifecycle state and models no authenticated revocation service.

## Development and independent review

Keep each candidate commit, executable digest and raw observation in the private development handoff. The frozen candidate observer verifies internal behavior on the identified local Linux profile. Reproduce the release from its recorded Git tree and locked inputs, then transfer a private review package to SYNEQIS for independent verification. Partner acceptance is recorded only from the actual partner disposition. Keep fixture databases, unpublished observations, private mirrors and reviewer inputs outside Git.
