# SYNEQIS local handoff

This release covers synthetic T01 and T04 producer cases and the R-017 review fixture. Keep the producer database, recipient inbox, exporter output and independently owned verification inputs in their designated locations. Obtain the engineering packet, reviewed build identity and adopted filesystems from the coordinator.

## Build the two executables

From the product checkout, use the locked Rust/Cargo 1.85.1 x86_64 GNU/Linux toolchain. Keep the verifier in a separate process. The CLI's four direct libraries are source, export, recipient and wire. The verifier links only its own library and wire.

```sh
cargo build --release --offline --frozen --target x86_64-unknown-linux-gnu -p syneqis-verifier --bin syneqis-verifier
cargo build --release --offline --frozen --target x86_64-unknown-linux-gnu -p syneqis-cli --bin syneqis-cli
CLI="$PWD/target/x86_64-unknown-linux-gnu/release/syneqis-cli"
VERIFIER="$PWD/target/x86_64-unknown-linux-gnu/release/syneqis-verifier"
```

## Exercise the R-017 handoff

Set `PACKET` to the extracted engineering kit. Set `INPUT` to a new directory name for the independent fixture inputs. Set `BUNDLE` to a new directory name on the adopted publication filesystem, `INBOX` to a fresh recipient database on the adopted storage filesystem, and `RECEIPT` to a new local file in a trusted working directory. The fixture input helper obtains the expected set, clock and trust bindings from the pinned engineering releases. It checks the source and package digests before preparing the inputs.

```sh
python3 -B "$PACKET/operator_inputs.py" --out "$INPUT"
"$CLI" export --snapshot "$INPUT/complete-snapshot.json" --disclosure "$INPUT/disclosure.json" --expected "$INPUT/expected.json" --out "$BUNDLE"
AT=$(cat "$INPUT/as-of.txt")
"$VERIFIER" --bundle "$BUNDLE" --expected "$INPUT/expected.json" --policy "$INPUT/policy.json" --as-of "$AT" --disclosure "$INPUT/disclosure.json" --trust "$INPUT/complete-trust.json" > "$RECEIPT"
"$CLI" review --bundle "$BUNDLE" --receipt "$RECEIPT" --expected "$INPUT/expected.json" --policy "$INPUT/policy.json" --trust "$INPUT/complete-trust.json" --at "$AT" --verifier-release syneqis-d0-verifier-2.4 --subject "$INPUT/subject.json" --db "$INBOX"
```

The first intake of the complete, independently trusted fixture returns CREATED and RECEIVED. Repeating the final command in a fresh process returns EXISTING with the same intent and receipt digest. With the omitted-review fixture, use its matching snapshot, trust file, a fresh destination and a fresh database. The verifier exits 10 with a receipt and intake stays PENDING. Exit 20 returns a diagnostic. Acknowledgement and an explicit reviewer disposition require their own durable records. The native partner receipt remains pending.

## Replay the two producer cases and recipient lifecycle

A07 runs the engineering packet on the recorded integration base and submitted revision. Supply the designated directories for the publisher and SQLite storage. This command builds both binaries from the selected commits, runs fixture, export, the separate verifier and review, and writes new diagnostic evidence. The listener observes a real local callback and opens the producer database while the callback is blocked. The SQLite readbacks cover process restarts, rollback, replay, acknowledgements, corrections and withdrawal.

```sh
python3 -B "$PACKET/handoff.py" candidate --repo "$PRODUCT" --base "$BASE" --revision "$REVISION" --publication-parent "$EXPORT_FS" --storage-parent "$INTAKE_FS" --out "$OBSERVATIONS"
```

T01 records one claim, one reservation, one callback and one accepted outcome. T04 records zero of each, with an explicit wrong-workspace refusal. Their scoped exports disclose one request apiece. Their expected sets fall outside the pinned R-017 verifier profile, which returns a binding diagnostic. The independent reviewer retains the source observations, exported bytes, verifier receipts or diagnostics and recipient readbacks with the build identity. Full qualification requires the remaining scenario matrix, independent clean-host egress observation and separate native review.

## Development and independent review

Keep each candidate commit, executable digest and raw observation in the private development handoff. The frozen candidate observer verifies internal behavior on the identified local Linux profile. Reproduce the release from its recorded Git tree and locked inputs, then transfer a private review package to SYNEQIS for independent verification. Partner acceptance is recorded only from the actual partner disposition. Keep fixture databases, unpublished observations, private mirrors and reviewer inputs outside Git.
