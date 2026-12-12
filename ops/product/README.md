# Installation checks and recovery

Choose a procedure by the state you need to recover. Keep the source data, expected digests and recovery output in separate locations. Write each attempt to a fresh directory so a failed attempt leaves earlier records available for review.

| Goal | Required evidence | Result |
| --- | --- | --- |
| [Check the installation](#verify-the-extracted-files) | Expected Git commit and independently retained two-build receipt | File inventory and optional replay observations |
| [Move a record store](#prepare-a-native-record-upgrade-and-rollback) | Two audited installations and a pinned record history | Candidate database, prior backup and rollback receipt |
| [Recover authority and configuration](authority-recovery.md) | Audited install, fixed scope, slot, selection head and decision checkpoint | Closed database copy and verified history |
| [Recover evidence and case history](#replay-the-p05-and-i01-recovery-boundaries) | Verified recipient inbox, evidence ledger, authority and custody records | Verified receipt reuse and explicit transfer to a fresh location |

The Python commands that begin with `ops/product/` run from the matching **source checkout**. Installed commands live under `$INSTALL_TREE/bin/`. Run the examples with that directory on `PATH`. Do not use a copy of an open SQLite main file as a backup. It can omit committed changes in the write-ahead log (WAL).

## Probe a local volume

Use a writable directory on each intended publication or storage volume, outside the installed files. Set a site-specific minimum free-space budget in bytes if one is needed.

```sh
syneqis-check-host --directory "$VOLUME" --minimum-free-bytes "$FREE_BYTES"
```

The probe uses a temporary subdirectory. It checks Linux and glibc, procfs, Python, SQLite STRICT tables, isolated WAL reads, cross-process writer exclusion and atomic publication with destination collision protection. It records both interpreter versions and available space. The free-space check reports a point-in-time measurement and reserves no capacity.

## Verify the extracted files

Set `REVISION` to the expected full Git commit, `RETAINED_RECEIPT` to the operator's independent two-build receipt and `INSTALL_TREE` to the absolute installation root. The checker reconstructs the manifest from Git and the receipt, checks files, modes and hashes, and verifies the bundled receipt when present. Omit `--replay` for an inventory-only check. Use the matching toolchain when running the source-side procedure.

```sh
python3 -B ops/product/check_install.py \
  --revision "$REVISION" \
  --receipt "$RETAINED_RECEIPT" \
  --install "$INSTALL_TREE" \
  --replay
```

Supply `--wire-archive "$WIRE_ARCHIVE"` for an installation containing the owner-staged v1 schemas. The checker validates the archive pin in the selected commit and resolves the schema references using the existing schema staging tool.

With `--replay`, the command reads the three public test cases from the selected commit. It uses the installed executables to trace a refused synthetic request through export and independent inspection, verify disclosure after removing the producer state, and check duplicate import, conflict and recovery from a SQLite backup. The tests run in disposable local storage and the command rechecks the installation afterwards. Compare the three `replayed_cases` entries with the expected recovery paths.

Use a reviewer-controlled installation tree and receipt. The JSON observation names the commit, tree, receipt digest and cases observed. The two-build receipt and these public install observations support development replay. The frozen private schedule comparison and independent product qualification retain their own evidence records.

## Prepare a native-record upgrade and rollback

Metadata inputs are limited to 1 MiB. The main database, each SQLite sidecar and the logical backup have a 256 MiB limit each. The backup checks available space, uses a 15-second progress budget and validates SQLite integrity and foreign keys before publication. A busy or oversized source, interrupted backup or failed validation leaves the original store available. No partial candidate is published.

Audit the two staged installs using `check_install.py`, and retain the SHA-256 of each checked install manifest. Use an existing native-record database with the intended checkpoint digest recorded separately. Both releases need the installed `record-checkpoint` and `record-restore` commands. Run the cutover check while writes to the prior record store are paused.

```sh
syneqis-native-record-upgrade upgrade \
  --prior-install "$PRIOR_INSTALL" \
  --prior-manifest-sha256 "$PRIOR_MANIFEST_SHA256" \
  --candidate-install "$CANDIDATE_INSTALL" \
  --candidate-manifest-sha256 "$CANDIDATE_MANIFEST_SHA256" \
  --database "$PRIOR_DATABASE" \
  --checkpoint-sha256 "$RETAINED_CHECKPOINT_SHA256" \
  --out "$PREPARED_DIRECTORY"
```

The command rechecks both install trees against their manifest pins. It captures a consistent SQLite backup of the prior store, tests candidate restoration and retry, and publishes `records.sqlite`, `prior-records.sqlite` and `upgrade-receipt.json` together in a fresh directory. Compare the observed row count and checkpoint digest with the retained record. Keep the printed `receipt_sha256` for rollback.

```sh
syneqis-native-record-upgrade rollback \
  --prior-install "$PRIOR_INSTALL" \
  --prior-manifest-sha256 "$PRIOR_MANIFEST_SHA256" \
  --prepared "$PREPARED_DIRECTORY" \
  --upgrade-receipt-sha256 "$RETAINED_UPGRADE_RECEIPT_SHA256" \
  --out "$ROLLBACK_DIRECTORY"
```

Rollback checks the retained upgrade receipt, backup bytes and native-record checkpoint. The prior release restores a fresh `records.sqlite` and writes `rollback-receipt.json`. The operator selects that database with the prior release after reviewing the observation. The candidate database can retain records written after the cut for separate reconciliation. The original, candidate and rollback stores have separate paths. Configuration, authority, decision and recipient ledgers require their own migration and recovery evidence.

## Replay the P05 and I01 recovery boundaries

Run this witness from the source checkout against a matching staged install. Supply the independently retained install-manifest SHA-256. Put the exact Rust compiler build recorded in the release receipt on `PATH`. The fixture links the installed Rust libraries, so use the same compiler distribution even if another distribution reports the same Rust version and commit.

```sh
python3 -B ops/product/check_governance_recovery.py \
  --install "$INSTALL_TREE" \
  --manifest-sha256 "$INSTALL_MANIFEST_SHA256"
```

The witness uses the installed producer, verifier, recipient CLI and governance CLI to create two admitted source versions and five linked governance events. It pauses its disposable writers while backing up all three SQLite stores and compares the closed backups with independent logical cuts. Main-file-only copies serve as adverse controls for the committed WAL data. A fresh P05 copy must reuse the exact two intake receipts. The archive retains the exact former I01 history and its authority observations. The installed I01 service refuses the relocated archive and still reads its originally bound history. The witness verifies both semantic reconstruction in a fresh ledger and an authorized custody transfer that retains exact event bytes and positions, then continues the native workflow. The section “Restore a local custody cut” in `share/syneqis/evidence-governance/README.md` in the archive or `product/evidence_governance/README.md` in the checkout describes the recovery command.
