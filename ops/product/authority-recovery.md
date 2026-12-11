# Restore an owner-held authority and configuration cut

Use the authority recovery command with a local fixture or an offline database provided by its owner. Retain the audited installation manifest digest and the expected cut separately from the input database. The native checker verifies the exact current authority schema, a configuration selection chain and a pinned local decision ledger. The observation includes version and digest metadata for that chain. The snapshot itself remains in an owner-private directory.

The checkpoint is a closed JSON object. Set `schema` to `syneqis-authority-recovery-checkpoint/v1` and provide `scope`, `slot`, `selection_head_sha256`, `decision_sequence` and `decision_tip_sha256`. Scope contains `source_system`, `tenant` and `workspace`. Each local authority store is bound to the single scope of its original policy. Keep separate authority stores for separate scopes. The digest supplied to the command covers the exact checkpoint bytes. Use the same audited installation for snapshot and restore.

See [installation checks and recovery](README.md) to select the correct store. This profile covers up to 1,024 selected versions and a 256 MiB SQLite database. It verifies every decision entry through the pinned ledger tip within the native checker timeout.

```sh
syneqis-authority-recovery snapshot \
  --install "$INSTALL_TREE" --manifest-sha256 "$INSTALL_MANIFEST_SHA256" \
  --database "$OWNER_LOCAL_DATABASE" \
  --checkpoint "$CHECKPOINT" --checkpoint-sha256 "$CHECKPOINT_SHA256" \
  --out "$SNAPSHOT_DIRECTORY"
```

SQLite backup captures committed WAL changes in one closed snapshot. The command checks SQLite and native history integrity before publishing the frozen copy and its receipt. Retain the printed `receipt_sha256` for the restore.

```sh
syneqis-authority-recovery restore \
  --install "$INSTALL_TREE" --manifest-sha256 "$INSTALL_MANIFEST_SHA256" \
  --prepared "$SNAPSHOT_DIRECTORY" --snapshot-receipt-sha256 "$SNAPSHOT_RECEIPT_SHA256" \
  --out "$RESTORE_DIRECTORY"
```

The published directory contains a fresh `authority.sqlite3`, the retained checkpoint and a restore receipt. Native readback must reproduce every selected version in the cut and the exact decision tip. Verify a detached copy directly with `syneqis-configuration verify-recovery-copy AUTHORITY_DB CHECKPOINT_JSON CHECKPOINT_SHA256`.

From the matching source checkout, `python3 -B ops/product/test_authority_recovery.py "$INSTALL_TREE"` creates a synthetic authority fixture, captures a committed WAL refusal while a second edit remains uncommitted, and verifies selection, rollback and decision history after restoration. The replay also checks failed publication, changed pins and a changed snapshot.
