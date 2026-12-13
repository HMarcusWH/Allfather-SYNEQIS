# Recover a stopped v2 exchange

`bin/syneqis-pilot-recovery` archives one synthetic v2 server and its matching recipient inbox. Keep this private exercise separate from v1 exchange custody. It requires access to both stopped stores and exposes their joint history to the operator. A live partner would need to approve separate custody arrangements.

## Capture the pair

Complete outstanding sync and review retries before capture. Stop both processes, close SQLite, and keep the stores stopped until publication finishes. Use `syneqis-pilot-server audit --state "$state"` and the corresponding `syneqis-pilot-client inspect` to check the latest state against independently retained records. Require zero pending receipts and zero unconfirmed declarations, including historical ones. A terminal refusal counts as a completed decision.

Use the server audit's `head` as `server_head`, the inbox's `checkpoint_sha256` as `checkpoint`, and the previously agreed exact feed and mapping digests as `feed_pin` and `mapping_pin`. The following Bash commands assume the installed commands are on the path. Keep the recovery directory outside both stores.

```bash
set -eu
umask 077
recovery=$(mktemp -d)
pins=(--closed --server-head "$server_head" --checkpoint-sha256 "$checkpoint"
      --feed-sha256 "$feed_pin" --mapping-sha256 "$mapping_pin")
syneqis-pilot-recovery backup "${pins[@]}" --state "$state" --db "$db" \
  --out "$recovery/archive" > "$recovery/backup.json"
python3 -m json.tool "$recovery/backup.json"
```

The command takes the server and client locks and replays the server history. Every receipt and declaration in order must reconstruct the exact confirmed recipient journal. This includes reviews that disappeared from the current view following a challenge or correction. The archive contains the exact feed, mapping, logical history and manifest. It contains historical role fingerprints and no token files. Use private storage. Retain the returned `manifest_sha256` as `archive_pin` independently of the archive and keep all four earlier pins.

## Restore and inspect

```bash
syneqis-pilot-recovery restore "${pins[@]}" --archive "$recovery/archive" \
  --sha256 "$archive_pin" --out "$recovery/restored" > "$recovery/restore.json"
syneqis-pilot-server audit --state "$recovery/restored/server"
```

Restore checks the manifest and file digests, rebuilds the two databases from validated history and compares a fresh logical capture against every original file. Inspect `restored/client.sqlite` using the original workspace, recipient, checkpoint and feed pin, and `restored/mapping.json` with its original pin. The original feed bytes are in `restored/feed.json`. Both commands publish an entire new directory atomically. An existing destination, active writer, sidecar, history mismatch or wrong pin prevents a successful receipt. Exit 20 requires investigation. Preserve the original data and reconcile any interrupted publication before choosing another destination.

No service starts. The restored audit retains its original role fingerprints. The procedure performs no revocation. Keep the old host offline, reconcile later records, obtain separate restart approval and provision two new role tokens before any restart. Never infer freshness from an older archive with its own matching pins. A recovered review retains its historical meaning only.

The logical history limit is 32 MiB and 65,536 entries. The feed limit is 4 MiB, the mapping limit is 64 KiB and the client journal limit is 16 MiB. Retain the release and this procedure with the exercise evidence.
