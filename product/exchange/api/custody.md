# Restore a closed exchange

Use `syneqis-exchange-custody` with a stopped synthetic installation on a private Linux filesystem. One estate contains the API state directory, the corresponding Track A work directories and, optionally, the local scheduler and example connector databases. Include the source stores with the original decisions and observations. Keep bearer files, detached verification records and any unrelated data outside the estate.

The backup contains sensitive local evidence, hashed credentials and alias seeds. Keep it under operator control. It is an unencrypted local recovery copy. Share only the approved evidence projection with the recipient.

## Prepare a consistent cut

1. Stop all submissions and readers. If a scheduler is attached, run `syneqis-exchange-worker stop --queue "$estate/queue"` and wait for active attempts to finish. Use sibling directories for API state and a scheduler that targets it. An absolute path to another installation cannot safely move with a restored queue.
2. Finish local delivery and synchronize every configured source after the last review. The exchange may still contain pending partner receipts. Save any unresolved failed observations separately. Stop the API, watchers, connector and all other writers.
3. Checkpoint the source stores. The following example is for a trusted, stopped lab under `$estate`. It closes lingering read-only WAL sidecars using SQLite. Never manually remove a WAL.

```sh
python3 - "$estate" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3, sys
for path in Path(sys.argv[1]).resolve().rglob("source.sqlite"):
    if not path.is_file() or path.is_symlink() or path.stat().st_nlink != 1:
        raise SystemExit("Check source store")
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=2)) as db:
        if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
            raise SystemExit("Source is busy")
PY
```

The `--closed` flag confirms operator quiescence. It cannot stop a running process. Two inventories detect changes during the copy. A complete snapshot requires exclusive control of the directory until the command exits.

## Copy, retain a detached digest and restore

Run from the installation with its `bin` on your path. Set `estate` to the closed data directory. The working directory below is outside the estate.

```sh
set -eu
umask 077
recovery=$(mktemp -d)
syneqis-exchange-custody backup --closed --root "$estate" \
  --out "$recovery/archive" > "$recovery/backup.json"
pin=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_sha256"])' "$recovery/backup.json")
syneqis-exchange-custody restore --closed --archive "$recovery/archive" \
  --sha256 "$pin" --out "$recovery/restored" > "$recovery/restore.json"
```

For a handoff, the recovery owner should obtain the trusted digest independently of the archive and record both receipts, the originating installation digest and the chosen recovery point. The example uses a local variable for the drill. A matching digest does not establish that the copy is the newest one.

Both operations stage and check a fresh directory before publishing it atomically. The command refuses an existing destination, symbolic links, hard links, SQLite sidecars, unrecognized file types, incomplete local deliveries, a held or mismatched source, a broken exchange audit or a different manifest. It verifies the native timeline, retained source observations, effective grant, journal and published projections. It omits the four transient callback FIFOs per execution. It never dispatches an agent. The public development limits are 8,192 persistent entries, 128 MiB per file, 256 MiB in total and 16 path components within the estate.

## Resume with fresh credentials

Restoration revokes connections in the staged API database and appends a local audit record. The original installation and archive stay unchanged. Compare the restoration receipt with the backup digest. The restored API database digest is separate because revocation changes its contents. Keep the prior host offline. Check for deliveries or decisions recorded after the backup before restarting a worker or connector.

For an estate with API state in `api`, replace `example` with an authorized connection name. Use the same verified installation as the original.

```sh
state="$recovery/restored/api"
syneqis-exchange-api audit --state "$state"
syneqis-exchange-api rotate --state "$state" --connection example \
  --ttl 3600 --token-file "$recovery/fresh.token"
```

Synchronize authorized sources again and confirm that the connector resumes at its retained cursor. Compare the server’s pending count with the retained consumer inbox. When the consumer has already checkpointed receipts that the server lost, use [receipt replay](connector.md) with `--replay-receipts` before ordinary polling. This resends saved decisions. Check the server audit again. A cursor alone cannot confirm that a restored server retains earlier receipts. Keep the restored scheduler stopped until its jobs have been reconciled. The scheduler plans and connector files remain subject to their own startup checks. API rotation preserves the previous event identifiers.

This drill covers the synthetic source grant and local API, delivery, review and recovery records. The optional N22 authority database needs its own snapshot and approval. Include the stopped snapshot using the procedure below. Live credential custody, production rollback and independent partner acceptance remain separate exercises.

## What the v2 custody manifest checks

Each scheduler must be stopped. The checker compares each plan with queue membership, attempt sequence and outcomes, work directory, reservations, first publication and the exact named API source for every completed sync. An unstarted held batch must have no work directory. Resolve `RECONCILE` before capture. A deliberately [closed batch](scheduling.md#handle-a-broken-submission-or-incomplete-capture) can retain incomplete work. The receipt counts closed batches separately. The checker verifies their recorded dispositions and preserves their inventory without dispatch or delivery credit.

For each included local connector database the checker verifies the saved history, ordered server events, progress and pending cursors, receipt bytes and acknowledged decisions. Add `--require-client example` to both commands for each consumer that must be present. An absent optional external client cannot be checked. A newer unacknowledged publication may await polling. A lost reply with a server decision ahead of local confirmation, an incomplete receipt replay or a consumer ahead of the server requires reconciliation before capture. Preserve both copies until the discrepancy is resolved. Two copies claiming the same connection cannot share this cut.

For a separately governed N22 configuration snapshot, freeze its writers together with the exchange. Run the authority snapshot procedure in the installed `share/syneqis/ops/authority-recovery.md` with output at `$estate/authority` and retain the detached receipt SHA-256. Add `--authority-receipt-sha256 "$authority_pin"` to **both** commands. Custody runs a trial native restore against the exchange installation and records the checkpoint, snapshot and native observation digests. A missing or mismatched pin stops publication. The returned copy contains the dormant snapshot. Activate a recovered authority only through its own owner-approved cutover. The combined manifest binds the selected files, without asserting common authority across scopes or freshness against a separately retained newer cut.

This procedure covers the fixed synthetic API profile. A separately selected Track A review profile and the path-bound N10 ledger have their own evidence and recovery requirements. A historical v1 custody manifest can be read only when its complete contents pass the current checks. Preserve the original installation for older connector formats.
