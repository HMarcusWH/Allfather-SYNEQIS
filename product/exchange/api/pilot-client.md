# Import governed evidence and record a reviewer return

Follow the [local server exercise](pilot-api.md) to publish one governed snapshot. Both parties use the same synthetic release for this walkthrough. Use a single private inbox per mapping. The intake role and the reviewer use separate local tokens. The API does not establish who controls those tokens.

## Record the import

Continue in the same Bash shell after the readiness record. Use the exact feed and mapping digests approved for this exercise. The client verifies both response pins, the local role and the full feed. It stores an import decision for each new event before submitting any receipts.

```bash
inbox_dir=$(mktemp -d)
inbox="$inbox_dir/recipient.sqlite"
recipient_client() {
    local action=$1
    shift
    bin/syneqis-pilot-client "$action" --db "$inbox" "${shared[@]}" "$@"
}
recipient_client sync --token-file "$lab/intake.token" > "$lab/import.json"
python3 -m json.tool "$lab/import.json"
```

Each new event defaults to `RECEIVED`. Add `--refuse-event EVENT_ID` once per terminal refusal on the **first** sync of those events. A refusal is recorded with the import and holds comparisons involving the affected case revision. A later correction has its own import decision. Retry with the same inbox. A previously received event cannot be declined later. Review the required disclosures and retention terms before initiating a sync.

Inspect `comparisons`. There is one row per execution alias and mapped control, even if several cases contribute. Read the behavior, gaps and latest review for each case. A held row cannot be submitted. No row can be reviewed while any receipt remains pending.

## Make a separate declaration

The following Bash command selects a reviewable row and explicitly reports `UNKNOWN` for a fictional exercise. It exits before submission if all rows are held. A reviewer choosing `SUPPORTED` or `ADVERSE` must supply that disposition themselves. The disposition is a locally authenticated declaration. A native assessment requires the recipient's process.

```bash
selection=$(python3 - "$lab/import.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as stream:
    doc = json.load(stream)
row = next((r for r in doc["comparisons"] if not r["holds"]), None)
if not row:
    raise SystemExit("No eligible control")
print(row["execution"], row["target"], doc["checkpoint_sha256"])
PY
)
read -r execution target checkpoint <<< "$selection"
recipient_client review --token-file "$lab/reviewer.token" --checkpoint-sha256 "$checkpoint" \
  --execution "$execution" --target "$target" --disposition UNKNOWN > "$lab/review.json"
recipient_client inspect > "$lab/closed-client.json"
```

Retain each resulting `checkpoint_sha256` independently, including the one from the new review. The optional `--checkpoint-sha256` on any command checks the **starting** inbox. A successful mutation changes it. After an interruption, inspect the latest local state before selecting the pin for a retry. `inspect` is offline and reports the retained snapshot at the host's current time. It cannot verify that the source still considers this the latest feed. `online_check` indicates whether this invocation compared both stores. Exit 0 includes held rows and requires inspection. Exit 20 means the operation did not finish. Preserve both sides, since some work may already have committed.

## Recover or advance

* If an acknowledgement is lost, repeat the interrupted operation with the same inputs. The client reuses committed receipts and checks the server's ordered hashes. A missing confirmed receipt, local history loss or conflicting import stops progress.
* If a reviewer reply is lost, retain the original declaration. Repeat the identical review against the same snapshot. A sync also checks the declaration count and ordered commitment across **all** snapshots. If a newer snapshot arrived before the reply, only an exact match can confirm the interrupted declaration. Investigate any remaining `unconfirmed_declarations` before archiving.
* After a [server restart on appended events](pilot-api.md#stop-audit-and-advance), use the updated feed digest in `shared`. Keep the mapping pin and inbox. Run sync again. Prior declarations become historical. An intervening challenge, refusal or incomplete correction can hold the new comparison.
* To check a stopped pair, compare the client's checkpoint with the server's independently retained audit head and run the [paired recovery exercise](pilot-recovery.md). A coherent rollback of both sides requires external custody to detect.

This local client uses one SQLite file, a cooperating file lock and a maximum of 16 MiB for its delivery and review journal in addition to the governed feed. Retain the approved source files, previous pins and role custody separately. Avoid concurrent writers and replacing files in use. A changed mapping starts a new exercise.
