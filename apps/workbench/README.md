# Local evidence workbench

The workbench runs the installed native read models against operator-selected local inputs. An inspection retains the exact CLI output and the observation basis in a separate SQLite history. Reusing the same configuration and history after restart makes the prior observations available. Running the same selected read over unchanged inputs retains the same basis digest.

## Run with a local synthetic record

From the staged SYNEQIS installation, use Python 3.11 or newer.

```sh
work=$(mktemp -d)
printf '%s' '{"source_system":"local","tenant":"example","workspace":"demo","kind":"REQUEST","native_id":"mission-123","version":"01"}' > "$work/ref.json"
printf 'Original example payload\n' > "$work/payload"
bin/syneqis-cli record-import --db "$work/records.sqlite" --identity "$work/ref.json" --payload "$work/payload"
python3 -B - "$work" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

work = Path(sys.argv[1])
view = {
    "id": "example-record",
    "title": "Example request evidence",
    "model": "record",
    "arguments": {"db": "records.sqlite", "identity": "ref.json"},
    "evidence": {"path": "payload", "sha256": hashlib.sha256((work / "payload").read_bytes()).hexdigest()},
}
(work / "views.json").write_text(json.dumps({"version": 1, "views": [view]}), encoding="utf-8")
PY
bin/syneqis-workbench --views "$work/views.json" --history "$work/workbench.sqlite"
```

Open the printed loopback URL and select **Inspect**. The session URL is for the local operator. The workbench captures the startup-selected identity bytes for the native command and refuses a changed identity or executable. It displays the evidence file only when the successful native read binds its retained digest. Changed bytes are refused on reopening.

To run from a source checkout, use `python3 -B apps/workbench/workbench.py --bin-dir "$install/bin" --views "$work/views.json" --history "$work/workbench.sqlite"`.

## Select an exact native read

Each view specifies an `id`, `title`, `model`, and `arguments`. View IDs contain lowercase letters, digits and hyphens and begin with a letter. Argument keys are the following native flags without leading hyphens. All values are strings and paths are relative to the configuration file or absolute. An optional `evidence` object supplies a local `path` and independently retained `sha256` for the viewer.

| Model | Native read | Arguments |
| --- | --- | --- |
| `record` | `syneqis-cli record-inspect` | `db`, `identity` |
| `access` | `syneqis-cli inspect-access` | `db`, `identity`, `source-system`, `tenant`, `workspace`, `operator`, `as-of`, `snapshot-sha256` |
| `effect` | `syneqis-effect-check` | `snapshot`, `snapshot-sha256`, `source-system`, `tenant`, `workspace`, `request-sha256`, `sequence`, `tip-sha256` |

The `access` view displays the historical finding and opens evidence only for a matching read. For `effect`, use the retained standalone SQLite snapshot and native request and ledger pins. The browser invokes the same read as the operator's CLI. Proposal approvals and recipient review actions use their native product entry points.

Run the browser workflow tests against an installation with `SYNEQIS_BIN_DIR="$install/bin" python3 -B apps/workbench/test_workbench.py`.
