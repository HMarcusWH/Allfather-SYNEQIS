# Local evidence workbench

The workbench opens a local browser view over records you select. Each inspection retains the exact CLI output and the inputs that identify it in a separate SQLite history. Reopen the same views and history after restart to see earlier observations.

| Goal | Start here | Inputs |
| --- | --- | --- |
| Inspect a record | [Synthetic record](#run-with-a-local-synthetic-record) | The example creates a record and its view. |
| Approve or deny a request | [Pending approvals](#decide-an-exact-local-synthetic-approval-request) | The example creates three cases and a short-lived reviewer session. |
| Review or challenge evidence | [Registered case](#review-or-challenge-a-registered-evidence-case) | Existing recipient and governance records plus a current session |
| Find a case in a scope | [Queues](#discover-approvals-and-evidence-in-a-selected-scope) | Configured authority or evidence views |

Run each example from the extracted `syneqis-product/` root. The server prints a loopback session URL. Keep the URL and credential files private. Stop the server with Ctrl+C before restarting it. Leave the views and history outside the installation.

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

Open the printed loopback URL and select **Inspect**. Check for `mission-123`, version `01` and the original example payload. To test persistence, stop the server and rerun only the last command in the same shell. Repeating the read over unchanged inputs retains the same basis digest. The workbench captures the startup-selected identity bytes for the native command and refuses a changed identity or executable. It displays the evidence file only when the successful native read binds its retained digest. Changed bytes are refused on reopening.

To run from a source checkout, use `python3 -B apps/workbench/workbench.py --bin-dir "$install/bin" --views "$work/views.json" --history "$work/workbench.sqlite"`.

## Select an exact native read

Each view specifies an `id`, `title`, `model`, and `arguments`. View IDs contain lowercase letters, digits and hyphens and begin with a letter. Argument keys are the following native flags without leading hyphens. All values are strings and paths are relative to the configuration file or absolute. An optional `evidence` object supplies a local `path` and independently retained `sha256` for the viewer.

| Model | Native read | Arguments |
| --- | --- | --- |
| `record` | `syneqis-cli record-inspect` | `db`, `identity` |
| `access` | `syneqis-cli inspect-access` | `db`, `identity`, `source-system`, `tenant`, `workspace`, `operator`, `as-of`, `snapshot-sha256` |
| `effect` | `syneqis-effect-check` | `snapshot`, `snapshot-sha256`, `source-system`, `tenant`, `workspace`, `request-sha256`, `sequence`, `tip-sha256` |

The `access` view displays the historical finding and opens evidence only for a matching read. For `effect`, use the retained standalone SQLite snapshot and native request and ledger pins. The browser invokes the same read as the operator's CLI. Proposal approvals and recipient review actions use their native product entry points.

From the matching source checkout, run the installed HTTP workflow tests with `SYNEQIS_BIN_DIR="$install/bin" python3 -B apps/workbench/test_workbench.py`. For the browser tests, use `apps/workbench/test_browser.py` with Playwright, the pinned Rust compiler and `SYNEQIS_CHROMIUM_BINARY` set to the local Chromium executable.

## Review or challenge a registered evidence case

A governed view names the three existing I01 stores and one exact case. Use the existing native I01 intake with an independently retained receipt before opening its case in the workbench. Here is a view configuration for a registered synthetic full-audience case.

```json
{
  "version": 1,
  "views": [
    {
      "id": "case-review",
      "title": "Review the admitted evidence",
      "model": "governance",
      "arguments": {
        "history": "governance.sqlite",
        "authority": "authority.sqlite",
        "inbox": "inbox.sqlite",
        "source-system": "fixture-source",
        "tenant": "tenant-a",
        "workspace": "lab-b",
        "audience": "review-full",
        "case-id": "case-a"
      }
    }
  ]
}
```

```sh
bin/syneqis-workbench --views "$work/views.json" --history "$work/workbench.sqlite" --governance-session-stdin
```

Enter the current N03 credential in the local terminal. The running instance uses that one actor for its governed views. The browser receives a local session URL and signed confirmations. The N03 credential stays in host memory and passes to the native evidence service over standard input.

Open the case, inspect its exact receipt and native history, and preview the proposed review or challenge. Confirmation shows the scoped case, revision, receipt digest and prior event. The native I01 service re-evaluates the actor at submission and requires the exact predecessor. It gives the same event for an identical confirmed retry. A separate native history read checks the event and receipt binding before the workbench reports success. Correcting a stale confirmation starts from the current case view. The optional evidence-file setting applies to the observation models. Governed views receive the Native I01 receipt itself.

The governing action affects the local I01 case history. Native partner review, acknowledgement, deployment and operational authority retain their separate owners and records. Run `SYNEQIS_BIN_DIR="$install/bin" python3 -B apps/workbench/test_governance.py` with the pinned Rust toolchain on the path to exercise the installed native service with public synthetic fixtures.

## Decide an exact local synthetic approval request

An `approval` view opens one pending N06 request in its existing local authority store. Its arguments are `database`, `action`, `scope`, `proposal_id`, `proposal_sha256`, `verdict_sha256`, `action_sha256`, and `request_sha256`. The two file paths are relative to the view configuration or absolute. The scope object contains `source_system`, `tenant`, and `workspace`. Take the IDs and SHA-256 values from the original native proposal, verdict, action bytes, and approval request. Obtain a current independent human session from the local N03 authority owner for that workspace.

From the extracted installation root, the installed fixture prints ready-to-use arguments for three pending cases. The fixture policy already names `human` as the independent reviewer. The following example issues a short session into a private file and supplies that file over standard input. For an existing store, use the session supplied by its authority owner.

```sh
work=$(mktemp -d)
bin/syneqis-cli approval-pending-demo --out "$work/cases" > "$work/pending.json"
python3 -B - "$work" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
pending = json.loads((root / "pending.json").read_bytes())["cases"]
views = [{"id": name, "title": f"Review {name}", "model": "approval", "arguments": arguments}
         for name, arguments in pending.items()]
(root / "cases" / "views.json").write_text(json.dumps({"version": 1, "views": views}), encoding="utf-8")
PY
bin/syneqis-cli authority-local issue-session --db "$work/cases/authority.sqlite3" \
  --operator human --ttl-seconds 300 --credential-out "$work/reviewer.session"
bin/syneqis-workbench --views "$work/cases/views.json" --history "$work/workbench.sqlite" \
  --governance-session-stdin < "$work/reviewer.session"
```

Open the case, inspect the exact action bytes and digests, and preview **Approve** or **Deny**. The confirmation binds that decision to the exact pending request and scoped view. At confirmation, `syneqis-cli approval-case` rechecks the independent actor, request entry, and native decision state under the N06 writer lock. N06 verifies the recorded receipt before returning it. An identical approved or denied retry returns the original receipt while its state and authority remain current. The local synthetic append remains a separate native operation.

Run the installed workflow with `SYNEQIS_BIN_DIR="$install/bin" python3 -B apps/workbench/test_approval.py` and the pinned Rust toolchain on the path.

## Discover approvals and evidence in a selected scope

The host can configure a queue against an existing authority store or discover
registered I01 evidence in one exact audience. Both use `--governance-session-stdin`.
Choose the store paths and scope values from the local installation.

```json
{
  "version": 1,
  "views": [
    {
      "id": "pending-approvals",
      "title": "Pending approvals",
      "model": "approval-queue",
      "arguments": {
        "database": "authority.sqlite",
        "scope": {"source_system": "demo", "tenant": "synthetic", "workspace": "council-lab"}
      }
    },
    {
      "id": "evidence-cases",
      "title": "Evidence cases",
      "model": "evidence-discovery",
      "arguments": {
        "history": "governance.sqlite",
        "authority": "authority.sqlite",
        "inbox": "inbox.sqlite",
        "source-system": "demo",
        "tenant": "synthetic",
        "workspace": "council-lab",
        "audience": "review-full"
      }
    }
  ]
}
```

The approval queue uses the current independent approval permission in the
native store. It presents pending requests in pages of eight. Open one to
verify the exact action, proposal citations, request SHA-256, and ledger
entry. The selected case uses the same preview and confirmation as a fixed
approval view. The approved local effect still uses the separate native
consumption command. The queue advances by exact request position in the
decision ledger and verifies the recorded history for every returned case.

The evidence view pages through current registered heads in the configured
I01 scope and audience. It displays the selected receipt SHA-256. Opening a
case performs a fresh native read and verifies that the discovery link still
names the current receipt. Open the list again if a successor changes that
receipt. The same signed review and challenge forms apply after discovery.

For a direct native queue read, pass a `syneqis-approval-queue/v1` JSON request
to `syneqis-cli approval-queue --db DB` over standard input. It includes the
current hexadecimal `session`, exact `scope`, and either `operation` set to
`LIST` with numeric `after` and `limit`, or `CASE` with `request_sha256`.
The installed I01 service similarly accepts the `DISCOVER` action with no
`case_id` and with a null or previously returned `after` case ID and numeric
`limit`. These discovery operations return native case metadata under the
same authority required to open the corresponding case.

## Delivery and reliance in governed evidence cases

The case page displays the retained verifier exit, coverage, native intake, local acknowledgement, I01 review and N10 reliance separately. The next local step routes human work only. A missing verifier observation, pending evidence, stale reliance or challenge cannot schedule execution. Older receipt deliveries without the scoped verification record show NOT_OBSERVED.

For a full-audience view of one inbox, add `--reliance-as-of 2030-01-02T09:37:00.000Z` to the governed workbench command. Supply a separate N10 session as the second line of standard input after the I01 session. The trusted local recipient host must provision the N10 authority for this exact inbox with `recipient.reliance.inspect.full`. The optional inspection uses the latest authorized ledger position and the given synthetic clock. It records an authority evaluation and never activates or withdraws reliance. A missing, unauthorized or unavailable inspection shows NOT_INSPECTED. Each displayed system has its own observation time. No partner decision follows.

The direct equivalent is `syneqis-cli n10-reliance-inspect --db INBOX --version 1 --as-of 2030-01-02T09:37:00.000Z` with the N10 credential supplied on standard input. It requires an existing version 4 review store and supports release versions 1 and 2.
