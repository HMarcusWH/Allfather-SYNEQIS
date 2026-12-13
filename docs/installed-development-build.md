# Run the standalone SYNEQIS build

Use this guide inside an extracted **0.1.0 development distribution**. Start with [shell setup](#prepare-a-working-directory), then choose a workflow. In a source checkout, follow `docs/product-install.md` first. All paths below start at `syneqis-product/` unless a step explicitly asks for the source checkout.

| I want to… | Start here | What I need |
| --- | --- | --- |
| Implement a compatible local recipient | [Developer handover](#rehearse-the-proposed-recipient-interface) | Installed SDK, contracts, synthetic fixtures and loopback |
| Connect a local consumer and reconcile receipts | [Exchange replay](#rehearse-the-partner-api) | Installed files and loopback |
| Verify an agent execution and a later challenge | [Agent evidence](#trace-an-agent-and-check-recovery) | Installed files only |
| Follow a complete business case | [Briefing and feedback](#follow-a-briefing-from-capture-to-feedback) | Installed files only |
| Check import, retry and recovery | [Native record](#import-and-inspect-a-native-revision) | Installed files only |
| Trace a decision to its physical effect | [Mathematical receipt](#bring-a-mathematical-receipt-to-council), then [approval and replay](#observe-an-approved-local-write) | The receipt produced in the first step |
| Try corrections and controlled disclosure | [Scheduled capture](#capture-a-scheduled-evidence-revision) and [audience release](#exercise-audience-scoped-release) | The capture example uses the same FFBBP receipt |
| Review a case in a browser | [Workbench and other workflows](#use-the-local-development-workflows) | Local browser and the workbench fixture |
| Work with an existing operator policy | [Host setup](#provision-local-operator-authority) and [scoped decisions](#run-a-scoped-decision-on-owner-provisioned-state) | Owner-approved inputs, independent pins and a current session |

## Prepare a working directory

Use x86-64 GNU/Linux with glibc 2.39+, a mounted `/proc` and `/usr/bin/python3` 3.11+ with SQLite. The local filesystem must support SQLite locking and Linux `renameat2` with no replacement. The development build was exercised on glibc 2.41, Python 3.13 and SQLite 3.46.

Verify the archive against its trusted SHA-256 before extracting. From the extracted root, run this setup once in each new shell. Keep the same shell for examples that share files. Starting again with a fresh `work` directory preserves earlier results.

```sh
install=$PWD
export PATH="$install/bin:$PATH"
work=$(mktemp -d)
printf 'Example files go in %s\n' "$work"
/usr/bin/python3 -c 'import sqlite3, sys; print(sys.version.split()[0], sqlite3.sqlite_version)'
```

Keep generated files outside the installation. An inventory check can reject even one extra file. The source commit, tree and file hashes are in `install-manifest.json`. Look in `share/syneqis/RELEASE-NOTES.md` for release scope and `share/syneqis/ops/README.md` for verification and recovery.

The demos use fictional operators and local stores. A **pin** is an expected digest. The examples compute pins locally to make the steps reproducible. An independent review requires expected values retained separately from the data under review. A **cut** identifies the history included in a particular observation, such as a ledger sequence and its digest.

## Rehearse the partner API

Use the shell setup above. Run a private server and two reference consumers on loopback. The command starts and stops the server, tests restart and cursor recovery, and revokes its temporary credentials.

```sh
pin=$(sha256sum install-manifest.json | cut -d' ' -f1)
bin/syneqis-exchange-replay --work "$work/exchange" --manifest-sha256 "$pin"
echo "$work/exchange/exchange.html"
```

Open the file locally. Expect five original events, four updates, nine receipts and zero duplicate imports. The lab records delivery only. The partner still owns assessment. Use `share/syneqis/exchange-api/README.md` to connect another client, configure freshness and rotate credentials. The same directory contains the OpenAPI contract, polling and recovery instructions.

## Trace an agent and check recovery

Use the shell setup above. In this example the local manifest digest is a consistency check. Supply a separately trusted value for an independent audit.

```sh
bin/syneqis-check-host --directory "$work"
pin=$(sha256sum install-manifest.json | cut -d' ' -f1)
bin/syneqis-core-replay --install "$install" --manifest-sha256 "$pin" > "$work/replay.json"
bin/syneqis-track-a demo --work "$work/agent" > "$work/summary.json"
bin/syneqis-track-a claims --work "$work/agent" > "$work/claims.json"
python3 -m json.tool "$work/summary.json"
printf '%s\n' "$work/agent/review.html"
```

Open the printed file in a browser. The allowed case spends one attempt across the first run and retry. The wrong workspace and earlier revocation each show zero calls. Revocation inside the callback shows one call and a refused outcome. Withholding the source review leaves E015 unknown. In the claims view, the missing witness remains visible even when another disclosure contains a complete copy of the same execution.

Continue with `share/syneqis/track-a/README.md` for a pinned batch, recovery after interruption, a separate local reliance decision and a challenge. The operator guide uses inclusive local positions for historical reads. Keep work directories private and outside the installation.

## Follow a briefing from capture to feedback

A competitor's offering changes from “Standard plan” to “Pilot plan”. The example preserves both revisions, builds a briefing and runs two synthetic approval requests. It publishes the approved briefing locally, records the recipient's review and later withdrawal, and recomputes the feedback report after each event.

```sh
bin/syneqis-feedback --out "$work/feedback" > "$work/result.json"
python3 - "$work/feedback" <<'PY'
import json, sys
from pathlib import Path

root = Path(sys.argv[1])
def read(name):
    return json.loads((root / (name + ".json")).read_bytes())

print(read("competition-briefing")["changes"])
for case in ("written", "denied"):
    observation = read(case + "-effect")
    print(case, observation["state"], observation["effect_count"])
for position in range(1, 5):
    print(position, read(f"report-{position}")["counts"])
PY
```

| File under `$work/feedback/` | What to verify |
| --- | --- |
| `competition-briefing.json` | The change names `offering` and cites the before and after captures. The original briefing still says `AWAITING_ADJUDICATION`. Subsequent decisions have separate records. |
| `written-effect.json` and `denied-effect.json` | The approved request has one `LOCAL_RECORD_WRITTEN` effect. The denied request has zero. |
| `decision/release/` | Compare `review-full/briefing.json` with `review-limited/briefing.json`. The limited audience receives only withholding metadata for this briefing. |
| `release-observation.json` | Compare the review, activation and withdrawal positions under `recipient`. The summary's `HISTORICAL_ACTIVATION_OBSERVED` refers to the earlier cut. Reliance was later withdrawn. |
| `report-1.json` through `report-4.json` | The measured outcome starts as `MET`. The second report adds an `UNOBSERVED` outcome. A correction changes the first to `NOT_MET`, then a dispute changes it to `DISPUTED`. Earlier reports retain their original counts. |

The reports are advisory. A later dispute cannot reverse the prior write. To try another path, keep `$work` and continue below.

## Import and inspect a native revision

```sh
cat > "$work/ref.json" <<'JSON'
{"source_system":"local","tenant":"example","workspace":"demo","kind":"REQUEST","native_id":"mission-123","version":"01"}
JSON
printf 'Original example payload\n' > "$work/payload"
bin/syneqis-cli record-import --db "$work/records.sqlite" --identity "$work/ref.json" --payload "$work/payload"
bin/syneqis-cli record-import --db "$work/records.sqlite" --identity "$work/ref.json" --payload "$work/payload"
bin/syneqis-cli record-inspect --db "$work/records.sqlite" --identity "$work/ref.json"
```

The first import reports one insertion. The retry reports one existing revision. Inspection returns its original position and the SHA-256 of both byte sequences. The storage library also supports atomic batches.

## Checkpoint and restore a native record history

Use the store created in [the import example](#import-and-inspect-a-native-revision). The checkpoint pins the complete ordered record history, including original reference and payload bytes. Retain its digest independently alongside the checkpointed database.

```sh
bin/syneqis-cli record-checkpoint --db "$work/records.sqlite" > "$work/checkpoint.json"
checkpoint_pin=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["checkpoint_digest"]["hex"])' < "$work/checkpoint.json")
bin/syneqis-cli record-restore --db "$work/restored.sqlite" \
  --source "$work/records.sqlite" --checkpoint-sha256 "$checkpoint_pin"
```

The example takes the pin from its own synthetic checkpoint. For an operator recovery, supply the independently retained checkpoint digest. Restore accepts an empty destination or an exact prefix of that history. It verifies the source read-only and appends the remaining revisions in one transaction. Repeating the restore reuses the saved rows. A different prefix, an altered pin or aliased database files cause refusal.

## Run the recurring intake and tenant configuration examples

```sh
bin/syneqis-cli intake-demo --recurring --out "$work/recurrence"
bin/syneqis-cli adaptation-demo --out "$work/adaptation"
```

The recurring example reports an expired window, a captured window and a later window that is still pending. Reopening the store and replaying the captured window returns the original receipt. The tenant example activates two approved configuration versions, rolls back to the first, and reads the second from immutable history after reopening the store. A stale selection, changed prompt or provider pin, or foreign tenant scope is refused.

## Exercise a versioned agent contract

Run the installed CLI with a fresh output directory under your control.

```sh
bin/syneqis-cli capability-demo --out "$work/agent-contract"
```

The demo registers a synthetic research agent, drafts its contract and activates each separately under a local operator session. The result contains four cases. The exact evidence-catalogue read matches. Substituting a write, revoking the agent and revoking the operator session produce distinct refusals. Each case supplies an `authority_position` you can inspect after the process exits.

```sh
python3 - "$work/agent-contract/authority.sqlite3" <<'PYTHON'
import json
import sqlite3
import sys
from pathlib import Path

database = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
with sqlite3.connect(database, uri=True) as connection:
    findings = connection.execute("""
        SELECT c.authority_position, a.actor, c.operation, c.expected_version, c.reason
        FROM capability_checks c JOIN authority_evaluations a ON a.position=c.authority_position
        ORDER BY c.authority_position
    """).fetchall()
    print(json.dumps(findings, indent=2))
PYTHON
```

## Replay a recorded evidence-read permission

The included fictional operator `auditor` has a membership in workspace `lab` at the captured instant. Import the synthetic capture, then inspect it with its fixture digest. For a real historical review, the expected digest must come from an independent source.

```sh
cat > "$work/access-ref.json" <<'JSON'
{"source_system":"demo","tenant":"north","workspace":"lab","kind":"EVIDENCE","native_id":"capture-1","version":"1"}
JSON
sample=share/syneqis/examples/evidence_read.json
bin/syneqis-cli record-import --db "$work/records.sqlite" --identity "$work/access-ref.json" --payload "$sample"
pin=$(sha256sum "$sample" | cut -d' ' -f1)
bin/syneqis-cli inspect-access --db "$work/records.sqlite" --identity "$work/access-ref.json" \
  --source-system demo --tenant north --workspace lab --operator auditor \
  --as-of 2030-01-01T12:00:00.000Z --snapshot-sha256 "$pin"
```

This returns a historical match for the reviewer role. The same check with an unknown operator returns a denial.

## Check a finite research submission

The example generator takes the installed research-result schema and constructs a finite count case. Run this section when `schemas/v1/research-result.schema.json` is present. The standard CI archive omits the schemas. If the file is absent, skip to [Encabulator](#run-both-encabulator-operations). The two generated pins are for this synthetic exercise. An independently controlled checker supplies pins for an actual review.

```sh
python3 share/syneqis/examples/finite_count.py schemas/v1/research-result.schema.json "$work/count" > "$work/count-pins"
read -r catalogue report < "$work/count-pins"
bin/syneqis-research-check "$work/count" "$catalogue" "$report"
```

The example returns `CHECKED_SCOPED`. The research checker reports the result and any residuals. The separately runnable `bin/syneqis-verifier` checks exported product evidence.

## Run both Encabulator operations

```sh
case_dir=share/syneqis/encabulator/affine
bin/syneqis-re2-check "$case_dir/proof.json" "$case_dir/goal.json" "$case_dir/policy.json"
bin/syneqis-re2-check rational-add share/syneqis/encabulator/rational.json
```

The certificate establishes the minimum of −9/2 at (1, 2). The second command adds the example rational operands and returns the reduced pair `["7","30"]`. The distributed example and its source notices are under `share/syneqis/encabulator/`. The build identity and installed file digests are in `install-manifest.json`. Owner builds assembled with `--wire-archive` include the v1 schemas used by the finite-count example.

## Submit and inspect an evidence-bound proposal

Run the mission example in a fresh directory. It provisions a local synthetic operator and a versioned researcher contract, activates a mission, attaches evidence and submits a proposal.

```sh
bin/syneqis-cli mission-demo --out "$work/mission"
```

Compare the submission and retry digests in the JSON report. Both refer to one stored proposal. The report identifies the missing evidence on the first attempt and records separate refusals after withholding, outside the workspace and after revocation. Its readback includes the original proposal, the evidence before withholding and the refused evidence read after withholding. The SQLite database in the output directory retains the attempts and their authority evaluations.

## Bring a mathematical receipt to council

The binary FFBBP example applies the same information-erasing channel to two disjoint input laws. Its output total variation is zero and each decision error is one half. Generate the receipt and recompute it with the installed checker.

```sh
ff_example=share/syneqis/ffbbp/erasing-channel.json
bin/syneqis-ffbbp-check binary_error "$ff_example" > "$work/ffbbp-receipt.json"
bin/syneqis-ffbbp-check binary_error "$ff_example" --check "$work/ffbbp-receipt.json"
```

The finite residence example uses the supplied transition model and control actions. The checker verifies the Bellman equations, maximizing actions and initial success probability from the submitted witness.

```sh
residence=share/syneqis/permansson/residence.json
bin/syneqis-permansson solve "$residence" > "$work/residence-receipt.json"
bin/syneqis-permansson check "$residence" "$work/residence-receipt.json"
```

For each checked example, attach the original receipt to two synthetic proposals and recover the decision after restart. The hash shown here is calculated locally from the example output. A receiving reviewer can instead supply their independently retained pin.

```sh
for engine in ffbbp residence; do
  evidence="$work/$engine-receipt.json"
  pin=$(sha256sum "$evidence" | cut -d' ' -f1)
  bin/syneqis-cli adjudication-demo --out "$work/$engine-review" --evidence "$evidence" --evidence-sha256 "$pin"
done
```

The first critic blocks progression. The second recommends human approval. Each result contains the original proposal, council and verdict identities. The critic decisions in this example are scripted. The mathematics establishes the reported numerical claims for its supplied inputs.

## Observe an approved local write

Run the installed approval demo with the FFBBP receipt from the preceding example. It uses synthetic operators and a local SQLite database. The numerical result supplies evidence. A separate human decision grants permission for an exact action.

```sh
evidence="$work/ffbbp-receipt.json"
pin=$(sha256sum "$evidence" | cut -d' ' -f1)
bin/syneqis-cli approval-demo --out "$work/decision" --evidence "$evidence" --evidence-sha256 "$pin" > "$work/report.json"
```

The following example opens the completed database, makes a consistent SQLite backup and hands it to the separately executable observer. It uses the demo's checkpoints for reproducibility. An independent reviewer retains the expected request and ledger pins under their own control.

```sh
python3 - "$work" <<'PYTHON'
import hashlib, json, sqlite3, subprocess, sys
from contextlib import closing
from pathlib import Path

work = Path(sys.argv[1]).resolve()
report = json.loads((work / "report.json").read_bytes())
database = work / "decision" / report["database"]
snapshot = work / "observer.sqlite3"
with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source:
    with closing(sqlite3.connect(snapshot)) as target:
        source.backup(target)
snapshot_pin = hashlib.sha256(snapshot.read_bytes()).hexdigest()
for scenario, record in report["scenarios"].items():
    request = record["cases"]["request"]["request_digest"]
    reply = subprocess.check_output([
        "bin/syneqis-effect-check", "--snapshot", str(snapshot), "--snapshot-sha256", snapshot_pin,
        "--source-system", "demo", "--tenant", "synthetic", "--workspace", "council-lab",
        "--request-sha256", request, "--sequence", str(report["history"]["sequence"]),
        "--tip-sha256", report["history"]["tip"],
    ])
    result = json.loads(reply)
    print(scenario, result["effect_count"], result["state"])
PYTHON
```

Compare the five rows with the expected results. The checker reads the snapshot without operator credentials.

| Scenario | Effect count | Last committed state | What happened |
| --- | --- | --- | --- |
| `written` | 1 | `LOCAL_RECORD_WRITTEN` | The retry recovered the original write. |
| `denied` | 0 | `DENIED` | The reviewer refused the request. |
| `revoked` | 0 | `APPROVAL_REVOKED` | The approver revoked the grant before use. |
| `withheld` | 0 | `APPROVED` | Evidence became unavailable before consumption. |
| `wrong_workspace` | 0 | `APPROVED` | The attempt used a different scope. |

The ledger commits the request, human decision, revocation and successful write. For the withheld and wrong-workspace cases, the last committed decision is `APPROVED` and the observed effect count is zero. Their individual refusal reasons are in the local attempt audit. An independently retained whole-snapshot digest also binds those audit bytes.

## Capture a scheduled evidence revision

Use `$work/ffbbp-receipt.json` from [the council example](#bring-a-mathematical-receipt-to-council) to exercise native M15 intake. The approved schedule identifies the stored source revision, its digest, its workspace and its time window.

```sh
evidence="$work/ffbbp-receipt.json"
pin=$(sha256sum "$evidence" | cut -d' ' -f1)
bin/syneqis-cli intake-demo --out "$work/intake" --evidence "$evidence" --evidence-sha256 "$pin" > "$work/intake.json"
python3 - "$work/intake.json" <<'PYTHON'
import json, sys
from pathlib import Path
report = json.loads(Path(sys.argv[1]).read_bytes())
print("Original capture", report["capture"]["capture_sha256"])
print("Retry after restart", report["retry"]["capture_sha256"])
print("Corrected capture", report["captured_correction"]["capture"]["capture_sha256"])
print("Withheld revision", report["correction"]["withheld"]["reason"])
PYTHON
```

The original and retried capture share one digest. A second approved revision records a new capture linked to the first. The third approved schedule encounters withheld evidence and creates no capture. Each schedule approval is separately observable in the decision ledger. The intake records retain the exact local source bytes and their revision history.

## Exercise audience-scoped release

```sh
bin/syneqis-cli release-demo --out "$work/audience-release" > "$work/release-report.json"
```

The native decision record binds the fixed source cut and both distinct audience manifests. The owner database stores the release reservation and publication receipt. An identical retry returns the original receipt. The owner-side checker also requires the pinned original source cut and the publication receipt SHA-256. The `release/review-full` and `release/review-limited` subdirectories under the output directory contain separately scoped packages, policies and expected sets. This T04 fixture differs from the competition briefing above. The limited audience receives one request with two fields withheld, while the full audience receives three records. Run `bin/syneqis-release-check --help` for the independent source and ledger pins. Keep the owner directory private and use the separate recipient route for acknowledgement. See `share/syneqis/release/README.md`.

## Exercise the bounded N10 reliance lifecycle

The two-version T04 fixture separates publication, receipt, acknowledgement, review, supersession and reliance. Each version has its own identity. Acknowledging a received version leaves the review decision open. Activating reliance on version 2 requires a separate decision on the reviewed successor and the exact supersession record.

To reproduce the full sequence, run this from the **matching source checkout** with `install` set to the absolute installation path. Use the Rust compiler distribution recorded in the build receipt. This runs the installed suite, including the preparation of the receipts, policies and review histories that `n10-reliance-demo` consumes.

```sh
python3 -B tools/check_installed_research.py "$install"
```

Look for the N10 reliance observation with 17 attempts, seven events and 16 historical observations. The fixture includes activation and withdrawal on the full audience. See `share/syneqis/release/README.md` for the precise eligibility rules.

## Use the local development workflows

For the browser demo, open `share/syneqis/workbench/README.md`. “Run with a local synthetic record” starts a loopback server and gives you an inspection URL. “Decide an exact local synthetic approval request” creates pending requests you can approve or deny. Keep the URL and session file private. Each workbench example creates its own `work` directory, so run it in a separate shell.

Use the guide names below under `share/syneqis/`. Each directory has a `README.md` unless the entry names a specific file. The command examples assume `bin/` is on your path.

| Task | Installed command | Guide |
| --- | --- | --- |
| Evidence review, challenge and exact approval | `syneqis-workbench`, `syneqis-cli approval-case` | `workbench/` |
| Audit cases, findings and assigned tasks | `syneqis-evidence-governance cases`, `syneqis-assurance-views` | `evidence-governance/` and `evidence-governance/assurance-views.md` |
| Scheduled observations and company changes | `syneqis-cli intake-schedule`, `syneqis-cli observe-competition` | `intake/` and `competition/` |
| Audience preview and feedback | `syneqis-intelligence-distribution`, `syneqis-feedback` | `intelligence-distribution/` and `feedback/` |
| Historical views and entity relationships | `syneqis-history`, `syneqis-history twins`, `syneqis-eom` | `history/`, `twins/` and `entity-operating-model/` |
| Fit and consent-aware draft preparation | `syneqis-cli qualify-prospect`, `syneqis-cli prepare-outreach` | `qualification/` and `outreach/` |
| Assessment and reconciliation | `syneqis-assessment` | `assessment/` |
| Exchange and bounded local reads | `syneqis-local-exchange`, `syneqis-bounded-read-replay` | `exchange/` and `bounded-read/` |
| Configuration selection and rollback | `syneqis-configuration` | `configuration/` and `adaptation/` |
| Comparison and experiment replay | `syneqis-evolution`, `syneqis-experiment-replay`, `syneqis-comparative-score` | `evolution/`, `experiments/` and `comparative/` |
| Finite model checks | `syneqis-rfsa-local-effect`, `syneqis-rfsa-core` | `rfsa/` |
| Record upgrade and authority recovery | `syneqis-native-record-upgrade`, `syneqis-authority-recovery` | `ops/` and `ops/authority-recovery.md` |

Use the same native receipt and history pins for the CLI and workbench. Partner input and output contracts, native acceptance and deployment each require separate evidence.

### Check the installed browser workflow from source

Run the browser checks from the matching source checkout with Python Playwright,
a local Chromium executable and the Rust compiler build recorded in the release
receipt on `PATH`. Set `install` to the absolute extracted installation path
and `chromium` to the executable.
The tests use the installed workbench and native binaries and generate their own
disposable evidence and approval cases.

```sh
SYNEQIS_BIN_DIR="$install/bin" SYNEQIS_CHROMIUM_BINARY="$chromium" \
  python3 -B apps/workbench/test_browser.py
```

## Provision local operator authority

The host owner installs a reviewed `syneqis-m02-local-policy/v1` projection in
an owner-controlled directory. Set `policy_file` to that policy, `policy_sha256`
to the independently retained SHA-256 of its raw bytes, and `operator_id` to
the operator named in it. The [agent contract demo](#exercise-a-versioned-agent-contract) provisions its own synthetic state and needs no owner policy file.

```sh
bin/syneqis-cli authority-local install-policy --db "$work/authority.sqlite" \
  --policy "$policy_file" --policy-sha256 "$policy_sha256" --expected-generation new
bin/syneqis-cli authority-local issue-session --db "$work/authority.sqlite" \
  --operator "$operator_id" --ttl-seconds 300 --credential-out "$work/operator.session"
```

A later policy install supplies the current numeric generation instead of `new`.
Session issuance writes the secret only to a fresh mode-0600 file and returns the
session identity and expiry. Supply that file over standard input to operator
commands. The host owner can use `authority-local revoke-session --db DB
--session-id ID` to revoke the session. A scoped `authority-local check-session`
records one current decision for `--source-system`, `--tenant`, `--workspace`, and
`--permission` with the credential on standard input. A later operation
evaluates its own authority again.

An arbiter policy revision uses `authority-local arbiter-head` to read the
current scoped predecessor. The host owner passes its revision and SHA-256 and
the approved proposal digest to `authority-local activate-arbiter-policy`.
Activation uses the native immutable proposal and history checks.

## Run a scoped decision on owner-provisioned state

`syneqis-cli operator-decision --help` lists the native operations. The request
uses `syneqis-operator-decision/v1` with an `operation`, exact `scope`, and the
operation's `arguments`. Supply the independently expected request SHA-256, the
current host-issued session over standard input, and `--payload FILE` for an
operation with an exact external payload. Set `request` to the command file,
`request_sha256` to its expected raw digest, and `session_file` to the current
operator's credential file. Use `session_file="$work/operator.session"` for the
session just issued if that operator has the required permission.

```sh
bin/syneqis-cli operator-decision --db "$work/authority.sqlite" \
  --request "$request" --request-sha256 "$request_sha256" < "$session_file"
```

This command uses the same native mission, registry, evidence, proposal,
council, arbiter, approval request, consumption and history operations. Require
an independent approver to decide the pinned approval with `approval-case`
or the local workbench. Consumption uses the exact action and request with a
current authorized producer. `VERIFY_HISTORY` checks the resulting ledger cut
against an independently retained sequence and SHA-256.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `bin/syneqis-feedback` is missing | Run from the extracted root. A Cargo output directory contains only the Rust artifacts. |
| A demo refuses its output path | Choose a new directory name under `$work`. Keep the old directory if you need its history. |
| A receipt or checkpoint file is missing | Run the linked prerequisite in the same shell. The approval and scheduled capture examples both use `ffbbp-receipt.json`. |
| The inventory or a digest differs | Stop using that copy. Compare the commit, receipt, schema option, file modes and contents with independently retained values. Re-extract into a fresh directory. |
| A previously successful operator request is denied | Check the current policy generation, exact scope, session expiry, evidence restrictions and recorded refusal reason. A prior successful read cannot authorize a subsequent operation. |
| An approval exists but no write appears | Compare the request and ledger cut with the attempt log. The table under [approved local write](#observe-an-approved-local-write) shows two such cases. |

## Rehearse receipt and reviewer returns

Start at `share/syneqis/exchange-api/pilot-api.md` for the governed v2 service, then use `pilot-client.md` for the receiving side. Both commands bind to the synthetic case and its selected scope. The local roles exercise delivery and review separately. After stopping both sides, check `pilot-recovery.md` before restoring the pair. The v1 monitor and incident exercise are in `pilot.md` and `operations.md` in the same directory.

## Rehearse the proposed recipient interface

Run `python3 -IB share/syneqis/reference/demo.py` from the installation root. The disposable loopback exercise tests 37 synthetic resources, retries and receipt readback after a source challenge and correction. Use `share/syneqis/reference/README.md` to run a persistent example or open the offline catalogue under `share/syneqis/reference/generated/`. The proposed recipient paths use a separate local service. Existing exchange v1 and pilot v2 paths are unchanged.

For a complete handover rehearsal, use the working directory prepared above:

```sh
python3 -IB share/syneqis/reference/rehearse.py --output "$work/handover"
```

Expect PASS, 37 resources and 914 HTTP checks across four service starts. Fresh delivery and restart report MATCH. Challenge and correction report the expected HELD reconciliation with 21 of 37 baseline records held (22 of 38 current receipts). The five output files contain the summary and four inventories. Preserve these files outside the installation.

The developer guide is installed at `share/syneqis/reference/HANDOVER.md`. It includes the portable Python SDK, separate conformance client, versioned profiles, offline migration, operational checks and partner acceptance checklist. The 81 proposed resource, discovery and operational API operations are distinct from the existing exchange v1 and governed pilot v2. These examples do not establish production authorization or independent qualification.
