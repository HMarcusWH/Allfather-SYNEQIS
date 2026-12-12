# Owner-local configuration commands

`syneqis-configuration` prepares or applies versioned configuration through
the current product authority service. The command carries exact scope and
SHA-256 commitments. The authority database owner provisions the operator
session locally. Session input is 64 lowercase hex characters, optionally
followed by a newline, from a private pipe.

```sh
syneqis-configuration preview COMMAND_JSON COMMAND_SHA256
syneqis-configuration execute AUTHORITY_DB COMMAND_JSON COMMAND_SHA256 --session-stdin
```

Every command is a closed JSON object with `schema` equal to
`syneqis-configuration-command/v1`, an `operation`, exact `scope` and
`details`. The scope has `source_system`, `tenant` and `workspace`.
The command SHA-256 covers the complete original input bytes.

| Operation | Exact details |
|---|---|
| `stage` | `slot`, `version`, `modality`, `content`, `pins`. The content and pin objects each have `configuration`, `prompt`, `provider` and `schema`. |
| `assess` | `slot`, `report`, `report_sha256`. A separate assessor records the exact conformance report. |
| `preview` | The selection plan object described below. Produces the exact N06 action and raw digest without opening the authority database. |
| `activate` | `plan` and `approval`. The restore pin must be null. |
| `rollback` | `plan` and `approval`. The restore pin identifies the previous successful selection to restore. |
| `resolve` | `slot`, `selection_sha256`, `pins`. A null selection pin reads the current selection. An exact historic pin reads its historical state. |

Raw content and reports accept UTF-8 bytes as JSON strings or ordered arrays
of UTF-8 string segments. Reconstruct segmented content by concatenation.
Pins are lowercase raw SHA-256 hex strings.

A plan identifies `slot`, `candidate_sha256`, `assessment_sha256`,
`expected_current_sha256` and `restore_sha256`. An initial selection uses
null for both optional pins. Every subsequent selection supplies the current
selection digest as its predecessor. The approval object identifies
`proposal`, `proposal_sha256`, `verdict_sha256`, `action_sha256` and
`request_sha256`. The approved proposal uses the exact preview bytes and cites
the assessment. N06 must already have consumed the exact approval.

Execution verifies current permission, scope, signer, candidate, assessment
and predecessor through the existing N18 owner transaction. It retains
authorship and selection history, including refusals and idempotent retry.
Rollback appends a separately approved event. The previous event and its
original configuration remain addressable by digest.

Exit 0 records a result, including a failed assessment. Exit 10 returns a
structured authority or domain refusal. Exit 20 reports malformed inputs or
an operational fault. The response includes the authority position, reason,
selection digest where present and resolved content for an authorized read.

This profile prepares approval descriptors and resolves local fixture
configuration under existing authority. Its effects are confined to the owner
transaction and retained history.

## Check an assessment against a retained trial

The N18 report is an assessor declaration. Its totals alone cannot establish
independent conformance. For the bounded arithmetic fixture profile, retain a
separate suite and rerun its ordered cases with the installed evolution checker.

```sh
syneqis-evolution check-assessment --db "$TRIAL_DB" --trial "$TRIAL" \
  --tenant "$TENANT" --workspace "$WORKSPACE" --record-sha256 "$RECORD" \
  --candidate-sha256 "$CANDIDATE" --suite "$SUITE" --suite-sha256 "$SUITE_PIN" \
  --declaration "$REPORT" --declaration-sha256 "$REPORT_PIN"
```

The reviewer pins the raw `syneqis-adaptation-suite/v1` JSON before replay.
Include `candidate_sha256` (N18 commitment), `evaluator`, `checker_sha256`
(installed syneqis-evolution bytes), `runner_sha256` (fixture runner),
`plan_sha256`, `execution_sha256` (exact fixture plan) and `cases`, the ordered
array of objects with `id` and boolean `blocking`. Each blocking mismatch
counts once. The declaration must name this exact suite digest. A missing or
reordered case, imported-only trial, substituted evaluator or incorrect total
stops verification. A matching declaration of a failed run yields a receipt
with `REJECTED_FIXED_COMPARISON`. Read the outcome even on exit 0.
Retain receipts and refused attempts separately. The suite records the
reviewer's mapping from a configuration to a trial. Replaying arithmetic
does not establish that a deployed provider used that configuration.
