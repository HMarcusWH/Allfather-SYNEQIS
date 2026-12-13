# Rehearse response and recovery

Use `bin/syneqis-pilot-operations` to run a synthetic exercise for the HTTP v1 exchange. It reads the exchange monitor directly, keeps a local incident journal and times a restore to disposable storage. It sends no pages, writes no service data, and leaves activation and acceptance with the operators. The exercise never authenticates a person. Owner names and ticket references are fictional labels.

## Open an exercise

Use the pinned service plan from the installed `share/syneqis/exchange-api/pilot.md`. Set distinct `on_call` and `recovery_owner` names. Prepare an owner-only directory outside the exchange estate on a local filesystem supporting directory locks, rename and fsync. Keep the directory and its parent under exclusive operator control. Preserve each result and its `head` separately from the journal.

This Bash example continues with `state`, `lab` and `plan_pin` from the monitor exercise. To practice routing, begin before the synthetic source's first publication. Set objectives before starting. These illustrative values are in seconds.

```bash
set -eu
umask 077
drill=$(mktemp -d)
mkdir "$drill/journal"
ops=(bin/syneqis-pilot-operations --plan "$lab/plan.json" --plan-sha256 "$plan_pin"
     --journal "$drill/journal")
# A held result still contains the new journal head.
observe_drill() {
    local output=$1 rc=0
    shift
    "${ops[@]}" "$@" > "$drill/$output.json" || rc=$?
    case "$rc" in
      0|10) python3 -m json.tool "$drill/$output.json" ;;
      *) return "$rc" ;;
    esac
    head_pin=$(python3 -c 'import json,sys
print(json.load(open(sys.argv[1]))["head"])' "$drill/$output.json")
}
observe_drill opened start --state "$state" --poll-seconds 300 \
  --acknowledge-seconds 180 --close-seconds 600 --restore-seconds 120
```

Use a new output name every time. In the example, `head_pin` comes from the previous result for convenience. For a reviewed exercise, compare it with the latest independently retained head before every command. Only `start` accepts an empty journal. Each successful mutation appends one canonical JSON file linking the exact prior entry. Every entry is replayed on every invocation. Keep the complete files, the service plan and its independent pin. A valid older journal paired with an older trusted pin cannot reveal a withheld later entry.

## Route and resolve incidents

Review `incidents`. Each key is an incident ID. Send the record to the indicated owner through the exercise's approved channel outside this tool. The following example selects the first incident from a single-alert start. Repeat the process for other incidents using their own IDs, owner names and ticket references.

```bash
read -r incident owner < <(python3 -c 'import json,sys
item = next(iter(json.load(open(sys.argv[1]))["incidents"].items()))
print(item[0], item[1]["route"])' "$drill/opened.json")
observe_drill acknowledged acknowledge --head "$head_pin" \
  --owner "$owner" --incident "$incident" --reference lab-ticket
# Complete the synthetic publication and receipt procedure, then poll.
observe_drill after_delivery poll --head "$head_pin" --state "$state"
# Close only when a recent observation shows the whole monitor clear.
observe_drill resolved close --head "$head_pin" \
  --owner "$owner" --incident "$incident" --reference lab-resolution
```

* The first occurrence of each alert code, connection, source and route opens a ticket. Another observation of that alert while the ticket is open increments its count. A recurrence after closure opens a separate ticket.
* An alert clearing leaves its ticket open. The routed owner records an acknowledgement first. Closure requires a fresh, entirely clear monitor sample so a changed roster or scope cannot mask the original problem. The reference is a lower-case alias starting with a letter and containing up to 48 letters, digits or hyphens. Keep the referenced exercise record separately.
* Both response intervals run from the first alert. A limit is met at equality. A late open ticket names the other owner in `escalate_to`. Inform that owner externally. The original route retains responsibility for responding. A late closure remains visible for the rest of this exercise.
* Continue polling within the chosen interval. `report --head "$head_pin"` evaluates the latest sample's age and all outstanding deadlines at the current host time. It does not refresh evidence or append an entry. Missed intervals between samples remain visible even after a new clear sample.

## Verify a recovery point

Finish delivery and reconcile all known consumers. Stop writers. Poll the closed exchange and take a backup following the installed `share/syneqis/exchange-api/custody.md` procedure. Retain the backup manifest pin independently. Use the current journal head, the configured recovery owner, and the corresponding required client and optional scope pins. The example assumes an archive without additional scopes.

```bash
restore_owner=$(python3 -c 'import json,sys
print(json.load(open(sys.argv[1]))["recovery_owner"])' "$lab/plan.json")
observe_drill restored recovery --head "$head_pin" --closed --owner "$restore_owner" \
  --archive "$recovery/archive" --sha256 "$archive_pin"
observe_drill summary report --head "$head_pin"
```

The recovery command forwards `--require-client` (repeat for each required connection), `--authority-receipt-sha256`, `--handoff-plan-sha256` and `--retirement-receipt-sha256` to the custody verifier. It performs the actual restore in a fresh temporary directory. The temporary service must match the installation, contain the last observed audit head and advance by exactly the one restoration event. The monitor rechecks source progress and the exercise compares delivery totals, remaining capacity and connection inactivity. No credential is issued. The temporary copy is removed when the command returns.

The elapsed milliseconds cover restore and verification against the last poll. Each later poll requires a fresh recovery demonstration for that sample. A failed archive check returns a held result with the new journal head, routes the failure to the recovery owner, and remains in this exercise's history. Investigate before repeating. Keep failures and their associated archives for review. The drill establishes no live recovery point, cutover time, paging, continuous availability, disposal behavior or independent operational acceptance. Validate those separately in the selected deployment.

## Interpret and retain the result

| Exit | Meaning |
| --- | --- |
| 0 | `EXERCISED` records at least two polls, a responded and resolved incident, no pending deliveries and a verified restore of the latest observed cut within all exercise bounds. |
| 10 | `HOLD` lists missing steps, expired evidence or missed objectives. Retain the updated head. `RECONCILE` identifies an unconfirmed journal entry after a lost reply. |
| 20 | The command could not verify inputs, history, clock or requested transition, or could not persist its result. Preserve the journal and check for an interrupted publication. |

If a reply is lost, first try `report --head "$head_pin"`. If that fails, `inspect-next --head "$head_pin"` can display exactly one additional entry linked to the retained head. Use the literal `START` for a lost first reply. Compare the complete unconfirmed event with independent records and reconcile it before retaining its digest. This command never authorizes a further write. Missing, divergent or longer unconfirmed histories require external reconciliation.

Use a new private journal for each independently reviewed plan and exercise. Keep all prior journals, including failed runs. Objectives accept 1–31,536,000 seconds with acknowledgement no later than closure. The bounds are 4,096 entries, 4,096 incident IDs, 128 MiB total journal data and 12 MiB plus 4 KiB per entry. Follow the monitor and custody resource limits as well. The operator controls the system clock and storage. A report cannot establish their trustworthiness.
