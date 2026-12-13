# Rehearse the pilot with synthetic records

The recipient owns control decisions. These two local commands run separately. One compares the governed offline v2 feed to a proposed mapping. The other checks the HTTP v1 service against operator limits. Neither command opens a connection, updates authority, stores a secret or activates a policy.

To use the same format over a separate local HTTP service, follow the installed `share/syneqis/exchange-api/pilot-api.md` guide. Its mapping must explicitly name `loopback-feed-v2`. The default example below retains the offline interface. To journal v1 alerts, practice acknowledgement and time a stopped restore, use [the operations guide](operations.md).

## Compare a recipient mapping

Continue the Bash example from the installed `share/syneqis/exchange-api/governed-feed.md`. Keep the mapping and the report in recipient custody. Use fictional aliases. The example generates a proposal from the selected channel for a disposable exercise. Obtain a reviewed mapping and its independent SHA-256 before relying on any external comparison.

```bash
pilot=bin/syneqis-pilot-check
view=("${scope[@]}" --feed "$file" --feed-sha256 "$(feed_hash "$file")")
"$pilot" example "${view[@]}" --valid-from 2030-01-01T00:00:00.000Z > "$lab/map.json"
mapping=(--mapping "$lab/map.json" --mapping-sha256 "$(feed_hash "$lab/map.json")")
status=0
"$pilot" compare "${view[@]}" "${mapping[@]}" --at 2030-01-02T00:00:00.000Z \
  > "$lab/comparison.json" || status=$?
case "$status" in
  0|10) python3 -m json.tool "$lab/comparison.json" ;;
  *) exit "$status" ;;
esac
```

Keep the prior file and its independent pin. Add `--previous FILE --previous-sha256 PIN` to the view arguments on every subsequent read. This checks that the entire earlier feed is a prefix. It cannot detect a newer feed withheld by its custodian.

* The source fields match the exact channel, recipient, scope, purpose, disclosure view, edition and profile version. The channel depends on the issuer-selected sharing grant. A new channel needs a new mapping. No source identity table accompanies the feed.
* Target fields name the fictional tenant, workspace, edition, intake service and independent reviewer. Use lowercase aliases starting with a letter and containing up to 48 letters, digits or hyphens. The labels must distinguish the two roles. This check cannot authenticate the people or establish actual separation of duties.
* Each of B006, D003 and E015 maps its exact test and required witnesses to a distinct recipient control and positive integer rule version. For an exclusion, set `applicability` to `EXCLUDED` and `exclusion` to a reason alias. The fixed grant order records the local v1 rule. Resolve disagreements about that rule with the owner before proceeding.
* Both validity windows have exclusive ends. The earlier of evidence expiry and mapping expiry wins. The example sets a fictional mapping start of 1 January 2030. Set the actual exercise interval in the proposed mapping. Use UTC with milliseconds.
* Each execution and control receives one comparison with the latest records from **all** case aliases. Inspect each behavior and gap. Exclusions, missing review, challenges, withdrawals, incomplete evidence, conflicting behavior and an invalid window hold the comparison. An observed failure remains visible for the recipient to judge. A reviewed record conveys no automatic approval.

A valid comparison exits 0 if all rows can be reviewed or 10 if any rows are held. Exit 20 indicates a verification error. Never interpret exit 0 as a control assessment.

### Check returned records

A recipient may separately supply `--reply FILE --reply-sha256 PIN` to `compare`. The proposed JSON shape is `track-a/pilot-return/1`. It contains exactly `schema`, `mapping_sha256`, `feed_sha256`, `reviewer` and `decisions`. The two pins cover the exact input bytes. Each decision names one eligible row by `execution` and `target`, with a `disposition` of `SUPPORTED`, `ADVERSE` or `UNKNOWN` and a `receipts` array. Include the original governed-feed RECEIVED objects for every contributing review in the comparison's record order. Use a nonempty subset of distinct rows. Recheck with a fresh reply after a changed feed or mapping.

The command compares content and returns declarations separately. The owner must independently verify receipt custody, supported intake semantics and reviewer identity. The example's `offline-feed-v2` interface is local. No inbound HTTP submission or native SYNEQIS write is configured.

## Monitor the HTTP v1 service

Continue after `exchange sync` in the installed `share/syneqis/exchange-api/README.md` before revoking the connection. Use a private operator directory and a separately pinned service plan. The values below are illustrative. Times are UTC Unix seconds.

```bash
umask 077
now=$(date +%s)
cat > "$lab/plan.json" <<PLAN
{
  "schema": "exchange/service-plan/1",
  "manifest_sha256": "$pin",
  "valid_from": $now, "valid_until": $((now+3600)),
  "connections": {"trial": {"workspace": "lab-a", "sources": ["pilot"]}},
  "limits": {"pending_count": 50, "pending_seconds": 120, "source_seconds": 240,
             "rotate_before_seconds": 300, "positions_remaining": 1024},
  "on_call": "intake-team", "recovery_owner": "restore-team"
}
PLAN
plan_pin=$(sha256sum "$lab/plan.json" | cut -d' ' -f1)
observe=(bin/syneqis-exchange-monitor --state "$state" --plan "$lab/plan.json" --plan-sha256 "$plan_pin")
status=0
"${observe[@]}" > "$lab/first.json" || status=$?
case "$status" in
  0|10) python3 -m json.tool "$lab/first.json" ;;
  *) exit "$status" ;;
esac
```

Name every connection and its complete sorted unique list of sources. The v1 exercise uses tenant-a and review-lab. Poll within the approved plan interval, including its start and excluding its end. On subsequent polls append `--previous "$lab/first.json" --previous-sha256 "$prior_pin"` with a separately retained digest of the **whole** last output, including the newline. Use a fresh destination. Retain every result and a separate record of the active plan, previous observation, host clock and release. Reconcile externally across a plan change.

| Exit | Operator response |
| --- | --- |
| 0 | Retain this point-in-time observation. Continue planned monitoring. |
| 10 | Route each alert to its named owner. Inspect source availability and age, recipient scope, backlog, expiry and capacity. Reconcile omissions and held sources before proceeding. Stop admission before a history fills. |
| 20 | Stop and verify the plan, installation, time, previous pin and audit history. Recover from a checked cut only after reconciliation. |

Alerts trigger at the threshold. An earlier connection freshness deadline takes precedence. Plans accept up to 1 MiB. Each observation is bounded at 12 MiB. The monitor reads one verified transaction and checks the previous audit position, head and reported source refresh times. A source refresh can update its local check time without adding an audit event. Preserve the source evidence separately. The monitor cannot establish completeness of the upstream population or the truth of the host clock. It does not page a team or restart work. The service owners set the actual limits and recovery objectives, test routing and approve escalation, rotation and restart procedures.
