# Local evidence exchange

The installed `bin/syneqis-local-exchange` command exercises the existing T04 versioned exchange. Use the retained installation manifest digest, the public synthetic release files and the independently prepared expected set, policy, receipt pin and optional trust.

- `receive` runs the separate verifier before calling the native recipient. The original verified receipt must match the independent pin. A repeated delivery returns the existing intake, and a different admissible receipt under the same key records a conflict.
- `acknowledge` records a separately supplied synthetic acknowledgement using the recipient's existing binding checks. It is an explicit step.
- `reconcile` reopens the durable recipient state for the requested version and audience. Use it after an interrupted response. It recovers a committed acknowledgement without resending the package or writing a review.

Run `bin/syneqis-local-exchange --help` for the scoped inputs, and append `receive --help` or `acknowledge --help` for each step's evidence arguments. Store the recipient SQLite database outside the installation. Keep receipts and trust in their independent custody, and retain the original installation manifest digest with the review record.

The installed exchange test uses public fixture releases and runs separate processes for retry and reconciliation. It holds the recipient writer lock through an acknowledgement attempt, confirms the handoff still awaits acknowledgement, and then discards the response from a committed acknowledgement. The native evidence submitter withdraws the independently reviewed receipt before a new process reconciles the delivery. Exact intake and acknowledgement retries preserve the one delivery record and the withdrawn evidence history. A stale evidence review is refused.

The product reports the exact observed install and the synthetic scope. Recipient review, withdrawal and reliance retain their own histories. A real recurring route and native receipts still require owner adoption.

## Custody and reconciliation

Use a private parent directory on a local filesystem. Each write retains an operation record under `<db>.exchange/` before invoking the native recipient. Its digest binds the local synthetic intent, version, audience, action, offered pin and installation manifest. Intake also retains the original canonical verifier receipt. The directory must belong to the operator with mode 0700 and the records must have mode 0600. Publication uses a synced file, a no-replace hard link and a synced directory. A retry can reuse identical bytes. A record already present with different bytes stops the write. A retained offer alone proves neither intake nor acknowledgement.

Back up this directory alongside a consistent recipient database backup. Keep the independent manifest, receipt and acknowledgement pins separately. The local operator controls file retention. Custody does not provide external attestation or remote replication.

For each command supply the same `--install`, `--manifest-sha256`, `--db`, `--version` and `--audience` before the subcommand.

- On an incomplete or abnormal reply after dispatch, exit 30 and `RECONCILE_REQUIRED` mean the operation may have committed. Run `reconcile --receipt-sha256 PIN` and, for acknowledgement, add `--ack-sha256 PIN` before retrying. Reconcile reads one committed snapshot without reserving the writer. A missing expected acknowledgement remains unresolved. A mismatched observed pin exits 20. The response includes the observed ID, digest, scope and observation time for committed acknowledgements.
- `recover-receipt --receipt-sha256 PIN` checks the committed intake, retained bytes and independent pin before returning the receipt object. Use the original private receipt file named by `receive.custody.file` for consumers requiring canonical bytes. Missing or corrupt custody yields `RECEIPT_RECOVERY_REQUIRED` with exit 30. Restore only independently verified bytes.
- A verifier exit 10 can coexist with an intake exit 0. Check the verification results, including coverage, and the actual intake state. A pending intake stays pending. Review and reliance are reported as `NOT_INSPECTED`. Local delivery confers no partner approval.
- A different receipt at the same intent returns a conflict with exit 10. Status reports the original and the total count, with at most 64 conflict digest pairs. For late trust, `reverify --original-sha256 PIN --successor-sha256 PIN` requires a visible conflict on the same envelope with unchanged evidence and a trust check changing from unverified to valid. It retains a separate proposal for review. The original, conflict and acknowledgement state remain unchanged. The command cannot adjudicate, promote evidence or issue authority.

Run the additional public regressions using `SYNEQIS_BIN_DIR=/path/to/binaries python3 -B tests/test_delivery_exchange.py -v` from the repository root.

## Register and adjudicate local evidence

Use an I01 history, the recipient authority database and the exact inbox selected above. The operator owns the custody directory and retains the receipts, proposals, detached pins and associated verifier observations with that history until a reviewed local retention decision. Provision submitter and independent reviewer sessions separately. The following commands each read one current N03 credential on standard input. Supply a protected credential stream and keep secrets out of command arguments.

1. Supply the common installation and inbox arguments followed by `register --authority AUTHORITY --history HISTORY --case-id CASE --receipt-sha256 ORIGINAL --expires-at EXPIRES --reason REASON`. The command recovers only the original admitted receipt using its independent digest. Missing or corrupt custody blocks registration. For a corrected v2 release, add `--predecessor POSITION` with the current v1 head. Native I01 checks submission permission and records the exact canonical receipt.
2. If changed trust caused a conflict, prepare the proposal with `reverify` above. Independently check both retained receipts, the trust source, the current case position and proposal digest.
3. Under the independent reviewer's session use `resolve --authority AUTHORITY --history HISTORY --case-id CASE --receipt-sha256 ORIGINAL --proposal-sha256 PROPOSAL --predecessor POSITION --decision ACCEPT_TRUST --reason REASON`. The service checks the original receipt, envelope and recorded conflict, verifies the unchanged proposal and records the decision and digest in an I01 review event. An accepted late trust statement leaves the original intake pending and records REVIEW_REQUIRED for a corrected release. REJECT_TRUST records GAP. Neither decision activates reliance. An exact retry reads back the original event. Refresh the case after a stale position or independent challenge.

The public tests exercise synthetic custody only. Recipient agreement on external retention, identity and operating limits remains outstanding.
