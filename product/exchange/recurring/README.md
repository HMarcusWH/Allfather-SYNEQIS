# Local evidence exchange

The installed `bin/syneqis-local-exchange` command exercises the existing T04 versioned exchange. Use the retained installation manifest digest, the public synthetic release files and the independently prepared expected set, policy, receipt pin and optional trust.

- `receive` runs the separate verifier before calling the native recipient. The original verified receipt must match the independent pin. A repeated delivery returns the existing intake, and a different admissible receipt under the same key records a conflict.
- `acknowledge` records a separately supplied synthetic acknowledgement using the recipient's existing binding checks. It is an explicit step.
- `reconcile` reopens the durable recipient state for the requested version and audience. Use it after an interrupted response. It recovers a committed acknowledgement without resending the package or writing a review.

Run `bin/syneqis-local-exchange --help` for the scoped inputs, and append `receive --help` or `acknowledge --help` for each step's evidence arguments. Store the recipient SQLite database outside the installation. Keep receipts and trust in their independent custody, and retain the original installation manifest digest with the review record.

The installed exchange test uses public fixture releases and runs separate processes for retry and reconciliation. It holds the recipient writer lock through an acknowledgement attempt, confirms the handoff still awaits acknowledgement, and then discards the response from a committed acknowledgement. The native evidence submitter withdraws the independently reviewed receipt before a new process reconciles the delivery. Exact intake and acknowledgement retries preserve the one delivery record and the withdrawn evidence history. A stale evidence review is refused.

The product reports the exact observed install and the synthetic scope. Recipient review, withdrawal and reliance retain their own histories. A real recurring route and native receipts still require owner adoption.
