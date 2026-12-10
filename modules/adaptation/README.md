# Tenant configuration and PromptOps history

The local N18 profile stages an immutable configuration and prompt version.
A candidate binds its scope, slot, version, modality and four raw SHA-256 pins.
The pinned bytes are the configuration, prompt, provider descriptor and response
schema. Provider descriptors name a fixture backend and local model identifier.

The authenticated owner stages an exact candidate through
`LocalAuthority::stage_adaptation`. A separately authorized operator records a
pinned conformance report with `assess_adaptation`. A passing report records a
nonempty suite, complete passage and zero blocking regressions. Staging and
assessment leave the selection empty or preserve the previous selection.

`SelectionPlan::action_bytes` creates the exact proposal and action bytes.
The plan fixes the candidate, assessment, expected current selection and
optional restore target. The proposal cites the assessment report as evidence.
An independent human approves the exact action through the usual decision path.
`apply_adaptation` rechecks the consumed approval, current signing authority,
producer eligibility and original session in the same writer transaction as the
selection. A competing transition or a superseded assessment is refused.
An exact retry returns the prior receipt without appending another selection.

Rollback appends a separately approved event selecting an earlier recorded
configuration for the same scope and slot. The previous current event, restored
target and exact action remain in the history. `resolve_adaptation` requires
current read authority and all four byte pins. It can read the latest selection
or an exact historical receipt. Resolved data carries a selection receipt for
diagnostic and audit use.

Run the installed synthetic workflow with
`syneqis-cli adaptation-demo --out NEW_DIRECTORY`. It selects independent
tenant configurations, refuses a failed assessment and substituted provider pin,
applies a separately approved rollback, and resolves current and historical
versions after reopening the database.
