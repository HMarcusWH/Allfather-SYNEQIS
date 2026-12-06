# Agent instructions — public D0 repository

Read `docs/build-freeze.md`, `docs/claim-ceilings.md` and `build/packet-index.json` before making any change. The public index is a discovery projection of the v2.3 control catalogue; it is **not** a grant, acceptance ledger or complete implementation specification. Obtain the exact private engineering release identified by its archive hash from the operator. Verify its inventory and applicable lineage before starting. Never copy those releases into this public checkout.

## Assignment protocol

1. Record the repository, integration ref, complete base commit and clean worktree. Only an authenticated operator/coordinator may issue a revision-bound packet. A role label or GitHub issue does not authorize an edit. Without a grant, stop at planning and report the blocker.
2. Use an isolated branch/worktree. Keep the candidate's writes within the exact granted paths, including intermediate commits. Read shared inputs only at their pinned revisions. A01 integrates; A07 is independently controlled and holds expected outputs, tests, commands and review receipts outside candidate custody.
3. Implement the frozen contract exactly. Do not select new dependencies, change schemas/interfaces, widen the semantic domain, edit policy or qualification inputs, or relax expected outcomes to make CI green. Return contradictions and missing decisions to the coordinator. Keep scope exclusions explicit. No generated proof or synthetic result creates operational authority.
4. Submit the full candidate SHA, base SHA, changed paths and commands; preserve errors and raw evidence in the authorized private review location. Do not self-accept, merge, or advance the ledger. Only after independent acceptance and an observed exact merge may dependents become eligible.

## Build and public boundary

D0 is local/synthetic; no real providers, credentials, tenant data, partner writes, live operations or research execution. The six-crate dependency graph is pinned. Use Rust/Cargo 1.85.1, x86_64-unknown-linux-gnu, the frozen path-only lock and `cargo build --workspace --release --frozen --target x86_64-unknown-linux-gnu`. Python 3.11+ is used for control and independent checks. The SQLite runtime selection and helper/platform adoption remain packet gates. Do not run supplier code or download private files in public CI. Keep GitHub Actions credentials read-only and do not publish private logs or held-out labels.

Do not change governance files, CI, public pins or the packet index from an implementation packet. Request an explicit integrator change. Git path checks and this document do not authenticate agents; the operator must enforce account and filesystem isolation, protected-branch review and private ledger custody.

The initial seven packets are not the complete D0 release. A declaration build and scoped packet review are not product qualification. All remaining research and partner work is separately gated.
