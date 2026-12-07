# Public build freeze — preparation, not admission

Historical D0 repository: `HMarcusWH/Allfather-SYNEQIS` (public). The original packet integration ref was `main`. Native product development uses protected `develop` and the [versioned workspace manifest](../build/product-workspace-v1.json). Replay this freeze against its recorded revisions. Git SHA-1 object identity; SHA-256 for release and input byte pins. The private master archive retains original v2.2/v2.3/v2.4 engineering materials and reviewer evidence. No private Drive link or credential is needed by public CI.

## Public baseline

The public declaration workspace is the exact 15-file six-crate projection of v2.2, with no external Cargo dependency. `build/declaration-pins.json` records its source archive, bytes and nine local dependency edges. It intentionally excludes the research/partner interface mirror (`mirror/lib.rs`, `mirror/types.rs`), proprietary supplier archives and private reviewer material. `THIRD_PARTY_NOTICES.md` documents the current declaration-only scope. This is a staged public projection, not a replacement for the original v2.3 catalogue. Before 01 can be accepted, the owner and A07 must reconcile the full original 18-path packet, including the private mirror, with the adopted public build projection. Do not fabricate a full baseline acceptance.

## Initial assignments

`build/packet-index.json` is a reduced, public work map, not the coordinator's authoritative `packets.json`. Each listed release is identified by its original SHA-256. The private release supplies the implementation contract, exact fixtures, evaluator and gate commands. Use the original v2.3 coordinator and v2.4 lineage checks. The wire capture addendum belongs to 03 before 04; the producer SQL migration and evidence-record file are read-only inputs of 06 and 07. No broad research or partner implementation is admitted here.

| Packet | Writer role | Prerequisite | Scope |
|---|---|---|---|
| 01-baseline | A01 | Owner scope | Pin workspace, rights, toolchain |
| 02-wire-values | A02 | 01 accepted and merged | Values and native digest profiles |
| 03-wire-records | A02 | 02 accepted and merged | Wire records, schema binding, capture addendum |
| 04-read-verify | A04 | 03 accepted and merged + capture preflight | Offline verifier |
| 05-local-producer | A03 | 03 accepted and merged + storage gate | Synthetic source |
| 06-export | A05 | 05 accepted and merged | Scoped export |
| 07-handoff | A06 | 04 AND 06 accepted and merged + storage gate | Recipient and CLI |

## Operator activation (private)

1. Adopt the public projection and source-use rights explicitly, reconcile the 01 private mirror and designate actual distinct writer and reviewer identities. Role labels A00–A07 alone are not authenticated principals.
2. Set `main` branch protection/rulesets to require PRs, successful `public-control` and `workspace-build` checks, and independent review. Block force pushes/deletion and direct unreviewed integration; use separately controlled reviewer credentials. GitHub rules must be verified by the owner. CODEOWNERS is routing only until enforced.
3. Clone the canonical repository into a trusted integrator checkout. Keep private engineering releases, ledger and evidence outside it. Use Git 2.31+, Python 3.11+, Rust/Cargo 1.85.1 and the selected local Linux x86_64 host. Adopt exact dependency/rights and platform choices; later SQLite and publication helper choices have separate gates.
4. From the extracted original v2.3 controller (do not use the public projection as its catalogue):

```sh
PRODUCT=/absolute/path/to/trusted/product-checkout
LEDGER=/absolute/private/path/to/state.sqlite
COORDINATOR=actual-authenticated-operator-id
BASE=$(git -C "$PRODUCT" rev-parse refs/heads/main)
python3 -B control.py --db "$LEDGER" init --repo "$PRODUCT" --ref refs/heads/main --base "$BASE" --coordinator "$COORDINATOR"
python3 -B control.py --db "$LEDGER" status
python3 -B control.py --db "$LEDGER" show 01-baseline
```

Initialize only in operator custody, against the actual observed head, before integrating a baseline candidate. Use `control.md` from v2.3 to bind the owner-scope decision and create the `authorize`, `assign`, `start`, `submit`, `accept` and `merge` events. A07 verifies the exact candidate with private reference checkers (including the mirror). A01 records an observed merge after review. Do not treat staging, GitHub CI, issue creation or this guide as authorization. The private ledger is authoritative and must never be published. Account-level isolation, protected branch and evaluator custody are separate from SQLite role labels.

## Public CI evidence

CI checks public publication boundaries, packet structure, toolchain identity, Cargo graph and the frozen offline build. Baseline branch `build/01-baseline` also checks the 15 file hashes against the original v2.2 projection. The control-only initial main commit explicitly reports no workspace. After a workspace exists, removing it fails. For the bootstrap PR, CI builds the checked-out merge result with full logs; the reviewer still checks the exact submitted head. Hosted CI installs the official pinned Rust release; that environment is not asserted identical to the earlier Debian compiler build. Public CI has no private evaluator inputs and is not the independent acceptance gate. Never label all product tests passed merely because this workflow passes.
