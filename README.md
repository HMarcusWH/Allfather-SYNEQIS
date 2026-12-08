# Allfather-SYNEQIS

SYNEQIS is being built here as a standalone product. Its planned scope includes the Allfather decision engine, business intelligence workflows, evidence exchange and mathematical verification. Product development uses the protected `develop` branch. [Development tree](https://github.com/HMarcusWH/Allfather-SYNEQIS/tree/develop) · [Product roadmap](docs/product-roadmap.md)

The public Rust workspace includes the six original D0 crates, a typed identity kernel, shared SQLite storage, historical access evaluation and native research contracts. The local record store preserves exact reference and payload bytes across import, retry and readback. The CLI can produce a synthetic case, export its evidence and record local intake and review. The verifier runs as a separate executable. The bounded Encabulator checker verifies exact affine certificates offline. The installed council demo links exact mathematical receipts from FFBBP or Permansson to independent assessments and durable arbiter verdicts. The roadmap tracks the remaining decision-engine and BI work. [Workspace](Cargo.toml) · [Local handoff runbook](docs/runbook.md)

Five mathematical operations now feed the native decision chain. The installed approval demo records the council verdict, an independent human decision and one synthetic local write. A separate read-only checker can count the effects for a named request against a retained ledger checkpoint. [Run the installed workflow](docs/installed-development-build.md#observe-an-approved-local-write)

Native scheduled intake captures an approved local evidence revision, recovers its first receipt on retry, and preserves correction history. [Run the intake example](docs/installed-development-build.md#capture-a-scheduled-evidence-revision)

## Build and test

From a checkout of `develop` on Linux x86-64 with Rust 1.85.1 and the GNU target installed, run these checks.

```sh
python3 -B tools/check_public_bootstrap.py --workspace
cargo +1.85.1 build --workspace --release --frozen --offline --target x86_64-unknown-linux-gnu
cargo +1.85.1 test --workspace --frozen --offline --target x86_64-unknown-linux-gnu
```

For a runnable local distribution, follow [Install the offline development build](docs/product-install.md). Public CI checks source and synthetic cases. SYNEQIS will independently qualify the final build. The frozen D0 materials describe the scope and role assignments for the initial seven packets. [Agent instructions](AGENTS.md) · [Public build freeze](docs/build-freeze.md) · [Packet index](build/packet-index.json) · [Claim ceilings](docs/claim-ceilings.md)

The repository is public for development and CI. The original SYNEQIS product code has no public license grant. Included upstream material retains its stated license. Original supplier archives, confidential partner records, private evaluation material, credentials and coordinator ledgers remain outside the repository. Source reuse and publication follow the owner's rights decisions. [Third-party notices](THIRD_PARTY_NOTICES.md)
