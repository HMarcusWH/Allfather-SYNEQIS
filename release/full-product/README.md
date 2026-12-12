# Reproduce the standalone distribution

Use this procedure to turn a reviewed Git revision into an offline development archive. To run an existing archive, go to [installation](../../docs/product-install.md). See [release notes](RELEASE-NOTES.md) for the scope of the local checks.

## Prepare the builder

Use a clean, full Git checkout on the [supported Linux host](../../docs/product-install.md#check-the-host). Install Git, a C linker, GNU tar, gzip and Rust/Cargo 1.85.1 for `x86_64-unknown-linux-gnu`. The bootstrap check uses the Rustup `+1.85.1` selector. Ensure that `rustc` and `cargo` resolve to the pinned toolchain even when the replay runs outside the checkout. No registry downloads are needed during the build.

Two optional inputs change what gets exercised.

- To stage the v1 schemas and run their analytical consumers, add `--wire-archive "$WIRE_ARCHIVE"` to the build command. Use the owner-supplied, pinned v2.2 archive. Keep it outside the repository.
- To run the installed browser checks, make Python Playwright available and export `SYNEQIS_CHROMIUM_BINARY` with the absolute path of a local Chromium executable. The default run covers the workbench without driving a browser.

## Build and verify

Run from the repository root. The script checks that the supplied full SHA is the clean checkout's `HEAD` at the start and again before publication. Run in a new output directory for every attempt.

```sh
REVISION=$(git rev-parse HEAD)
OUTPUT=$(mktemp -d)/product
python3 -B release/full-product/build.py --revision "$REVISION" --out "$OUTPUT"
(cd "$OUTPUT/distribution" && sha256sum --check archive.sha256)
```

The builder probes the output filesystem, runs the workspace checks and compares two fresh offline builds. It removes each temporary tree before starting the next one. After the builds agree, it retains only the second build’s named release files and checks their digests again. Staging verifies the receipt against Git and each file against the receipt. The installed workflows include the Track A demonstration.

The builder extracts the archive into a new directory, checks the extracted inventory and replays three recovery cases. It syncs the archive and checksum and publishes the pair in one no-replace directory rename, then syncs the output directory. If this last operation fails, the complete pair may already be visible. Treat any failed attempt as unapproved. The publication check covers visibility on a supported local filesystem. Power-loss behavior needs separate host-specific validation.

| In `$OUTPUT` | How to use it |
| --- | --- |
| `distribution/SYNEQIS-development-<first-eight-commit-characters>-linux-x86_64.tar.gz` and `distribution/archive.sha256` | Retain the checksum independently. Share the archive through the approved release channel. |
| `product-build-receipt.json` | Retain a separate copy for source and installation verification. |
| `syneqis-product/` | Run the [installed examples](../../docs/installed-development-build.md) from this staged directory. |
| `install-observation.json` | Check the commit, tree, receipt digest, file count and replayed cases for the extracted archive. |
| `host-observation.json` | Check system and shell interpreters, SQLite support, publication and space on the output filesystem. |
| `*.log` | Diagnose the failing stage. Check `two-build.log` for compilation, `installed.log` for workflow checks and `recovery.log` for extracted replay. |

If the build stops, keep the evidence directory. A staged directory can exist before archive verification finishes. Correct the cause and use a fresh output path.

## Check test coverage

Run the same public Python suite selection as CI after a successful local build.

```sh
python3 -B tools/public_tests.py --install "$OUTPUT/syneqis-product"
```

The runner lists tracked test modules and rejects missing special-purpose scripts, unrouted modules and empty test groups. It uses separate Python processes for the selected directories. Installed scripts already run during the build. Inspect `installed.log` for browser and wire-schema omissions. To require both inputs, run `python3 -B tools/check_installed_research.py "$OUTPUT/syneqis-product" --require-browser --require-schemas` with the browser variable set and the optional schemas staged.

External comparisons stay out of public jobs. In the separate controlled checkout, `python3 -B tools/public_tests.py --install "$OUTPUT/syneqis-product" --require-references` requires all four reference inputs described in the FFBBP, Permansson and Encabulator guides. Cargo prints the ignored R00 tests in `two-build.log`. Those tests require independently supplied vectors and a schema. Retain their outcomes separately from the public run.

## Promote a reviewed revision

Integrate changes through protected `develop`. Compare the tree of the tested revision with the tree promoted by the `develop` to `main` pull request. Rebuild at the actual merged `main` commit so that the archive and manifest identify that revision. Even with identical trees, a merge can change the commit identity.

Retain the archive, independent checksum, receipt and installation observation together. The [CI workflow](../../.github/workflows/qualify.yml) runs the same builder with `--ci-archive-name` for the fixed `syneqis-dev-linux-x86_64.tar.gz` filename. A successful `develop` push retains that development artifact and a separate `syneqis-observations-<full-commit>` artifact. The second download contains the checksum, receipt, install and host observations and workflow identity. Match both downloads to the same commit, run and attempt. Independent custody of the trusted digest remains a separate review step. Neither path records independent partner acceptance.
