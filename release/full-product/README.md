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
(cd "$OUTPUT" && sha256sum --check archive.sha256)
```

The builder runs the workspace checks, compares two fresh offline builds and verifies the receipt against Git. It builds and stages the matching release artifacts, exercises the installed workflows, then packs and re-extracts the archive. The final check verifies the extracted inventory and replays three recovery cases before publishing the archive and checksum.

| In `$OUTPUT` | How to use it |
| --- | --- |
| `SYNEQIS-development-<first-eight-commit-characters>-linux-x86_64.tar.gz` and `archive.sha256` | Retain the checksum independently. Share the archive through the approved release channel. |
| `product-build-receipt.json` | Retain a separate copy for source and installation verification. |
| `syneqis-product/` | Run the [installed examples](../../docs/installed-development-build.md) from this staged directory. |
| `install-observation.json` | Check the commit, tree, receipt digest, file count and replayed cases for the extracted archive. |
| `*.log` | Diagnose the failing stage. Check `two-build.log` for compilation, `installed.log` for workflow checks and `recovery.log` for extracted replay. |

If the build stops, keep the evidence directory. A staged directory can exist before archive verification finishes. Correct the cause and use a fresh output path.

## Promote a reviewed revision

Integrate changes through protected `develop`. Compare the tree of the tested revision with the tree promoted by the `develop` to `main` pull request. Rebuild at the actual merged `main` commit so that the archive and manifest identify that revision. Even with identical trees, a merge can change the commit identity.

Retain the archive, independent checksum, receipt and installation observation together. The [CI workflow](../../.github/workflows/qualify.yml) also preserves a development artifact on a successful `develop` push. Neither path records independent partner acceptance.
