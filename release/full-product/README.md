# Reproduce a standalone development distribution

Use a clean checkout of the intended revision, the pinned Rust/Cargo 1.85.1
toolchain and the local Linux x86-64 runtime documented in the installed guide.
Choose a fresh output directory outside the checkout.

```sh
python3 -B release/full-product/build.py --revision "$REVISION" --out "$OUTPUT"
```

Supply `--wire-archive "$RETAINED_WIRE_ARCHIVE"` to include the pinned v1 wire
schemas and run their installed analytical consumers. Set
`SYNEQIS_CHROMIUM_BINARY` to an available Chromium executable in an environment
with Playwright when running the installed browser checks.

The build compares two fresh offline Cargo builds, stages the retained toolchain
artifacts, and exercises the installed decision, evidence, analysis, exchange,
workbench and recovery paths on local fixtures. It extracts the distribution and
checks its full inventory against the build receipt before recording the archive
SHA-256. The output retains command logs, the source/build receipt and the
extracted-install observation. This development evidence is available without
earlier service deployments, partner credentials or partner data.

Promote an audited release with a pull request from `develop` to `main`.
Check that the protected merge has the exact tested source tree. Build the
published archive at the merged `main` revision so its install manifest names
the public release commit. Retain the archive checksum and the verification
receipt together.
