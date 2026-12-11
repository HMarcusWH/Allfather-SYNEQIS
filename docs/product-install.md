# Install the offline development build

The install tree contains the declared Rust executables in `bin/`, the compiled Rust libraries in `lib/`, the third-party notices and any additional files declared by the selected product revision. Each installation has an `install-manifest.json` that names the source commit, tree, receipt digest and installed file hashes and modes. Keep the receipt from a trusted two-build replay with the release records.

The build host needs Git, Python 3.11 or later, the pinned Linux x86-64 GNU Rust/Cargo 1.85.1 toolchain and a C linker. For this distributed build, use x86-64 GNU/Linux with glibc 2.39 or later, `/proc` mounted, and `/usr/bin/python3` 3.11 or later with its standard SQLite module. The publisher uses Linux `renameat2` on a local filesystem supporting SQLite locking and atomic no-replace rename. The standalone verifier can run separately on a compatible Linux x86-64 host with the approved evidence and its independent inputs.

From a full product checkout, set `REVISION` to the full selected commit, `RECEIPT` to its two-build product receipt and `INSTALL` to a new directory name under an existing parent. Use the same compiler and build environment as the receipt. To generate a development receipt locally, run `python3 -B tools/replay_public_baseline.py --product "$REVISION" > "$RECEIPT"`.

```sh
REPO=$(git rev-parse --show-toplevel)
WORK=$(mktemp -d)
git clone --no-local --no-checkout "$REPO" "$WORK/checkout"
git -C "$WORK/checkout" checkout --detach "$REVISION"
(
  cd "$WORK/checkout"
  env -i PATH="$PATH" HOME="$HOME" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
    LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" LC_ALL=C CARGO_NET_OFFLINE=true \
    CARGO_HOME="$WORK/cargo-home" CARGO_TARGET_DIR="$WORK/target" \
    RUSTFLAGS="--remap-path-prefix=$PWD=/syneqis-core" \
    cargo build --workspace --release --frozen --offline --target x86_64-unknown-linux-gnu
)
python3 -B "$REPO/tools/stage_product.py" --revision "$REVISION" --receipt "$RECEIPT" \
  --release-dir "$WORK/target/x86_64-unknown-linux-gnu/release" --output "$INSTALL"
```

The staging command checks the receipt against Git and hashes each native artifact as it copies it. A missing file or changed digest aborts publication. A destination that already exists, even an empty directory, is preserved.

To exercise the installed producer, use a fresh directory and run the wrong-workspace synthetic request. It records a refusal without entering the mock callback.

```sh
CASE_WORK=$(mktemp -d)
mkdir "$CASE_WORK/trace"
"$INSTALL/bin/syneqis-cli" fixture --case T04-foreign-workspace --db "$CASE_WORK/source.sqlite" \
  --snapshot "$CASE_WORK/snapshot.json" --trace "$CASE_WORK/trace" --release local-install
```

To assemble an owner build with the wire schemas included, supply the approved archive during staging. Use a fresh installation path for each release.

```sh
python3 -B "$REPO/tools/stage_product.py" --revision "$REVISION" --receipt "$RECEIPT" \
  --release-dir "$WORK/target/x86_64-unknown-linux-gnu/release" --output "$INSTALL" \
  --wire-archive "$WIRE_ARCHIVE"
```

The installer checks the archive against the selected revision, verifies the schema set and its local references, and records the archive SHA-256 and each installed schema in the product manifest. The private archive stays on the build host. [Wire schema staging](runbook.md#install-the-wire-schemas-in-a-release)

A successful build of protected `develop` publishes a Linux x86-64 development archive in the GitHub Actions run for that commit. Inside the downloaded artifact, extract `syneqis-dev-linux-x86_64.tar.gz` and enter `syneqis-product/`. For an owner-assembled archive, use the supplied archive SHA-256 before extraction. Open `share/syneqis/START-HERE.md` in the extracted tree. The manifest identifies the source commit and pins each installed file. The accompanying two-build receipt covers all declared Rust artifacts and source assets. The mathematical checkers and council examples run from this archive. The finite-count R00 example requires the research-result schema, included when the owner stages the v1 schema set. [Installed examples](installed-development-build.md)
