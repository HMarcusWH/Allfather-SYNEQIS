# Install the offline development build

[Documentation](README.md) · [Installed examples](installed-development-build.md) · [Build and release procedure](../release/full-product/README.md) · [Recovery](../ops/product/README.md)

Use an archive if you want to run the product. Use a full Git checkout if you want to reproduce the build or audit it against an independent receipt. The installed workflows run without a Rust toolchain or an earlier service deployment.

## Check the host

Use x86-64 GNU/Linux with glibc 2.39 or later, `/proc` mounted and `/usr/bin/python3` 3.11 or later with SQLite. The publication and storage paths need a local filesystem with SQLite locking and atomic no-replace rename through Linux `renameat2`. Use GNU tar, gzip and `sha256sum` for the archive commands.

```sh
uname -m
getconf GNU_LIBC_VERSION
test -r /proc/self/status
/usr/bin/python3 -c 'import sqlite3, sys; print(sys.version.split()[0], sqlite3.sqlite_version)'
```

Once the archive has been verified and extracted, run `bin/syneqis-check-host --directory "$work"` from the installation root with `work` set to a writable directory on the intended data volume. Use `--minimum-free-bytes` for the site’s free-space requirement. The probe tests cross-process writer exclusion and visibility of the last committed snapshot, then removes its temporary files.

The [exchange rehearsal](installed-development-build.md#rehearse-the-partner-api) also needs permission to open a temporary loopback HTTP listener. The API contract is included in every distribution under `share/syneqis/exchange-api/openapi.json`. It can be read without installing the optional wire schemas.

For a partner developer, the same archive contains the recipient reference implementation, SDK, schemas and conformance exercise. Read `share/syneqis/reference/HANDOVER.md` after extraction. No separate installation of earlier Allfather services is needed. The example uses a disposable loopback service and does not establish a native partner connection.

## Choose the distribution

| Source | What you receive | Verification |
| --- | --- | --- |
| Release builder or owner | `SYNEQIS-development-<short-commit>-linux-x86_64.tar.gz` | Use the owner's independently retained SHA-256. A build with `--wire-archive` also includes the v1 wire schemas. |
| Successful push to `develop` | In the [Actions run](https://github.com/HMarcusWH/Allfather-SYNEQIS/actions/workflows/qualify.yml), download `syneqis-dev-linux-x86_64-<full-commit>` and unpack the artifact wrapper to obtain `syneqis-dev-linux-x86_64.tar.gz`. | Match the run to the intended commit. The workflow retains artifacts for 30 days. The CI archive omits the optional wire schemas. |
| Your own checkout | [Run the distribution builder](../release/full-product/README.md#build-and-verify) to produce an archive, a staged install and verification records. | The builder compares two clean builds and replays recovery against an extracted copy. |

The archive digest covers the inner `.tar.gz`. The Actions wrapper, install manifest and build receipt each have different bytes. Use a trusted archive digest or perform the [source-side audit](#audit-the-installation) against a separately retained build receipt before executing the installed programs.

## Verify and extract an archive

Set `ARCHIVE` to the path of the tarball and `ARCHIVE_SHA256` to the trusted lowercase SHA-256 of that tarball. Run the following in Bash. It stops on a mismatch and extracts into a new directory with the recorded file modes.

```sh
(
  set -eu
  : "${ARCHIVE:?Set ARCHIVE to the tarball path}"
  : "${ARCHIVE_SHA256:?Set ARCHIVE_SHA256 to the trusted archive digest}"
  printf '%s  %s\n' "$ARCHIVE_SHA256" "$ARCHIVE" | sha256sum --check --strict -
  dest=$(mktemp -d)
  tar --same-permissions --no-same-owner -xzf "$ARCHIVE" -C "$dest"
  printf 'Installation directory is %s/syneqis-product\n' "$dest"
)
```

If you have a trusted receipt only, extract the selected artifact into a fresh directory under your control and audit it before running the examples. Set `INSTALL_TREE` to the absolute path of the extracted `syneqis-product` directory. Keep databases, generated files and credentials outside it.

| Path in the installation | Contents |
| --- | --- |
| `install-manifest.json` | Git commit, tree, build receipt digest, installed file hashes and modes |
| `product-build-receipt.json` | Archive copy of the two-build receipt |
| `bin/` and `lib/` | Installed commands and compiled libraries |
| `share/syneqis/` | `START-HERE.md`, `RELEASE-NOTES.md`, workflow guides, examples and supporting files |
| `schemas/v1/` | Optional owner-staged schemas used by the finite-count example and selected analytical replays |

## Audit the installation

From the matching source checkout, set `REVISION` to the full expected commit, `RETAINED_RECEIPT` to the separately held two-build receipt and `INSTALL_TREE` as above. For an owner build containing schemas, add `--wire-archive "$WIRE_ARCHIVE"` with the corresponding approved v2.2 archive.

```sh
python3 -B ops/product/check_install.py --revision "$REVISION" \
  --receipt "$RETAINED_RECEIPT" --install "$INSTALL_TREE"
```

Compare the returned `commit`, `tree` and `receipt_sha256` with your records. An inventory mismatch can indicate an unexpected file, changed bytes or changed permissions. Preserve that copy for diagnosis. The [operations guide](../ops/product/README.md) covers `--replay` and the three recovery checks.

## Run the first case

```sh
cd "$INSTALL_TREE"
work=$(mktemp -d)
bin/syneqis-feedback --out "$work/feedback" > "$work/result.json"
python3 -m json.tool "$work/result.json"
```

Expect `feedback_records` to equal 4. The [briefing walkthrough](installed-development-build.md#follow-a-briefing-from-capture-to-feedback) explains each file. To inspect a single record in a local browser, use the [workbench example](../apps/workbench/README.md#run-with-a-local-synthetic-record).

## Rehearse the developer handover

From the verified installation root, run the [handover example](installed-development-build.md#rehearse-the-proposed-recipient-interface).

```sh
cd "$INSTALL_TREE"
lab=$(mktemp -d)
python3 -IB share/syneqis/reference/rehearse.py --output "$lab/reports"
```

Expect a PASS report with 37 resources and 914 HTTP checks, matching receipt inventories after restart and expected holds after challenge and correction. Keep the report directory outside the installation. For a separate local implementation, follow the installed handover guide and use only synthetic fixtures and temporary local role tokens.

## Stage an existing build manually

Use this path when you already have a trusted two-build receipt and want to stage the exact recorded revision. Run from the repository root in a fresh shell with the same build environment and compiler as the receipt. Set `REVISION` and `RETAINED_RECEIPT` as above. The selected commit must be reachable in the clone. The following creates a new install path and a clean build directory outside the repository.

```sh
REPO=$(git rev-parse --show-toplevel)
WORK=$(mktemp -d)
INSTALL_TREE="$WORK/syneqis-product"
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
python3 -B "$REPO/tools/stage_product.py" --revision "$REVISION" --receipt "$RETAINED_RECEIPT" \
  --release-dir "$WORK/target/x86_64-unknown-linux-gnu/release" --output "$INSTALL_TREE"
```

To include the optional v1 schemas, add `--wire-archive "$WIRE_ARCHIVE"` to the staging command before running it. The installer checks the archive pin and schema references. Keep the original archive on the build host. The destination must be new, even if an existing directory is empty. Staging alone leaves the receipt outside the tree. The distribution builder bundles a copy during packaging.

To exercise the producer's refusal path after verification, use the wrong-workspace fixture. It records a refusal without entering the mock callback.

```sh
CASE_WORK=$(mktemp -d)
mkdir "$CASE_WORK/trace"
"$INSTALL_TREE/bin/syneqis-cli" fixture --case T04-foreign-workspace --db "$CASE_WORK/source.sqlite" \
  --snapshot "$CASE_WORK/snapshot.json" --trace "$CASE_WORK/trace" --release local-install
```
