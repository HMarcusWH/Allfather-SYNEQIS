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

## Assemble the integration kit

The 0.1.0 development distribution is the runtime and synthetic partner implementation kit. Do not copy its installed files into a different hierarchy: the manifest, guides and examples identify their original paths. Start at the [developer handover](../../product/exchange/reference/HANDOVER.md).

| Deliverable | Location or source |
| --- | --- |
| Runtime and standard evidence exchange | Verified archive, including `bin/`, `lib/` and `share/syneqis/exchange-api/` |
| Recipient contract | `share/syneqis/reference/generated/SYNEQIS-Reference-OpenAPI.json`, `routes.csv`, `requests.json` and the offline catalogue in the same directory |
| Operational contract | `share/syneqis/reference/operations-openapi.json` |
| SDK and examples | `share/syneqis/reference/syneqis_sdk.py`, `syneqis_models.py`, `examples/` and `example-profile.json` |
| Reference and conformance | `share/syneqis/reference/reference_service.py`, `conformance.py`, `connection.py`, `rehearse.py` and supporting files in that directory |
| Installation and operation | `share/syneqis/START-HERE.md`, `RELEASE-NOTES.md`, `reference/HANDOVER.md` and the installed recovery guides |
| Source-side verification | Matching full source checkout, [release tools](README.md), [qualification evidence checker](../../qualification/campaign/README.md) and tracked test suites |
| Evidence | Independently retained checksum, build receipt, installation and host observations, completion record and test reports from the selected build |

The recipient proposal contains 37 submission routes, 37 readback routes, resource discovery and six operational routes (81 operations). This count excludes the separate v1 exchange and governed v2 pilot interfaces. The proposal is not an inventory of an existing SYNEQIS service.

After verifying the extracted archive and the host, run the installed handover example from the installation root. Use a new private report directory outside it.

```sh
lab=$(mktemp -d)
python3 -IB share/syneqis/reference/rehearse.py --output "$lab/reports"
```

The example checks 914 HTTP observations over four phases. Fresh delivery and restart reconcile with no holds. Challenge and correction must hold the affected 21 baseline records and the extra current correction record. The exercise checks 38 current receipts and one superseded historical receipt. The exported reports retain the summary and four current inventories, not the complete historical journal. A held result in the advanced phases is expected; it is not operational acceptance. The client can also check a separately implemented local recipient using the published fixtures.

### Release and delivery checklist

- [ ] Select the reviewed full Git commit and verify the corresponding tree, clean build, public tests and installation replay.
- [ ] After promotion to `main`, rebuild against its actual merged commit. Do not relabel a `develop` artifact as a `main` artifact. The current workflow uploads development artifacts only for pushes to `develop`; a green `main` run does not by itself retain a downloadable main archive or complete custody record.
- [ ] Retain the successful build marker and its complete referenced files, the archive digest and the separate public test and handover reports. Verify completion and private custody using the following sections.
- [ ] Review the applicable source-use and delivery permissions, including [third-party notices](../../THIRD_PARTY_NOTICES.md). The repository's public visibility does not grant a general license. Do not include supplier archives, real tenant records, private vectors, credentials or independent reviewer material in the partner development kit.
- [ ] Provide the selected archive, matching source revision and developer documentation through an approved channel. Record the approved recipient, revision, archive digest and any separately permitted source materials.

The kit is for a trusted local synthetic integration exercise. SYNEQIS owners still select the native controls, identity mappings, supported transport, acknowledgement semantics and operational requirements. Their developers implement the native mapping and demonstrate compatibility. Independent reviewers evaluate the frozen qualification campaign and six formal obligations. These activities do not become complete merely because the kit is delivered.

## Verify completion and prepare the independent review

Capture the successful builder's JSON output and keep its `completion_sha256` in separate custody. Only a successful exit returns the digest after publication, synchronization and source recheck. A visible archive or marker from an interrupted run is insufficient. The following command checks a retained result from a clean checkout at the same revision.

```sh
python3 -B release/full-product/build.py --out "$OUTPUT" --revision "$REVISION" \
  --verify-completion "$COMPLETION_SHA256"
```

Keep `build-complete.json` and all ten files under its relative paths. The record binds the revision, tree, archive, checksum, build receipt, installation manifest, installation and host observations, two logs, public replay and six bounded RFSA samples. Verify the installed files with the installation checker before running them. A new merge requires its own successful attempt. Preserve earlier failures separately. The hosted workflow has its own upload selection. An operator retaining only the default CI downloads will need a new full build to collect this record.

## Retain the completed build in private custody

For OPS-05, the authorized release custodian can retain the completion marker and its ten files as one deterministic uncompressed USTAR file. This includes the compressed product archive and plain-text logs. Use approved private storage and transport. The carrier has no encryption. Keep it outside Git and public CI. Obtain the full approved commit separately. After an authorized promotion, select the actual merged `main` commit and rebuild there. The command checks the clean checkout, full revision and tree. Approval of a merge and its branch identity remain with the release owner.

Retain the successful builder's `completion_sha256` and `sha256` separately as `COMPLETION_SHA256` and `ARCHIVE_SHA256`. Set `PRIVATE` to an existing owner-only directory outside the checkout. Use direct paths without symlinks. Run from the selected clean checkout on the supported Linux host.

```sh
umask 077
CARRIER="$PRIVATE/SYNEQIS-$REVISION.tar"
python3 -B release/full-product/retain.py --out "$OUTPUT" --carrier "$CARRIER" \
  --revision "$REVISION" --completion-sha256 "$COMPLETION_SHA256" --archive-sha256 "$ARCHIVE_SHA256"
```

At receipt, use the same approved revision and the independently retained digests. For a readback check alone, omit `--restore`. Restoration writes the eleven evidence files to a fresh directory. Use the separate installation procedure for the nested distribution.

```sh
python3 -B release/full-product/retain.py --verify --carrier "$CARRIER" --restore "$PRIVATE/restored" \
  --revision "$REVISION" --completion-sha256 "$COMPLETION_SHA256" --archive-sha256 "$ARCHIVE_SHA256"
```

The command rechecks the exact member list, contents and release observations before publication. It refuses links, malformed headers, extra members, existing destinations, carriers above 512 MiB and JSON evidence above 16 MiB per file. The marker is limited to 64 KiB. A successful exit prints the carrier SHA-256 and the two pinned digests. Preserve the result under the approved retention policy. If a final sync fails, a destination may be visible. Preserve the failed attempt and retry with a fresh name. Local readback leaves qualification, off-site custody, retention periods and disposal acceptance open.

## Prepare the independent review index

The private index joins separately held review inputs to that release. Run it in a controlled checkout. Omit both run arguments to list the unassessed inventory.

```sh
python3 -B release/full-product/reconcile.py --out "$OUTPUT" --revision "$REVISION" \
  --completion-sha256 "$COMPLETION_SHA256" --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" \
  --run "$RUN" --run-sha256 "$RUN_SHA256" > "$PRIVATE/new-review-index.json"
```

Both inputs are UTF-8 JSON objects outside Git, each at most 4 MiB, with separately retained raw SHA-256 digests. IDs use 1–160 ASCII letters, digits or `_.:/-`. Use lower-case hexadecimal digests throughout.

- The plan uses `schema` equal to `syneqis-review-plan/v1`, `checks` containing the 97 distinct owner-selected IDs, and `campaign`. Use null for an unavailable campaign. Otherwise supply an object with `migration_sha256`, `evaluator_sha256`, `facts`, `regressions` and `cross_records`. The last three map IDs to objects with `expected_sha256` for each of 286 facts, 28 regressions and 17 cross-record observations. Each fact also requires a `schedule` ID, covering 46 schedules. Pin exactly the bytes used in the independent comparison.
- The run uses `schema` equal to `syneqis-review-run/v1`, `revision`, `completion_sha256`, `plan_sha256`, matching `migration_sha256` and `evaluator_sha256` (both null without a campaign), `checks` and `observations`. Checks map a subset of the planned IDs to objects with `reviewer`, `evidence_class`, `evidence_sha256`, `decision_sha256` and `status` (`ACCEPTED`, `REJECTED` or `BLOCKED`). Observations use the plan's group names and IDs. Each supplied row has `evidence_sha256` and `observed_sha256`. A null observation with retained evidence marks a block. Missing rows stay unobserved. An empty object is valid for either map.
- Compare the supplied digests to the underlying evidence, verify evaluator and migration provenance, authenticate reviewer decisions and check the roster against the original register under independent custody. This tool checks equality of supplied commitments. It cannot authenticate their issuers or execute the private campaign. Overall qualification stays open even if every reported digest matches. Keep prior indexes immutable and private.

### Check the files behind campaign entries

Run the [private evidence verifier](../../qualification/campaign/README.md) at the selected release to match each planned observation, trace, decision and formal correspondence record to its bytes. A missing observation, changed decision basis or mismatch holds the corresponding review. Keep the scope, actual reviewer inputs and results in separate custody.
