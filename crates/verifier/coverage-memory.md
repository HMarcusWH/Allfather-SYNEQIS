# Coverage and receipt memory check

The Linux test compares the linear member lookup with the production lookup. Production scans directly through eight members and borrows canonical six-part identity keys above eight. Each test process captures a fresh synthetic package, computes coverage against reversed expected identities and constructs an unverified synthetic receipt. A separate unit test checks first-gap ordering, missing targets, duplicate expectations and the 4,096-key bound.

## Observations

One debug-profile run with Rust 1.85.1 on x86_64 Linux gave these peak resident set sizes in KiB. Both paths produced the same canonical receipt digest in each row.

| Captured members | Expected references | Linear | Production |
| ---: | ---: | ---: | ---: |
| 1 | 1 | 2,936 | 2,956 |
| 32 | 32 | 3,320 | 3,308 |
| 1,024 | 1,024 | 14,376 | 14,376 |
| 1,024 | 4,096 | 36,176 | 36,204 |

The high-water mark includes the test harness, fixture creation, capture, coverage and receipt. There is no isolated allocator or throughput measurement. Small differences can arise from process startup and allocator behavior. The final row tests 4,096 expected identities. The shortest manifest member of this fixture shape exceeds 256 bytes, so 4,096 of them already exceed the 1 MiB per-object ceiling before including the manifest header. The 64 MiB total bundle ceiling does not relax that check.

## Reproduce from the workspace root

Each command starts a fresh test process. The output columns are mode, captured members, expected references, Linux `VmHWM` in KiB and the checked receipt's SHA-256 digest. The following Bash loop fails if a pair of receipt digests differs.

```bash
set -euo pipefail
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
for size in 1 32 1024 4096; do
    baseline=
    for mode in linear adaptive; do
        row=$(SYNEQIS_RSS_REFS=$size SYNEQIS_RSS_MODE=$mode \
            cargo +1.85.1 test -p syneqis-verifier --lib --frozen --offline \
            --target x86_64-unknown-linux-gnu -j1 -- \
            coverage::tests::coverage_receipt --exact --nocapture | grep '^RSS ')
        printf '%s\n' "$row"
        digest=${row##* }
        if [[ $mode == linear ]]; then
            baseline=$digest
        else
            test "$baseline" = "$digest"
        fi
    done
done
```

## Capturing 4,096 distinct records

The single-package measurement above exercises a large expectation set. A separate regression exercises **4,096 captured versions** in four synthetic packages. Each package holds 1,024 distinct request records, uses a separate bundle ID and commits to its own expected set. The test captures each directory with the v1 reader, queries records in reverse version order and checks all six ordered coverage lists against linear lookup. For each package the canonical receipt bytes must match and its digest must be distinct from the other three.

The output represents four separate unverified receipts. The test does not combine them into a single assurance decision or establish partner acceptance.

The v1 reader counts the manifest toward the 4,096-file limit. The object ceiling also applies independently. The regression collects the actual member descriptors and confirms that encoding them in one manifest returns `Limit`. A second test isolates the byte ceiling by padding the same valid one-member manifest with JSON whitespace. Capture succeeds at 1,048,576 bytes and returns `Limit` at 1,048,577 bytes.

Run the two tests separately from the workspace root on Linux.

```bash
set -euo pipefail
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
for test in four_packages_cover_4096_distinct_versions capture_enforces_inclusive_manifest_byte_ceiling; do
    cargo +1.85.1 test -p syneqis-verifier --lib --frozen --offline \
        --target x86_64-unknown-linux-gnu -j1 -- "coverage::tests::$test" --exact --nocapture
done
```

One isolated run reported 25,244 KiB peak resident memory for the four-package test. That process runs both lookup paths, retains the identity set and member descriptors, and attempts the over-limit encoding. Use the earlier table for comparisons between lookup methods.
