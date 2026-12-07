# Native research contracts

`ResearchRequest::from_wire` checks the pinned goal, input, model, policy and budget, and returns the canonical P01 request digest. `compare` receives the result, a detached checker report, its receipt and an operator-supplied `TrustPins`. The catalogue commitment covers the eligible operations and checker source. The separately supplied per-run report commitment covers the request, result and residual observations. The consuming reviewer must obtain both commitments independently of the submitted data.

The v1 receiver uses the sealed `syneqis-wire` ResearchResult decoder. Its offline input schema vocabulary covers closed objects of bounded integers, with an absolute HTTPS schema ID, the Draft 2020-12 dialect and explicit required keys. Unsupported schema vocabularies return an error. The comparison preserves the reported outcome, resource budget and gaps. It operates on local bytes and has no execution or effect interface.

For a `CHECKED_SCOPED` report the receiver counts the raw bytes of the referenced output and requires that count to fit the request's `output_bytes` ceiling. It accepts an output exactly at the limit and rejects an oversized one with `OUTPUT_BUDGET_EXCEEDED`. Reports with an exhausted, incomplete, invalid or unverified status can preserve oversized output as evidence. The receiver binds the declared wall time, memory and step ceilings to the request. Evidence of actual time, peak memory and executed steps comes from external observation.

Run `cargo test --frozen -p syneqis-research-contracts` in the product workspace. To replay the externally stored covered and exhausted R00-v1 development vectors, set `SYNEQIS_R00_VECTORS` to the companion’s `r00-profile/vectors` directory and run `cargo test --frozen -p syneqis-research-contracts --test frozen_vectors -- --ignored`. The replay compares canonical bytes and digests for all nine stored preimages.

## Local checker

`syneqis-research-check BUNDLE_DIRECTORY CATALOGUE_WIRE_SHA256 CHECKER_REPORT_RAW_SHA256` compares five files in the bundle directory (`request.json`, `catalogue.json`, `result.json`, `report.json` and `receipt.json`). Place each referenced payload under `payloads/`, using its lowercase raw SHA-256 as the filename. Supply the two pin arguments from the receiving reviewer. The checker hashes the exact submitted `report.json` bytes, which must already use P01 canonical encoding without a trailing newline. Its JSON output preserves the research status and the identities of the checked documents. An input or binding error exits with status 1 and a diagnostic on stderr.

For a local synthetic run, stage the v1 schemas with `tools/stage_wire_schemas.py`, then run the following from the workspace root. The example generator supplies both pins for this demonstration.

```sh
cargo build --frozen --bin syneqis-research-check
read -r catalogue report < <(python3 research/contracts/examples/finite_count.py /path/to/staged/research-result.schema.json /tmp/count-example)
target/debug/syneqis-research-check /tmp/count-example "$catalogue" "$report"
```

To run both process replays, set `SYNEQIS_RESULT_SCHEMA` to the staged result schema alongside `SYNEQIS_R00_VECTORS` and run `cargo test --frozen -p syneqis-research-contracts -- --include-ignored`.
