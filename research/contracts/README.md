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

## Review a typed mathematical witness

An installation with the pinned v1 schemas provides `syneqis-math-review`. The command runs a fixed local checker on the complete, digest-bound inputs. It prepares or reviews an R00 bundle. This is a separate profile alongside the existing numeric contracts. Its inputs are synthetic.

| Operation | Input filenames | Witness in `witness.json` |
|---|---|---|
| `affine` | `proof.json`, `goal.json`, `policy.json` | Exact stdout of the planar affine checker |
| `rational_add` | `request.json` | Exact stdout of rational-add |
| `common_channel`, `binary_error` | `request.json` | Exact stdout of the corresponding FFBBP operation |
| `residence` | `request.json` | A valid optimizer receipt checked against every Bellman inequality and tie set |

The reviewer retains a JSON plan with exactly four fields. Set `schema` to `syneqis-math-plan/v1`, `operation` to one name above, and `context` to a lowercase analytical identifier. Put a map of exact raw file digests in `inputs`. The keys are the filename stems from the table, including `witness`. Retain the complete plan SHA-256 and the installation manifest SHA-256 separately.

```bash
args=(--manifest-sha256 "$MANIFEST_SHA256" --plan "$PLAN" --plan-sha256 "$PLAN_SHA256"
      --inputs "$INPUTS" --bundle "$FRESH_BUNDLE")
syneqis-math-review "${args[@]}"
syneqis-math-review "${args[@]}" --pins "$CATALOGUE_WIRE" "$REPORT_RAW"
```

Preparation checks the mathematical result and native R00 comparison before writing the new bundle. The resulting `PREPARED` pins identify the artifact. The receiving reviewer must retain the intended catalogue and report pins independently. Review replays the mathematical operation from the retained input files, recomputes both identities, then invokes the installed native receiver on the existing bundle. The compact checked record binds the complete input inventory and is suitable for the local synthetic council demonstration. Add `--withdrawn` to an existing review to preserve its historical identity and return a withdrawal with exit 10. Missing inputs, unsupported profiles, changed pins and failed checks exit 20 without producing a checked review.

The R00 input uses the eight big-endian unsigned words of the SHA-256 of the sorted compact JSON map of source input digests. The target binds the question separately from the witness. The observation binds the receipt, installation, checker script and full plan. The reviewer keeps the original files. The size limit is 1 MiB per input except that a residence witness can be up to 8 MiB. The checker budget is one bounded invocation, 30 seconds wall time, 256 MiB address space and 1 MiB of checker output. The host and the independently selected release remain trusted. No researcher, provider or external credential is selected by an input. Checking does not authorize an effect.

Run `python3 -B research/contracts/tests/check_math_review.py --install "$INSTALL" --schema "$INSTALL/schemas/v1/research-result.schema.json"` for all five synthetic cases, council readback and refusal controls.
