# RE2 finite mathematics

`syneqis-re2-check PROOF GOAL POLICY` is the installed SYNEQIS checker for the planar affine slice of RE2 `verify_proof`. It uses Python 3.11 or later and the standard library. It accepts Encabulator proof-v1, a separately selected `uniqueGlobalMinimum` goal and a closed Rust proof policy. Run the shipped case from the extracted installation root.

```sh
example=share/syneqis/encabulator/affine
bin/syneqis-re2-check "$example/proof.json" "$example/goal.json" "$example/policy.json"
```

The example has a negative Hessian direction off its feasible line. The checker verifies feasibility of `(1, 2)`, a nonzero constraint minor, an independent vector spanning the kernel, a positive LDL factor on that kernel and stationarity along it. Exact rational evaluation gives the unique minimum `-9/2`. The established receipt binds the three inputs, the six-rule registry, the checker source file on disk, the mathematical statement and the operation count. The release custodian supplies the independently trusted checker identity. A receipt carries no operational authority.

## Affine proof domain

The proof has six connected steps and uses each implemented rule exactly once. Every premise must name an earlier step of the expected type. The model has two variables, one or two equality rows and one free direction. Inputs use reduced rational strings with positive denominators. The receiver enforces the caller's byte, depth, node, step, dimension, digit, intermediate component and work ceilings. The local intermediate component cap is 4,096 bits, input components have at most 256 digits, and goal value components have at most 1,234 digits. Each file has a hard 1 MiB cap. Source, goal and policy use the RE2 canonical JSON encoding. A receipt uses stable `established`, `invalid_input`, `rejected`, `unsupported` and `resource_limit` outcomes. Other rule families and conditional assumptions require their own implementations.

## Exact rational addition

`syneqis-re2-check rational-add INPUT.json` accepts a JSON object with `left` and `right`, each a two-element array of decimal strings. Components use at most 19 ASCII digits. Signed i64 numerators and strictly positive i64 denominators may be unreduced. The operation computes the exact sum and then tests the reduced numerator and denominator against i64. Its JSON output is the normalized pair, with zero represented by `["0","1"]`. The wire contract distinguishes `SHAPE`, `ENCODING`, `INPUT_RANGE`, `INVALID_DOMAIN` and `OUTPUT_OVERFLOW`.

```sh
bin/syneqis-re2-check rational-add share/syneqis/encabulator/rational.json
```

The shipped addition example uses the first row of the donor's `tests/fixtures/rational.tsv`, `1/6 + 1/15 = 7/30`. The destination tests compare the 794 frozen operand tuples and another 512 full-width cases against an integer-and-GCD reference. Set `SYNEQIS_RE2_ADD_REFERENCE` to the independently compiled native-add test driver to compare the same 1,306 outcomes to the pinned Rust `Rational::new` and `Rational::checked_add` methods.

## Provenance and replay

The donor is `HMarcusWH/Riemann-Encabulator-2` at `488b503371d1d573824d6c4b9493afd468dec7fa`. The frozen archive SHA-256 is `53cc70334a48c1457f1cb77307f2edc03e8144dce6e41292365eccbc97b4182b`. The product checker reimplements the closed affine rules with exact rational arithmetic and emits its own registry and source identities. The Apache 2.0 license and upstream notice accompany the donor-derived example. [Public donor](https://github.com/HMarcusWH/Riemann-Encabulator-2/tree/488b503371d1d573824d6c4b9493afd468dec7fa)

| Input or behavior | Upstream source |
| --- | --- |
| Canonical proof | `companions/proof-runtime/cli.mjs plan affine-quadratic` using `companions/proof-runtime/examples/affine-quadratic.input.json` |
| Independent goal | `companions/proof-runtime/examples/affine-quadratic.goal.json`, canonically serialized |
| Policy | `companions/proof-verifier` executable `policy` command |
| Exact rational operations and inherited tests | `src/rational.rs`, `tests/rational_interval.rs`, `tests/fixtures/rational.tsv` |
| Proof rules, bounds and receipt | `companions/proof-verifier/src/{rules,arithmetic,wire,lib}.rs` |

Run the equivalent source commands and tests from the matching repository checkout.

```sh
example=math/encabulator/examples/affine
python3 math/encabulator/verify_affine.py "$example/proof.json" "$example/goal.json" "$example/policy.json"
python3 math/encabulator/verify_affine.py rational-add math/encabulator/examples/rational.json
python3 -B -m unittest discover -s math/encabulator -p 'test_*.py'
```

Setting `SYNEQIS_RE2_REFERENCE` to a separately built donor `encabulator-proof-verifier` also runs 13 differential cases. Accepted cases compare statements, assumptions, work and the three input digests. Refusals compare the phase and status.
