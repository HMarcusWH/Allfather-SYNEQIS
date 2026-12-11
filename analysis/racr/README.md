# Finite residual-aware computational routing

This optional R02-RACR executable checks one offline rational profile. The full state has two coordinates, the full and reduced updates are affine, and the projection selects the first coordinate. A request pins the state, both update laws, the safe interval, declared work units and the audit thresholds.

The scope comes from *Residual-Aware Computational Routing*, sections 5.1, 5.4 and 5.5, in the project source `racr_proofread.pdf` with SHA-256 `2f35acb0a8e2fd98d99bde75bed669ecfca0230b27beff803c1d44bde39a7383`. The finite profile computes both update orders as exact rationals. It preserves the signed difference and uses its magnitude as the local validity residual. A reduced result is eligible at equality with the declared tolerance when both projected results are in the safe interval.

Following a breach, each higher-fidelity fixture check must fit the remaining budget. A re-lock requires the declared number of consecutive sufficiently small residuals, safe projected values and stable successive full projections. A branch candidate requires observed rupture, re-lock, a safe set and enough remaining budget. A candidate is a mathematical routing output. The executable performs the audits, and its receipt records the branch itself as unperformed.

## Replay

Run the published fixture from the installation root.

```sh
bin/syneqis-racr --request share/syneqis/racr/examples/relock.json \
  --request-sha256 490c6e3043821e848aeb3ca920a8425130aaed4621755eb2b6c214b2f0a62347
python3 -B share/syneqis/racr/replay.py "$PWD/bin/syneqis-racr"
```

The other example, `tolerance-equality.json`, has SHA-256 `eed387f6068b02c95701ffedf7be6f36dfb950e67a244490036d6d0952ea5b10`. Supply the pin from outside the request. The program emits one deterministic JSON audit to standard output. Exit 0 denotes a certified stop or eligible branch candidate. Exit 10 preserves an abstention or refinement receipt. Exit 20 denotes a refused input.

From the matching source checkout, use `python3 -B analysis/racr/replay.py`. The checker uses hand-derived expected path values and independent controls for budget, threshold, provenance, unsafe points, localization and missing re-lock.

This slice establishes exact arithmetic and routing predicates for the selected synthetic model. It does not show general controller quality, certify domain-provided fidelity or thresholds, or establish production qualification.
