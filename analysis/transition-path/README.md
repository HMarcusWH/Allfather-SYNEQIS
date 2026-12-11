# Finite stationary transition-path analysis

This optional R02-TPT executable computes model-conditional reactive flow for exact finite, reversible and irreducible discrete-time chains at their supplied stationary law. Each state set has up to eight named states. The request names nonempty, disjoint source and target sets, an exact rational transition kernel and a positive stationary distribution.

The project source `Allfatherbusinessintelligence-main (3).zip` with SHA-256 `2ce30f4e99659a5b26c8650a3ed3472b228e2c9db14492db959005388eaa55e1` contains the v0.3.3 *Transition Path Applicability and Model Support Contract* and *Transition Path Probability, Flux, and Path Semantics*. The finite formulation binds the process class and support state, checks normalization, detailed balance and irreducibility, then solves exact interior harmonics with boundary values zero and one. Reversibility establishes the backward committor as one minus the forward committor. The program reports gross flux, nonnegative net current, and source and target flux in model steps. It checks interior and boundary conservation.

The stationary formulation and synthetic exact support must be present in the pinned request. Unresolved model support or a different formulation produces an NA receipt with no numerical assessment. This output is scoped to the supplied chain and does not infer a future real-world probability, a causal path or a domain adequacy decision.

## Replay

Run the published fixture from the installation root.

```sh
bin/syneqis-tpt --request share/syneqis/transition-path/examples/reflecting-four-state.json \
  --request-sha256 4f83cf60e4504bb34383770bf6de4363f46a88694347091fdeb7cd2e6344cca6
python3 -B share/syneqis/transition-path/replay.py "$PWD/bin/syneqis-tpt"
```

The example has uniformly stationary mass and neighboring moves of one half along a four-state reflecting line. The forward committor is `[0, 1/3, 2/3, 1]`. Across the middle edge the gross flows are `1/18` and `1/72`, so the net flow is `1/24`. The source and target boundary totals both equal `1/24` per model step.

From the matching source checkout, use `python3 -B analysis/transition-path/replay.py`. Exit 0 records an exact finite calculation, exit 10 records NA, and exit 20 refuses invalid bytes, inputs or domain conditions. The check covers the worked example, reverse direction, unsupported model regime and support, absent law, overlapping boundaries, changed stationary law, reducibility, normalization and input substitution. Independent product qualification and wider model or parameter support remain separate.
