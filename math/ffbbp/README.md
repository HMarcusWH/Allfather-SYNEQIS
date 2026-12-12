# FFBBP finite observation

The installed `syneqis-ffbbp-check` computes exact rational results for two finite FFBBP theorems. Each input supplies two probability laws and a single stochastic channel. Both laws pass through that same channel.

| Operation | Inputs | Result |
| --- | --- | --- |
| `common_channel` | `left`, `right`, `channel` | Input and output total variation and the outcome of the contraction inequality |
| `binary_error` | The same inputs and two distinct ordered `labels` | Both variations, the left and right decision-error probabilities and the outcome of the binary error bound |

A law is a list of distinct label and mass pairs. Each mass has a signed 64-bit numerator and positive signed 64-bit denominator, both encoded as decimal strings. Masses must lie in [0,1] and sum to one. Each channel row is a normalized output law. The channel must cover exactly the union of the input supports, including labels given zero mass. Both the input and output supports have at most 16 labels. A binary rule can only emit its two declared labels. The JSON input limit is 128 KiB.

For laws P and Q and shared channel K, the first operation checks TV(PK,QK) ≤ TV(P,Q). For ordered binary labels a and b, the second also checks 1 ≤ (1 − PK(a)) + (1 − QK(b)) + TV(P,Q). The result receipt binds the raw input bytes, operation, source revision and theorem name. Recomputing with `--check RECEIPT` detects changes to the recorded result or its basis. These checks cover the two finite claims and their explicit hypotheses.

The original declarations are `FFBBP.ChannelVariation.channelVariationBound` and `FFBBP.BinaryDecisionBounds.binaryRuleErrorBound` at revision `1784f568de3c5c2ce9d1dc1b2395350a81a8738a`. The product evaluator runs offline with Python's standard library. The separate comparison test uses Lean 4.35.0, the original declarations and their pinned Lake dependencies. It instantiates both theorem types, inspects their axioms and compares four exact ratios in every one of 625 binary examples. [ChannelVariation](https://github.com/HMarcusWH/FFBBP/blob/1784f568de3c5c2ce9d1dc1b2395350a81a8738a/FFBBP/Foundations/ChannelVariation.lean) · [BinaryDecisionBounds](https://github.com/HMarcusWH/FFBBP/blob/1784f568de3c5c2ce9d1dc1b2395350a81a8738a/FFBBP/Foundations/BinaryDecisionBounds.lean)

To repeat the scalar and receipt tests, run `python3 -B -m unittest discover -s math/ffbbp`. For the additional Lean comparison, set `SYNEQIS_FFBBP_CHECKOUT` to a clean checkout of that revision with its Lake packages available and the pinned Lean toolchain on PATH. The wider FFBBP proof library and inference runtime retain separate migration work.

## Finite disclosure study

`syneqis-ffbbp-check identify histories.json` compares a supplied set of synthetic histories under one fixed deterministic disclosure channel. Each history has a unique ID, one visible label and one answer. A repeated observation of the same label leaves the compatible set unchanged. Different visible labels for the same fixed history are inconsistent. Use a separate input for a different channel.

```json
{"channel":"review","observations":["record","record"],"histories":[
  {"id":"a","visible":"record","answer":"approved"},
  {"id":"b","visible":"record","answer":"denied"}
]}
```

This case returns `AMBIGUOUS`. The output is `DETERMINED` only when at least one history is compatible and all compatible answers agree. No compatible history yields `INCONSISTENT`. The declared inventory has 1–256 histories and 1–64 observations. Labels use the finite channel syntax. This enumeration is conditional on the supplied inventory. It makes no claim of empirical completeness or a Lean proof. The two probability operations keep their original receipts. They now accumulate only nonzero mass on sparse channels and use direct lookup on dense channels.
