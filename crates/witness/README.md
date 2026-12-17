# curvy-witness

Authenticated parser and evaluator for Curvy's offline-compiled
`curvy-graph-v1` Circom witness artifacts.

Use this crate when an integration needs the full BN254 or BLS12-381 witness
assignment but will perform proving elsewhere. Use `curvy-prover` when witness evaluation and
local Groth16 proving should be one operation.

## Deprecated: BN254

The BN254 API is deprecated and is removed in a future release: `WitnessGraph`,
`WitnessWorkspace`, `sage::SageGraph` and `wire::FIELD_BN254_FR`. Use
`bls12_381::WitnessGraph`, `bls12_381::WitnessWorkspace`, `bls12_381::SageGraph`
and `wire::FIELD_BLS12_381_FR` (feature `bls12-381`).

## Install

```toml
[dependencies]
curvy-witness = "=0.1.5"
```

## Evaluate a graph

```rust,no_run
# #![allow(deprecated)]
use curvy_witness::WitnessGraph;

let graph_bytes = std::fs::read("circuit.graph.bin")?;
let graph = WitnessGraph::from_bytes(
    &graph_bytes,
    "0000000000000000000000000000000000000000000000000000000000000000",
)?;
let assignment = graph.calculate_json(r#"{"amount":"42"}"#)?;

assert_eq!(assignment.len(), graph.assignment_size());
# Ok::<(), Box<dyn std::error::Error>>(())
```

The expected SHA-256 is mandatory and is checked before parsing. For a
compressed artifact it authenticates the zstd frame bytes, before decoding.
Parsing also enforces graph and input size limits, canonical BN254 field values,
valid node references, and strict input names and shapes.

## Accepted artifacts

A default build reads the `SIGNET01` and `CVYWIT01` envelopes at body version 1,
raw or zstd-compressed.

| feature | adds |
|---|---|
| `signet-v2` | version-2 body encoding with varint distances and ZigZag output deltas |
| `sage` | `sage::SageGraph`, a second evaluator over the same artifacts (experimental) |
| `bls12-381` | `bls12_381::WitnessGraph`, `bls12_381::WitnessWorkspace` and, with `sage`, `bls12_381::SageGraph`, for graphs over BLS12-381's scalar field |

A default build refuses a version-2 artifact with
`WitnessError::UnsupportedVersion(2)` ("unsupported witness graph format version
2"); enabling `signet-v2` changes nothing for version 1. Ship the consumer
feature before the version-2 artifacts. A deployment that enables `signet-v2`
should run the SIGNET v1/v2 parity matrix over every graph it accepts.

## Fields

The graph header names the scalar field: identifier 1 (`wire::FIELD_BN254_FR`)
for BN254, 2 (`wire::FIELD_BLS12_381_FR`) for BLS12-381. `WitnessGraph` and
`sage::SageGraph` load only BN254 graphs and the `bls12_381` types only
BLS12-381 graphs; any other identifier is `WitnessError::UnsupportedField`.
Constants must be canonical in the graph's field. Comparisons, shifts and integer
division follow circom's semantics for that field's modulus: a left shift is
masked to 254 bits over BN254 and 255 over BLS12-381.

These are `FieldGraph<F>`, `sage::FieldSageGraph<F>` and `FieldWorkspace<F>` for
the sealed `GraphField` trait. A compiled SAGE program names its field in its
magic, `SAGEPC01` for BN254 and `SAGEPB01` for BLS12-381, and loads only as that
field.

## Limits

`Limits::client()` bounds what a pinned artifact can make a client do: its bytes,
compressed and not, its zstd window, its node, signal and input counts, and its
evaluation cost. The cost is summed over the nodes while they are decoded, and a
graph over budget fails before anything is evaluated:

| node | units |
|---|--:|
| input, constant, field operation | 1 |
| comparison | 3 |
| shift or bitwise operation | 24 |
| integer division or modulus | 48 |
| inverse or field division | 256 |
| exponentiation | 768 |

One unit is roughly a field addition, about 16 ns natively. The client budget is
32 million units. `Limits::batch_prover()` widens the node, byte and cost limits
for the batch-50 pending commitment; only hosts that prove it should use them.

Input ranges may nest, as a bus or struct input's fields sit inside the whole,
but a mapping table in which two ranges partially overlap is refused.

See the [workspace guide](https://github.com/0xCurvy/rs-core#readme) for artifact
and build-target guidance.

## Circuit input JSON

- Duplicate signal names (including hash collisions) and surplus values are
  rejected.
- Missing inputs are zero, as in Circom; nested arrays flatten in order.
- Signed decimal strings reduce modulo BN254.
- JSON integer literals support the signed and unsigned 64-bit range (including
  `-0`); use decimal strings for larger integers.
- Non-zero fractional or exponent numbers are rejected.
- Error messages do not repeat invalid input values.
- Owned evaluation buffers are cleared on drop; returned assignments belong to
  the caller.
