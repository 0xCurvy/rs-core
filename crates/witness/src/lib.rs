// Without a curve feature the shared code has no user.
#![cfg_attr(
    not(any(feature = "bn254", feature = "bls12-381")),
    allow(dead_code, unused)
)]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
//!
//! ## Security model
//!
//! Graph bytes are deployment artifacts, not executable code. The parser hashes
//! the complete artifact before decoding and validates every size and reference.
//! Use this crate when an integration needs a full witness assignment but
//! performs proving elsewhere. [`curvy-prover`](https://docs.rs/curvy-prover)
//! builds on this evaluator when local Groth16 proving is required.
//!
//! ## Resource budget
//!
//! Ceilings are per-consumer, not global - see [`Limits`]. The default is
//! [`Limits::client`], which covers every published profile (largest: pending(5,30),
//! 1,106,576 nodes) and projects to roughly 280 MiB of structural memory at its
//! maxima. A batch prover that deliberately proves pending(50) opts into
//! [`Limits::batch_prover`] at the call site, taking 8,000,000 nodes and a ~799 MiB
//! projection with it.
//!
//! Every allocation derived from artifact-declared counts is fallible, so an
//! over-large graph is a typed error rather than an abort.
//!
//! ## Optional features
//!
//! Every build accepts the `CVYWIT01` and `SIGNET01` envelopes at version 1,
//! raw or zstd-compressed.
//!
//! - `signet-v2` - additionally accept the production-tested version-2 body
//!   encoding. It remains opt-in so deployments roll out v2 artifacts explicitly.
//! - `bn254` (default, deprecated) - graphs over BN254.
//! - `bls12-381` - graphs over BLS12-381.
//! - `sage` - add `sage::SageGraph`, a second evaluator over the same artifacts.

/// Runs each generic test over every field the build has.
#[cfg(test)]
macro_rules! for_each_field {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {
        #[cfg(feature = "bn254")]
        mod bn254 {
            $($(#[$meta])* #[test] fn $name() { super::$name::<ark_bn254::Fr>(); })+
        }
        #[cfg(feature = "bls12-381")]
        mod bls12_381 {
            $($(#[$meta])* #[test] fn $name() { super::$name::<ark_bls12_381::Fr>(); })+
        }
    };
}

#[cfg(feature = "bls12-381")]
pub mod bls12_381;
mod field;
#[cfg(feature = "sage")]
pub mod sage;

pub use field::GraphField;
mod workspace;
pub use workspace::FieldWorkspace;
#[cfg(feature = "bn254")]
#[allow(deprecated)]
pub use workspace::WitnessWorkspace;

use std::cmp::Ordering;
use std::collections::HashSet;
use std::io::{Cursor, Read};

#[cfg(feature = "bn254")]
use ark_bn254::Fr;
use ark_ff::{BigInt, BigInteger};
mod input;
use input::build_input_buffer;
use sha2::{Digest, Sha256};
use thiserror::Error;

const LEGACY_MAGIC: &[u8; 8] = b"CVYWIT01";
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// Resource ceilings for one graph load.
///
/// These are per-consumer, not global: a browser client and a batch prover run the
/// same evaluator over very different circuits.
///
/// [`Limits::default`] is [`Limits::client`], which covers every published profile.
/// Anything larger is opt-in at the call site.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Limits {
    /// Raw artifact bytes.
    pub graph_bytes: usize,
    /// Compressed artifact bytes.
    pub compressed_graph_bytes: usize,
    /// Decoder window a zstd frame may request.
    pub zstd_window_bytes: u64,
    /// Authenticated precompiled SAGE program bytes.
    pub sage_program_bytes: usize,
    /// Circuit-input JSON.
    pub input_json_bytes: usize,
    pub nodes: usize,
    pub signals: usize,
    pub input_mappings: usize,
    pub input_values: usize,
    /// Evaluation work, summed over the nodes and checked while they are decoded,
    /// before anything is evaluated. Units are roughly one field addition, about
    /// 16 ns natively: an input, a constant or a field operation costs 1, a
    /// comparison 3, a shift or bitwise operation 24, an integer division or
    /// modulus 48, an inverse or field division 256, and an exponentiation 768.
    pub evaluation_cost: u64,
}

impl Limits {
    /// Every profile published today, with headroom.
    ///
    /// The largest is pending(5,30) at 1,106,576 nodes and 11,978,841 bytes, so two
    /// million nodes and 64 MiB clear it comfortably. 32 million units of
    /// [`Self::evaluation_cost`] bound evaluation to under a second natively. At
    /// these maxima the evaluator accounts for roughly 280 MiB of structural memory
    /// before allocator overhead:
    /// 76 MiB nodes + 61 MiB node values + 15 MiB signal indices + 61 MiB assignment
    /// + 61 MiB inputs + 64 MiB graph + 16 MiB input JSON.
    pub const fn client() -> Self {
        Self {
            graph_bytes: 64 * 1024 * 1024,
            compressed_graph_bytes: 32 * 1024 * 1024,
            zstd_window_bytes: 8 * 1024 * 1024,
            sage_program_bytes: 64 * 1024 * 1024,
            input_json_bytes: 16 * 1024 * 1024,
            nodes: 2_000_000,
            signals: 2_000_000,
            input_mappings: 4_096,
            input_values: 2_000_000,
            evaluation_cost: 32_000_000,
        }
    }

    /// Wide enough for the pending(50) commitment profile: 7,442,816 nodes, and
    /// 80,771,417 bytes as version 1.
    ///
    /// Only for processes that deliberately prove that circuit - a batch prover or
    /// the artifact pipeline. At these maxima the evaluator accounts for roughly
    /// 799 MiB of structural memory, so a host running several concurrently needs to
    /// have budgeted for it. Handing these to a browser client would widen its DoS
    /// ceiling four-fold for a circuit it never loads.
    pub const fn batch_prover() -> Self {
        Self {
            graph_bytes: 96 * 1024 * 1024,
            sage_program_bytes: 256 * 1024 * 1024,
            nodes: 8_000_000,
            evaluation_cost: 128_000_000,
            ..Self::client()
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::client()
    }
}

/// Stable SIGNET operation tags shared by graph producers and consumers.
///
/// These constants are the wire contract. New operations append a tag; existing
/// values must never be reordered or reused.
pub mod wire {
    /// SIGNET envelope revision 1. The independent `FORMAT_VERSION_*` field
    /// selects the graph-body encoding.
    pub const MAGIC: &[u8; 8] = b"SIGNET01";
    pub const FORMAT_VERSION_V1: u16 = 1;
    pub const FORMAT_VERSION_V2: u16 = 2;
    #[deprecated(
        note = "BN254 is removed in a future release; use `curvy_witness::wire::FIELD_BLS12_381_FR`"
    )]
    pub const FIELD_BN254_FR: u16 = 1;
    pub const FIELD_BLS12_381_FR: u16 = 2;
    pub const HEADER_SIZE: u32 = 64;
    pub const V2_INPUT_TAG: u8 = 0x80;
    pub const V2_CONSTANT_TAG: u8 = 0x81;
    pub const V2_INVERSE_TAG: u8 = 0x82;

    pub const MUL: u8 = 0;
    pub const MONTGOMERY_MUL: u8 = 1;
    pub const ADD: u8 = 2;
    pub const SUB: u8 = 3;
    pub const EQ: u8 = 4;
    pub const NEQ: u8 = 5;
    pub const LT: u8 = 6;
    pub const GT: u8 = 7;
    pub const LEQ: u8 = 8;
    pub const GEQ: u8 = 9;
    pub const LOGICAL_OR: u8 = 10;
    pub const SHL: u8 = 11;
    pub const SHR: u8 = 12;
    pub const BIT_AND: u8 = 13;
    pub const NEG: u8 = 14;
    pub const INV: u8 = 15;
    pub const DIV: u8 = 16;
    pub const MOD: u8 = 17;
    pub const POW: u8 = 18;
    pub const LOGICAL_AND: u8 = 19;
    pub const INTEGER_DIV: u8 = 20;
    pub const BIT_XOR: u8 = 21;
    pub const BIT_OR: u8 = 22;

    pub const ALL_OPERATION_TAGS: [u8; 23] = [
        MUL,
        MONTGOMERY_MUL,
        ADD,
        SUB,
        EQ,
        NEQ,
        LT,
        GT,
        LEQ,
        GEQ,
        LOGICAL_OR,
        SHL,
        SHR,
        BIT_AND,
        NEG,
        INV,
        DIV,
        MOD,
        POW,
        LOGICAL_AND,
        INTEGER_DIV,
        BIT_XOR,
        BIT_OR,
    ];
}

use wire::MAGIC;
use wire::{FORMAT_VERSION_V1, HEADER_SIZE};
#[cfg(feature = "signet-v2")]
use wire::{FORMAT_VERSION_V2, V2_CONSTANT_TAG, V2_INPUT_TAG, V2_INVERSE_TAG};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WitnessError {
    #[error("expected graph SHA-256 must be exactly 64 hexadecimal characters")]
    InvalidExpectedHash,
    #[error("witness graph SHA-256 mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("witness graph exceeds the {maximum}-byte limit")]
    GraphTooLarge { maximum: usize },
    #[error("compressed witness graph exceeds the {maximum}-byte limit")]
    CompressedGraphTooLarge { maximum: usize },
    #[error("invalid zstd-compressed witness graph")]
    InvalidZstd,
    #[error("zstd witness graph requires a {requested}-byte window; maximum is {maximum}")]
    ZstdWindowTooLarge { requested: u64, maximum: u64 },
    #[error("zstd witness graph expands beyond the {maximum}-byte graph limit")]
    ZstdOutputTooLarge { maximum: usize },
    #[error("zstd witness graph contains a dictionary reference")]
    ZstdDictionaryUnsupported,
    #[error("zstd witness graph contains another frame or trailing bytes")]
    ZstdTrailingData,
    #[error("zstd witness graph checksum mismatch")]
    ZstdChecksumMismatch,
    #[error("witness input JSON exceeds the {maximum}-byte limit")]
    InputTooLarge { maximum: usize },
    #[error("witness graph is truncated")]
    Truncated,
    #[error("invalid witness graph magic")]
    InvalidMagic,
    #[error("unsupported witness graph format version {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported witness graph field identifier {0}")]
    UnsupportedField(u16),
    #[error("invalid witness graph header size {0}")]
    InvalidHeaderSize(u32),
    #[error("witness graph {section} count {actual} exceeds limit {maximum}")]
    CountLimit {
        section: &'static str,
        actual: usize,
        maximum: usize,
    },
    #[error("witness graph contains no nodes or signals")]
    EmptyGraph,
    #[error("witness graph evaluation cost exceeds limit {maximum}")]
    EvaluationCostLimit { maximum: u64 },
    #[error("invalid witness graph node tag {tag} at node {index}")]
    InvalidNodeTag { index: usize, tag: u8 },
    #[error("invalid witness graph operation tag {tag} at node {index}")]
    InvalidOperation { index: usize, tag: u8 },
    #[error("invalid variable-length integer in witness graph")]
    InvalidVarint,
    #[error("non-canonical variable-length integer in witness graph")]
    NonCanonicalVarint,
    #[error("node {index} has invalid backward-reference distance {distance}")]
    InvalidBackwardReference { index: usize, distance: u64 },
    #[error("node {index} references non-prior node {reference}")]
    ForwardReference { index: usize, reference: usize },
    #[error("node {index} references input {input}, but the input buffer has length {length}")]
    InputReference {
        index: usize,
        input: usize,
        length: usize,
    },
    #[error("constant at node {0} is not a canonical scalar of the graph's field")]
    NonCanonicalConstant(usize),
    #[error("witness output {index} references missing node {reference}")]
    OutputReference { index: usize, reference: usize },
    #[error("witness output delta at index {0} is out of range")]
    OutputDelta(usize),
    #[error("duplicate input hash {0:#018x} in witness graph")]
    DuplicateInputHash(u64),
    #[error("input mapping {index} range exceeds the graph input buffer")]
    InputMappingRange { index: usize },
    #[error("input mapping {index} partially overlaps another")]
    InputMappingOverlap { index: usize },
    #[error("witness graph has trailing bytes")]
    TrailingBytes,
    #[error("unable to reserve memory for witness graph {section}")]
    AllocationFailed { section: &'static str },
    #[error("invalid witness input JSON: {0}")]
    InvalidInputJson(serde_json::Error),
    #[error("witness input must be a JSON object")]
    InputNotObject,
    /// An input signal, or a part of one, was not supplied. The graph stores
    /// signal names only as hashes: `signal_hash` is the FNV-1a 64 hash of the
    /// name of the innermost signal or bus field that holds the first missing
    /// value.
    #[error(
        "witness input with name hash {signal_hash:#018x} is missing ({missing} input values not supplied)"
    )]
    MissingInput { signal_hash: u64, missing: usize },
    #[error("witness input {name:?} sets a value that is already set")]
    DuplicateInput { name: String },
    #[error("unknown witness input signal {0:?}")]
    UnknownInput(String),
    #[error("witness input {name:?} expects {expected} values, got {actual}")]
    InputLength {
        name: String,
        expected: usize,
        actual: usize,
    },
    #[error(
        "witness input {name:?} contains an unsupported value: expected integers without a fraction or exponent, decimal strings, or arrays of these"
    )]
    InvalidInputValue { name: String },
    #[error("integer division or modulus by zero at graph node {0}")]
    DivisionByZero(usize),
    #[error("witness assignment must begin with the constant one")]
    InvalidAssignmentOne,
    #[error("precompiled SAGE program exceeds the {maximum}-byte limit")]
    SageProgramTooLarge { maximum: usize },
    #[error("invalid precompiled SAGE program: {0}")]
    InvalidSageProgram(&'static str),
    #[error("precompiled SAGE program source hash mismatch: expected {expected}, got {actual}")]
    SageSourceHashMismatch { expected: String, actual: String },
    #[error("compiled {what} index is out of bounds")]
    CompiledIndex { what: &'static str },
    /// A self-check inside SAGE's compiler failed. Reaching this means the
    /// compiler is wrong, not that the artifact is - it should be unreachable for
    /// every graph the parser accepts.
    #[error("SAGE compilation invariant violated: {0}")]
    Invariant(&'static str),
}

#[derive(Debug, Clone, Copy)]
enum Operation {
    Mul,
    MontgomeryMul,
    Add,
    Sub,
    Eq,
    Neq,
    Lt,
    Gt,
    Leq,
    Geq,
    LogicalOr,
    Shl,
    Shr,
    BitAnd,
    Neg,
    Inv,
    Div,
    Mod,
    Pow,
    LogicalAnd,
    IntegerDiv,
    BitXor,
    BitOr,
}

impl Operation {
    fn from_tag(tag: u8, index: usize) -> Result<Self, WitnessError> {
        let operation = match tag {
            wire::MUL => Self::Mul,
            wire::MONTGOMERY_MUL => Self::MontgomeryMul,
            wire::ADD => Self::Add,
            wire::SUB => Self::Sub,
            wire::EQ => Self::Eq,
            wire::NEQ => Self::Neq,
            wire::LT => Self::Lt,
            wire::GT => Self::Gt,
            wire::LEQ => Self::Leq,
            wire::GEQ => Self::Geq,
            wire::LOGICAL_OR => Self::LogicalOr,
            wire::SHL => Self::Shl,
            wire::SHR => Self::Shr,
            wire::BIT_AND => Self::BitAnd,
            wire::NEG => Self::Neg,
            wire::INV => Self::Inv,
            wire::DIV => Self::Div,
            wire::MOD => Self::Mod,
            wire::POW => Self::Pow,
            wire::LOGICAL_AND => Self::LogicalAnd,
            wire::INTEGER_DIV => Self::IntegerDiv,
            wire::BIT_XOR => Self::BitXor,
            wire::BIT_OR => Self::BitOr,
            _ => return Err(WitnessError::InvalidOperation { index, tag }),
        };
        Ok(operation)
    }

    /// Units of [`Limits::evaluation_cost`], roughly proportional to each
    /// operation's time on canonical operands near the field's size. They bound
    /// evaluation time; they do not predict it.
    pub(crate) const fn cost(self) -> u64 {
        match self {
            Self::Mul
            | Self::MontgomeryMul
            | Self::Add
            | Self::Sub
            | Self::Eq
            | Self::Neq
            | Self::LogicalOr
            | Self::LogicalAnd
            | Self::Neg => 1,
            Self::Lt | Self::Gt | Self::Leq | Self::Geq => 3,
            Self::Shl | Self::Shr | Self::BitAnd | Self::BitOr | Self::BitXor => 24,
            Self::Mod | Self::IntegerDiv => 48,
            Self::Inv | Self::Div => INVERSE_COST,
            Self::Pow => 768,
        }
    }

    fn evaluate<F: GraphField>(self, index: usize, left: F, right: F) -> Result<F, WitnessError> {
        let value = match self {
            Self::Mul | Self::MontgomeryMul => left * right,
            Self::Add => left + right,
            Self::Sub => left - right,
            Self::Eq => F::from(left == right),
            Self::Neq => F::from(left != right),
            Self::Lt => F::from(compare_balanced(left, right).is_lt()),
            Self::Gt => F::from(compare_balanced(left, right).is_gt()),
            Self::Leq => F::from(compare_balanced(left, right).is_le()),
            Self::Geq => F::from(compare_balanced(left, right).is_ge()),
            Self::LogicalOr => F::from(!left.is_zero() || !right.is_zero()),
            Self::LogicalAnd => F::from(!left.is_zero() && !right.is_zero()),
            Self::Neg => -left,
            // circom's field division by zero is zero.
            Self::Inv => left.inverse().unwrap_or_else(F::zero),
            Self::Div => left * right.inverse().unwrap_or_else(F::zero),
            Self::Pow => left.pow(right.into_bigint().0),
            Self::Shl => shift(left, right, true),
            Self::Shr => shift(left, right, false),
            Self::BitAnd => bigint_to_field(left.into_bigint() & right.into_bigint()),
            Self::BitXor => bigint_to_field(left.into_bigint() ^ right.into_bigint()),
            Self::BitOr => bigint_to_field(left.into_bigint() | right.into_bigint()),
            Self::Mod | Self::IntegerDiv => {
                if right.is_zero() {
                    return Err(WitnessError::DivisionByZero(index));
                }
                let (quotient, remainder) = div_rem(left.into_bigint(), right.into_bigint());
                bigint_to_field(if matches!(self, Self::Mod) {
                    remainder
                } else {
                    quotient
                })
            }
        };
        Ok(value)
    }
}

#[derive(Debug, Clone)]
enum Node<F> {
    Input(usize),
    Constant(F),
    Operation(Operation, usize, usize),
    Inverse(usize),
}

/// One decoded node record, before the evaluator decides how to store it.
///
/// [`read_node_record`] is the single implementation of the wire format and its
/// validation rules.
#[derive(Debug, Clone, Copy)]
enum NodeRecord {
    Input(usize),
    /// Still encoded: canonicality is checked when a consumer materializes it.
    Constant([u8; 32]),
    Operation {
        operation: Operation,
        left: usize,
        right: usize,
    },
    Inverse(usize),
}

/// Authenticated header fields, already range-checked against the configured maxima.
#[derive(Debug, Clone, Copy)]
struct Header {
    magic: [u8; 8],
    version: FormatVersion,
    r1cs_sha256: [u8; 32],
    node_count: usize,
    signal_count: usize,
    input_mapping_count: usize,
    input_buffer_len: usize,
}

#[derive(Debug, Clone, Copy)]
struct InputMapping {
    hash: u64,
    signal_id: usize,
    signal_size: usize,
}

#[derive(Debug, Clone, Copy)]
enum FormatVersion {
    V1,
    #[cfg(feature = "signet-v2")]
    V2,
}

/// Parsed, reusable graph for one circuit revision over the field `F`.
///
/// `WitnessGraph` is the BN254 graph; with the `bls12-381` feature,
/// `bls12_381::WitnessGraph` is the BLS12-381 one. A graph loads only as the
/// field its header names.
pub struct FieldGraph<F: GraphField> {
    limits: Limits,
    nodes: Vec<Node<F>>,
    signals: Vec<usize>,
    input_mapping: Vec<InputMapping>,
    input_buffer_len: usize,
    r1cs_sha256: [u8; 32],
    magic: [u8; 8],
    format_version: u16,
}

/// The BN254 witness graph for one circuit revision.
#[cfg(feature = "bn254")]
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_witness::bls12_381::WitnessGraph`"
)]
pub type WitnessGraph = FieldGraph<Fr>;

/// Metadata from a fully parsed graph, independent of artifact compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphMetadata {
    pub magic: [u8; 8],
    pub format_version: u16,
    pub field_identifier: u16,
    pub r1cs_sha256: [u8; 32],
    pub node_count: usize,
    pub signal_count: usize,
    pub input_mapping_count: usize,
    pub input_buffer_len: usize,
}

impl<F: GraphField> FieldGraph<F> {
    /// Authenticate and parse an immutable raw or zstd-compressed graph artifact.
    ///
    /// `expected_sha256` authenticates the bytes supplied to this method: the raw
    /// SIGNET bytes for an uncompressed artifact, or the zstd frame bytes for a
    /// compressed artifact. The expected digest must come from trusted protocol
    /// metadata; a digest supplied beside attacker-controlled bytes is not an
    /// authenticity boundary.
    pub fn from_bytes(bytes: &[u8], expected_sha256: &str) -> Result<Self, WitnessError> {
        Self::from_bytes_with_limits(bytes, expected_sha256, Limits::default())
    }

    /// Authenticate and parse under explicit ceilings.
    ///
    /// Use this to opt a batch prover into [`Limits::batch_prover`]; the plain
    /// [`from_bytes`](Self::from_bytes) keeps the conservative client budget.
    pub fn from_bytes_with_limits(
        bytes: &[u8],
        expected_sha256: &str,
        limits: Limits,
    ) -> Result<Self, WitnessError> {
        match authenticate(bytes, expected_sha256, &limits)? {
            Artifact::Raw => parse_graph(bytes, limits),
            Artifact::Zstd => parse_graph(&decompress_graph(bytes, &limits)?, limits),
        }
    }

    /// Evaluate JSON circuit signals directly into the arkworks assignment.
    ///
    /// No constraint or `assert` of the circuit is checked: inputs that do not
    /// satisfy it give an assignment whose proof does not verify.
    pub fn calculate_json(&self, input_json: &str) -> Result<Vec<F>, WitnessError> {
        let mut values = zeroize::Zeroizing::new(Vec::new());
        let mut assignment = zeroize::Zeroizing::new(Vec::new());
        self.calculate_json_into(input_json, &mut values, &mut assignment)?;
        Ok(std::mem::take(&mut *assignment))
    }

    /// Consume a witness while reusing bounded buffers. Buffers are zeroized
    /// before returning, including on errors or panic unwinding.
    pub fn with_witness_json<T>(
        &self,
        input_json: &str,
        workspace: &mut crate::FieldWorkspace<F>,
        consume: impl FnOnce(&[F]) -> T,
    ) -> Result<T, WitnessError> {
        let lease = crate::workspace::Lease(workspace);
        self.calculate_json_into(input_json, &mut lease.0.values, &mut lease.0.assignment)?;
        Ok(consume(&lease.0.assignment))
    }

    fn calculate_json_into(
        &self,
        input_json: &str,
        values: &mut Vec<F>,
        assignment: &mut Vec<F>,
    ) -> Result<(), WitnessError> {
        let inputs = zeroize::Zeroizing::new(self.parse_inputs(input_json)?);
        self.evaluate_into(&inputs, values, assignment)
    }

    fn evaluate_into(
        &self,
        inputs: &[F],
        values: &mut Vec<F>,
        assignment: &mut Vec<F>,
    ) -> Result<(), WitnessError> {
        values
            .try_reserve(self.nodes.len())
            .map_err(|_| WitnessError::AllocationFailed {
                section: "evaluation values",
            })?;
        for (index, node) in self.nodes.iter().enumerate() {
            let value = match *node {
                Node::Input(input) => inputs[input],
                Node::Constant(value) => value,
                Node::Operation(operation, left, right) => {
                    operation.evaluate(index, values[left], values[right])?
                }
                Node::Inverse(source) => values[source].inverse().unwrap_or_else(F::zero),
            };
            values.push(value);
        }
        assignment
            .try_reserve(self.signals.len())
            .map_err(|_| WitnessError::AllocationFailed {
                section: "witness assignment",
            })?;
        assignment.extend(self.signals.iter().map(|index| values[*index]));
        if assignment.first().copied() != Some(F::one()) {
            return Err(WitnessError::InvalidAssignmentOne);
        }
        Ok(())
    }

    pub fn assignment_size(&self) -> usize {
        self.signals.len()
    }

    /// The assignment of the all-zero input, for artifact tooling that compares
    /// two encodings of a graph.
    #[doc(hidden)]
    pub fn calculate_zero_inputs(&self) -> Result<Vec<F>, WitnessError> {
        let mut inputs = reserved_vec("input values", self.input_buffer_len)?;
        inputs.resize(self.input_buffer_len, F::zero());
        inputs[0] = F::one();
        let mut values = zeroize::Zeroizing::new(Vec::new());
        let mut assignment = Vec::new();
        self.evaluate_into(&inputs, &mut values, &mut assignment)?;
        Ok(assignment)
    }

    pub fn r1cs_sha256(&self) -> [u8; 32] {
        self.r1cs_sha256
    }

    /// Return validated metadata for release manifests and artifact inspection.
    pub fn metadata(&self) -> GraphMetadata {
        GraphMetadata {
            magic: self.magic,
            format_version: self.format_version,
            field_identifier: F::FIELD_ID,
            r1cs_sha256: self.r1cs_sha256,
            node_count: self.nodes.len(),
            signal_count: self.signals.len(),
            input_mapping_count: self.input_mapping.len(),
            input_buffer_len: self.input_buffer_len,
        }
    }

    fn parse_inputs(&self, input_json: &str) -> Result<Vec<F>, WitnessError> {
        build_input_buffer(
            &self.input_mapping,
            self.input_buffer_len,
            input_json,
            &self.limits,
        )
    }
}

/// What an authenticated artifact turned out to be.
enum Artifact {
    Raw,
    Zstd,
}

/// Size-cap and authenticate an artifact before any decoding happens.
///
/// Both evaluators go through this, so they cannot drift on how large an artifact
/// may be or on when its digest is checked.
fn authenticate(
    bytes: &[u8],
    expected_sha256: &str,
    limits: &Limits,
) -> Result<Artifact, WitnessError> {
    if is_zstd_artifact(bytes) {
        if bytes.len() > limits.compressed_graph_bytes {
            return Err(WitnessError::CompressedGraphTooLarge {
                maximum: limits.compressed_graph_bytes,
            });
        }
        verify_sha256(bytes, expected_sha256)?;
        return Ok(Artifact::Zstd);
    }
    if bytes.len() > limits.graph_bytes {
        return Err(WitnessError::GraphTooLarge {
            maximum: limits.graph_bytes,
        });
    }
    verify_sha256(bytes, expected_sha256)?;
    Ok(Artifact::Raw)
}

/// Only a real zstd frame counts. Skippable frames (`0x184d2a5*`) are legitimate
/// zstd, but our publication pipeline never emits them and honouring them would let
/// two distinct artifacts decode to one graph. Rejecting them keeps the
/// artifact-to-graph mapping injective and removes decoder surface.
fn is_zstd_artifact(bytes: &[u8]) -> bool {
    let Some(magic) = bytes
        .get(..4)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(u32::from_le_bytes)
    else {
        return false;
    };
    magic == u32::from_le_bytes(ZSTD_MAGIC)
}

fn decompress_graph(bytes: &[u8], limits: &Limits) -> Result<Vec<u8>, WitnessError> {
    decompress_graph_with_limits(bytes, limits.graph_bytes, limits.zstd_window_bytes)
}

fn decompress_graph_with_limits(
    bytes: &[u8],
    maximum_output: usize,
    maximum_window: u64,
) -> Result<Vec<u8>, WitnessError> {
    use ruzstd::decoding::StreamingDecoder;
    use ruzstd::decoding::errors::FrameDecoderError;

    let source = Cursor::new(bytes);
    let mut decoder =
        StreamingDecoder::new_with_max_window_size(source, maximum_window).map_err(|error| {
            match error {
                FrameDecoderError::WindowSizeTooBig { requested, .. } => {
                    WitnessError::ZstdWindowTooLarge {
                        requested,
                        maximum: maximum_window,
                    }
                }
                FrameDecoderError::DictNotProvided { .. } => {
                    WitnessError::ZstdDictionaryUnsupported
                }
                _ => WitnessError::InvalidZstd,
            }
        })?;

    let declared_size = usize::try_from(decoder.decoder.content_size()).map_err(|_| {
        WitnessError::ZstdOutputTooLarge {
            maximum: maximum_output,
        }
    })?;
    if declared_size > maximum_output {
        return Err(WitnessError::ZstdOutputTooLarge {
            maximum: maximum_output,
        });
    }

    // Do not reserve the full declared size up front: a valid but hostile frame
    // may declare the entire 96 MiB budget and then fail immediately. Grow in
    // bounded chunks with fallible reservations instead.
    let mut decoded = reserved_vec("decompressed graph", declared_size.min(1024 * 1024))?;
    let mut chunk = [0_u8; 64 * 1024];
    const GROWTH_BYTES: usize = 4 * 1024 * 1024;
    loop {
        let count = decoder
            .read(&mut chunk)
            .map_err(|_| WitnessError::InvalidZstd)?;
        if count == 0 {
            break;
        }
        let required = decoded
            .len()
            .checked_add(count)
            .filter(|length| *length <= maximum_output)
            .ok_or(WitnessError::ZstdOutputTooLarge {
                maximum: maximum_output,
            })?;
        if declared_size != 0 && required > declared_size {
            return Err(WitnessError::InvalidZstd);
        }
        if required > decoded.capacity() {
            let rounded = required
                .checked_add(GROWTH_BYTES - 1)
                .map(|length| (length / GROWTH_BYTES) * GROWTH_BYTES)
                .unwrap_or(maximum_output);
            let target = if declared_size == 0 {
                rounded.min(maximum_output)
            } else {
                rounded.min(declared_size)
            };
            decoded
                .try_reserve_exact(target.saturating_sub(decoded.len()))
                .map_err(|_| WitnessError::AllocationFailed {
                    section: "decompressed graph",
                })?;
        }
        decoded.extend_from_slice(&chunk[..count]);
    }

    if declared_size != 0 && decoded.len() != declared_size {
        return Err(WitnessError::InvalidZstd);
    }
    // A frame that carries a checksum must match it. Frames without one are still
    // accepted because the artifact digest already authenticates the bytes.
    if let Some(expected) = decoder.decoder.get_checksum_from_data()
        && decoder.decoder.get_calculated_checksum() != Some(expected)
    {
        return Err(WitnessError::ZstdChecksumMismatch);
    }
    let (source, _) = decoder.into_parts();
    if source.position() != bytes.len() as u64 {
        return Err(WitnessError::ZstdTrailingData);
    }
    Ok(decoded)
}

/// [`Limits::evaluation_cost`] of an inverse-or-zero, the same as a field inverse.
pub(crate) const INVERSE_COST: u64 = 256;
/// [`Limits::evaluation_cost`] of reading an input or a constant.
pub(crate) const LOAD_COST: u64 = 1;

/// Evaluation cost decoded so far, refused as soon as it passes the limit, so an
/// expensive graph fails before its remaining records are even read.
pub(crate) struct CostMeter {
    spent: u64,
    maximum: u64,
}

impl CostMeter {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            spent: 0,
            maximum: limits.evaluation_cost,
        }
    }

    pub(crate) fn charge(&mut self, cost: u64) -> Result<(), WitnessError> {
        self.spent = self.spent.saturating_add(cost);
        if self.spent > self.maximum {
            return Err(WitnessError::EvaluationCostLimit {
                maximum: self.maximum,
            });
        }
        Ok(())
    }

    pub(crate) fn charge_record(&mut self, record: &NodeRecord) -> Result<(), WitnessError> {
        self.charge(match record {
            NodeRecord::Input(_) | NodeRecord::Constant(_) => LOAD_COST,
            NodeRecord::Operation { operation, .. } => operation.cost(),
            NodeRecord::Inverse(_) => INVERSE_COST,
        })
    }
}

/// Input ranges may nest - a bus or struct input maps the whole and each of its
/// fields - but may not partially overlap. `ranges` are `(signal_id,
/// signal_size)`, already within the buffer.
pub(crate) fn check_input_ranges(ranges: &[(usize, usize)]) -> Result<(), WitnessError> {
    let mut order = reserved_vec("input mapping order", ranges.len())?;
    order.extend(0..ranges.len());
    // By start, and the enclosing range first when two start together.
    order.sort_unstable_by_key(|&index| {
        let (start, size) = ranges[index];
        (start, std::cmp::Reverse(size))
    });
    let mut enclosing: Vec<usize> = reserved_vec("input mapping nesting", ranges.len())?;
    for index in order {
        let (start, size) = ranges[index];
        let end = start + size;
        while enclosing
            .last()
            .is_some_and(|&outer_end| outer_end <= start)
        {
            enclosing.pop();
        }
        if enclosing.last().is_some_and(|&outer_end| end > outer_end) {
            return Err(WitnessError::InputMappingOverlap { index });
        }
        enclosing.push(end);
    }
    Ok(())
}

fn reserved_vec<T>(section: &'static str, capacity: usize) -> Result<Vec<T>, WitnessError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(capacity)
        .map_err(|_| WitnessError::AllocationFailed { section })?;
    Ok(values)
}

fn parse_graph<F: GraphField>(bytes: &[u8], limits: Limits) -> Result<FieldGraph<F>, WitnessError> {
    let (header, mut reader) = read_header::<F>(bytes, &limits)?;
    preflight_body_size(&header, Reader::len(&reader))?;

    let mut nodes = reserved_vec("nodes", header.node_count)?;
    let mut cost = CostMeter::new(&limits);
    for index in 0..header.node_count {
        let record = read_node_record(&mut reader, header.version, index, header.input_buffer_len)?;
        cost.charge_record(&record)?;
        nodes.push(match record {
            NodeRecord::Input(input) => Node::Input(input),
            NodeRecord::Constant(encoded) => Node::Constant(constant_from_bytes(encoded, index)?),
            NodeRecord::Operation {
                operation,
                left,
                right,
            } => Node::Operation(operation, left, right),
            NodeRecord::Inverse(source) => Node::Inverse(source),
        });
    }

    let signals = read_output_references(&mut reader, &header)?;
    let input_mapping = read_input_mappings(&mut reader, &header)?;
    if !reader.is_empty() {
        return Err(WitnessError::TrailingBytes);
    }

    Ok(FieldGraph {
        limits,
        nodes,
        signals,
        input_mapping,
        input_buffer_len: header.input_buffer_len,
        r1cs_sha256: header.r1cs_sha256,
        magic: header.magic,
        format_version: match header.version {
            FormatVersion::V1 => FORMAT_VERSION_V1,
            #[cfg(feature = "signet-v2")]
            FormatVersion::V2 => FORMAT_VERSION_V2,
        },
    })
}

/// Decode and range-check the fixed 64-byte header, returning a reader positioned
/// at the first node record.
/// The header must name `F`'s field.
fn read_header<'a, F: GraphField>(
    bytes: &'a [u8],
    limits: &Limits,
) -> Result<(Header, Reader<'a>), WitnessError> {
    let mut reader = Reader::new(bytes);
    // Version 1 accepts the standard `SIGNET01` envelope and the supported
    // `CVYWIT01` compatibility envelope. Version 2 remains feature-gated so a
    // deployment must opt into the denser body decoder explicitly.
    let magic = reader.array::<8>()?;
    let recognised = magic == *LEGACY_MAGIC || magic == *MAGIC;
    if !recognised {
        return Err(WitnessError::InvalidMagic);
    }
    let version = match reader.u16()? {
        FORMAT_VERSION_V1 => FormatVersion::V1,
        #[cfg(feature = "signet-v2")]
        FORMAT_VERSION_V2 => FormatVersion::V2,
        version => return Err(WitnessError::UnsupportedVersion(version)),
    };
    let field = reader.u16()?;
    if field != F::FIELD_ID {
        return Err(WitnessError::UnsupportedField(field));
    }
    let header_size = reader.u32()?;
    if header_size != HEADER_SIZE {
        return Err(WitnessError::InvalidHeaderSize(header_size));
    }
    let r1cs_sha256 = reader.array::<32>()?;
    let node_count = checked_count("node", reader.u32()? as usize, limits.nodes)?;
    let signal_count = checked_count("signal", reader.u32()? as usize, limits.signals)?;
    let input_mapping_count = checked_count(
        "input mapping",
        reader.u32()? as usize,
        limits.input_mappings,
    )?;
    let input_buffer_len =
        checked_count("input value", reader.u32()? as usize, limits.input_values)?;
    if node_count == 0 || signal_count == 0 || input_buffer_len == 0 {
        return Err(WitnessError::EmptyGraph);
    }
    Ok((
        Header {
            magic,
            version,
            r1cs_sha256,
            node_count,
            signal_count,
            input_mapping_count,
            input_buffer_len,
        },
        reader,
    ))
}

/// Reject impossible count/length combinations before reserving any count-sized
/// vectors. This is intentionally a lower bound: full record validation still
/// happens while decoding.
fn preflight_body_size(header: &Header, available: usize) -> Result<(), WitnessError> {
    let (minimum_node_bytes, minimum_signal_bytes) = match header.version {
        FormatVersion::V1 => (5_usize, 4_usize),
        #[cfg(feature = "signet-v2")]
        FormatVersion::V2 => (2_usize, 1_usize),
    };
    let minimum = header
        .node_count
        .checked_mul(minimum_node_bytes)
        .and_then(|size| {
            header
                .signal_count
                .checked_mul(minimum_signal_bytes)
                .and_then(|signals| size.checked_add(signals))
        })
        .and_then(|size| {
            header
                .input_mapping_count
                .checked_mul(16)
                .and_then(|mappings| size.checked_add(mappings))
        })
        .ok_or(WitnessError::Truncated)?;
    if available < minimum {
        return Err(WitnessError::Truncated);
    }
    Ok(())
}

fn read_output_references(
    reader: &mut Reader<'_>,
    header: &Header,
) -> Result<Vec<usize>, WitnessError> {
    let mut signals = reserved_vec("signal references", header.signal_count)?;
    match header.version {
        FormatVersion::V1 => {
            for index in 0..header.signal_count {
                let reference = reader.u32()? as usize;
                if reference >= header.node_count {
                    return Err(WitnessError::OutputReference { index, reference });
                }
                signals.push(reference);
            }
        }
        #[cfg(feature = "signet-v2")]
        FormatVersion::V2 => {
            let mut previous = 0_usize;
            for index in 0..header.signal_count {
                let reference = decode_output_delta(reader, previous, header.node_count, index)?;
                signals.push(reference);
                previous = reference;
            }
        }
    }
    Ok(signals)
}

fn read_input_mappings(
    reader: &mut Reader<'_>,
    header: &Header,
) -> Result<Vec<InputMapping>, WitnessError> {
    let mut input_mapping = reserved_vec("input mappings", header.input_mapping_count)?;
    let mut hashes = HashSet::new();
    hashes
        .try_reserve(header.input_mapping_count)
        .map_err(|_| WitnessError::AllocationFailed {
            section: "input mapping hashes",
        })?;
    for index in 0..header.input_mapping_count {
        let hash = reader.u64()?;
        let signal_id = reader.u32()? as usize;
        let signal_size = reader.u32()? as usize;
        if !hashes.insert(hash) {
            return Err(WitnessError::DuplicateInputHash(hash));
        }
        if signal_id == 0
            || signal_size == 0
            || signal_id
                .checked_add(signal_size)
                .is_none_or(|end| end > header.input_buffer_len)
        {
            return Err(WitnessError::InputMappingRange { index });
        }
        input_mapping.push(InputMapping {
            hash,
            signal_id,
            signal_size,
        });
    }
    let mut ranges = reserved_vec("input mapping ranges", input_mapping.len())?;
    ranges.extend(input_mapping.iter().map(|m| (m.signal_id, m.signal_size)));
    check_input_ranges(&ranges)?;
    Ok(input_mapping)
}

/// The single wire-format decoder. Every reference it returns is already known to
/// point at a prior node, and every input index is within the input buffer.
fn read_node_record(
    reader: &mut Reader<'_>,
    version: FormatVersion,
    index: usize,
    input_buffer_len: usize,
) -> Result<NodeRecord, WitnessError> {
    let tag = reader.u8()?;
    match version {
        FormatVersion::V1 => match tag {
            0 => checked_input(reader.u32()? as usize, index, input_buffer_len),
            1 => Ok(NodeRecord::Constant(reader.array::<32>()?)),
            2 => {
                let operation = Operation::from_tag(reader.u8()?, index)?;
                let left = reader.u32()? as usize;
                let right = reader.u32()? as usize;
                validate_reference(index, left)?;
                validate_reference(index, right)?;
                Ok(NodeRecord::Operation {
                    operation,
                    left,
                    right,
                })
            }
            3 => {
                let source = reader.u32()? as usize;
                validate_reference(index, source)?;
                Ok(NodeRecord::Inverse(source))
            }
            _ => Err(WitnessError::InvalidNodeTag { index, tag }),
        },
        #[cfg(feature = "signet-v2")]
        FormatVersion::V2 => match tag {
            V2_INPUT_TAG => checked_input(reader.var_u32()? as usize, index, input_buffer_len),
            V2_CONSTANT_TAG => Ok(NodeRecord::Constant(reader.array::<32>()?)),
            V2_INVERSE_TAG => Ok(NodeRecord::Inverse(decode_backward_reference(
                reader, index,
            )?)),
            0..=0x7f => {
                let operation = Operation::from_tag(tag, index)?;
                let left = decode_backward_reference(reader, index)?;
                let right = decode_backward_reference(reader, index)?;
                Ok(NodeRecord::Operation {
                    operation,
                    left,
                    right,
                })
            }
            _ => Err(WitnessError::InvalidNodeTag { index, tag }),
        },
    }
}

fn checked_input(input: usize, index: usize, length: usize) -> Result<NodeRecord, WitnessError> {
    if input >= length {
        return Err(WitnessError::InputReference {
            index,
            input,
            length,
        });
    }
    Ok(NodeRecord::Input(input))
}

fn constant_from_bytes<F: GraphField>(encoded: [u8; 32], index: usize) -> Result<F, WitnessError> {
    F::from_bigint(bigint_from_le_bytes(encoded)).ok_or(WitnessError::NonCanonicalConstant(index))
}

#[cfg(feature = "signet-v2")]
fn decode_backward_reference(reader: &mut Reader<'_>, index: usize) -> Result<usize, WitnessError> {
    let distance = reader.var_u64()?;
    let distance_usize = usize::try_from(distance)
        .map_err(|_| WitnessError::InvalidBackwardReference { index, distance })?;
    if distance_usize == 0 || distance_usize > index {
        return Err(WitnessError::InvalidBackwardReference { index, distance });
    }
    Ok(index - distance_usize)
}

#[cfg(feature = "signet-v2")]
fn decode_output_delta(
    reader: &mut Reader<'_>,
    previous: usize,
    node_count: usize,
    index: usize,
) -> Result<usize, WitnessError> {
    let encoded = reader.var_u64()?;
    let magnitude = i128::from(encoded >> 1);
    let delta = if encoded & 1 == 0 {
        magnitude
    } else {
        -magnitude - 1
    };
    let reference = previous as i128 + delta;
    if reference < 0 || reference >= node_count as i128 {
        return Err(WitnessError::OutputDelta(index));
    }
    Ok(reference as usize)
}

fn checked_count(
    section: &'static str,
    actual: usize,
    maximum: usize,
) -> Result<usize, WitnessError> {
    if actual > maximum {
        return Err(WitnessError::CountLimit {
            section,
            actual,
            maximum,
        });
    }
    Ok(actual)
}

fn validate_reference(index: usize, reference: usize) -> Result<(), WitnessError> {
    if reference >= index {
        return Err(WitnessError::ForwardReference { index, reference });
    }
    Ok(())
}

fn compare_balanced<F: GraphField>(left: F, right: F) -> Ordering {
    let left_integer = left.into_bigint();
    let right_integer = right.into_bigint();
    let half = F::MODULUS >> 1_u32;
    match (left_integer > half, right_integer > half) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => left_integer.cmp(&right_integer),
        (true, true) => (-right).into_bigint().cmp(&(-left).into_bigint()),
    }
}

/// circom's `<<` and `>>`. A count above half the modulus is negative and
/// shifts the other way, and a magnitude of at least the field's bit length
/// gives zero.
fn shift<F: GraphField>(left: F, right: F, mut is_left: bool) -> F {
    let mut count = right.into_bigint();
    if count > F::MODULUS >> 1_u32 {
        count = (-right).into_bigint();
        is_left = !is_left;
    }
    if count.0[1..].iter().any(|limb| *limb != 0) || count.0[0] >= u64::from(F::MODULUS_BIT_SIZE) {
        return F::zero();
    }
    let count = count.0[0] as u32;
    let value = if is_left {
        let mut value = left.into_bigint() << count;
        // circom masks a left shift to the modulus's bit length (254 bits for
        // BN254, 255 for BLS12-381) before reducing it into the field.
        field::mask_to_field_bits::<F>(&mut value);
        value
    } else {
        left.into_bigint() >> count
    };
    bigint_to_field(value)
}

/// Reduce an integer below twice the modulus. Operands and results stay on
/// the stack: they are witness values.
fn bigint_to_field<F: GraphField>(mut value: BigInt<4>) -> F {
    if value >= F::MODULUS {
        value.sub_with_borrow(&F::MODULUS);
    }
    // Canonical after the subtraction.
    F::from_bigint(value).unwrap_or_else(F::zero)
}

/// Quotient and remainder by a non-zero divisor, without heap copies of the
/// operands.
fn div_rem(mut numerator: BigInt<4>, divisor: BigInt<4>) -> (BigInt<4>, BigInt<4>) {
    let mut quotient = BigInt([0_u64; 4]);
    if divisor.0[1..] == [0; 3] {
        let divisor = u128::from(divisor.0[0]);
        let mut remainder = 0_u128;
        for (out, limb) in quotient.0.iter_mut().zip(numerator.0).rev() {
            let current = (remainder << 64) | u128::from(limb);
            // Below 2^64, because `remainder` is below `divisor`.
            *out = (current / divisor) as u64;
            remainder = current % divisor;
        }
        return (quotient, BigInt([remainder as u64, 0, 0, 0]));
    }
    if numerator < divisor {
        return (quotient, numerator);
    }
    // Binary long division, from the highest quotient bit that can be set.
    let shift = numerator.num_bits() - divisor.num_bits();
    let mut shifted = divisor << shift;
    for bit in (0..=shift).rev() {
        if numerator >= shifted {
            numerator.sub_with_borrow(&shifted);
            quotient.0[bit as usize / 64] |= 1 << (bit % 64);
        }
        shifted.div2();
    }
    (quotient, numerator)
}

fn bigint_from_le_bytes(bytes: [u8; 32]) -> BigInt<4> {
    let mut limbs = [0_u64; 4];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    BigInt(limbs)
}

fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF29CE484222325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001B3)
    })
}

fn verify_sha256(bytes: &[u8], expected_sha256: &str) -> Result<(), WitnessError> {
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(WitnessError::InvalidExpectedHash);
    }
    let expected = expected_sha256.to_ascii_lowercase();
    // 1 MiB updates, not one call: V8 keeps a long WASM call in the tier it
    // started in, so one digest on a cold module runs in baseline code.
    let mut hasher = Sha256::new();
    for chunk in bytes.chunks(1 << 20) {
        hasher.update(chunk);
    }
    let actual = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if actual != expected {
        return Err(WitnessError::HashMismatch { expected, actual });
    }
    Ok(())
}

struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    /// Undecoded bytes left. SAGE compares this across its two decode passes to
    /// prove they consumed the wire identically.
    #[cfg(feature = "sage")]
    fn remaining_len(&self) -> usize {
        self.remaining.len()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], WitnessError> {
        if self.remaining.len() < length {
            return Err(WitnessError::Truncated);
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WitnessError> {
        self.take(N)?
            .try_into()
            .map_err(|_| WitnessError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, WitnessError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WitnessError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, WitnessError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, WitnessError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    #[cfg(feature = "signet-v2")]
    fn var_u32(&mut self) -> Result<u32, WitnessError> {
        u32::try_from(self.var_u64()?).map_err(|_| WitnessError::InvalidVarint)
    }

    #[cfg(feature = "signet-v2")]
    fn var_u64(&mut self) -> Result<u64, WitnessError> {
        let mut value = 0_u64;
        for index in 0..10 {
            let byte = self.u8()?;
            let payload = byte & 0x7f;
            if index == 9 && (byte & 0xfe) != 0 {
                return Err(WitnessError::InvalidVarint);
            }
            value |= u64::from(payload) << (index * 7);
            if byte & 0x80 == 0 {
                if index != 0 && payload == 0 {
                    return Err(WitnessError::NonCanonicalVarint);
                }
                return Ok(value);
            }
        }
        Err(WitnessError::InvalidVarint)
    }

    fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    fn len(&self) -> usize {
        self.remaining.len()
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use num_bigint::BigUint;
    use sha2::{Digest, Sha256};

    use super::{
        FORMAT_VERSION_V1, FieldGraph, GraphField, LEGACY_MAGIC, Limits, WitnessError, fnv1a,
    };
    #[cfg(feature = "signet-v2")]
    use super::{FORMAT_VERSION_V2, V2_CONSTANT_TAG, V2_INPUT_TAG, wire};
    use super::{MAGIC, ZSTD_MAGIC, decompress_graph_with_limits};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    fn graph_bytes<F: GraphField>(operation_reference: u32) -> Vec<u8> {
        v1_graph_bytes::<F>(LEGACY_MAGIC, operation_reference)
    }

    /// The combination the pipeline ships: `SIGNET01` envelope, version-1 body.
    fn signet_v1_graph_bytes<F: GraphField>(operation_reference: u32) -> Vec<u8> {
        v1_graph_bytes::<F>(MAGIC, operation_reference)
    }

    fn v1_graph_bytes<F: GraphField>(magic: &[u8; 8], operation_reference: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(magic);
        bytes.extend_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
        bytes.extend_from_slice(&F::FIELD_ID.to_le_bytes());
        bytes.extend_from_slice(&64_u32.to_le_bytes());
        bytes.extend_from_slice(&[7_u8; 32]);
        bytes.extend_from_slice(&4_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());

        bytes.push(1);
        bytes.extend_from_slice(&field_bytes(1));
        bytes.push(0);
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&field_bytes(2));
        bytes.push(2);
        bytes.push(2);
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&operation_reference.to_le_bytes());

        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&3_u32.to_le_bytes());
        bytes.extend_from_slice(&fnv1a("a").to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes
    }

    #[cfg(feature = "signet-v2")]
    fn v2_graph_bytes_with_operation<F: GraphField>(
        operation_tag: u8,
        right_constant: u64,
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION_V2.to_le_bytes());
        bytes.extend_from_slice(&F::FIELD_ID.to_le_bytes());
        bytes.extend_from_slice(&64_u32.to_le_bytes());
        bytes.extend_from_slice(&[7_u8; 32]);
        bytes.extend_from_slice(&4_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());

        bytes.push(V2_CONSTANT_TAG);
        bytes.extend_from_slice(&field_bytes(1));
        bytes.push(V2_INPUT_TAG);
        push_var_u64(&mut bytes, 1);
        bytes.push(V2_CONSTANT_TAG);
        bytes.extend_from_slice(&field_bytes(right_constant));
        bytes.push(operation_tag);
        push_var_u64(&mut bytes, 2);
        push_var_u64(&mut bytes, 1);

        push_var_u64(&mut bytes, 0);
        push_var_u64(&mut bytes, 6);
        bytes.extend_from_slice(&fnv1a("a").to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes
    }

    #[cfg(feature = "signet-v2")]
    fn push_var_u64(bytes: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            bytes.push((value as u8 & 0x7f) | 0x80);
            value >>= 7;
        }
        bytes.push(value as u8);
    }

    fn field_bytes(value: u64) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&value.to_le_bytes());
        bytes
    }

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn evaluates_an_authenticated_graph<F: GraphField>() {
        let bytes = graph_bytes::<F>(2);
        let graph = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes)).expect("graph must parse");
        let assignment = graph
            .calculate_json(r#"{"a":"5"}"#)
            .expect("input must evaluate");
        assert_eq!(assignment[0].into_bigint().0[0], 1);
        assert_eq!(assignment[1].into_bigint().0[0], 7);
    }

    fn accepts_legacy_cvywit_magic_during_signet_migration<F: GraphField>() {
        let mut bytes = graph_bytes::<F>(2);
        bytes[..8].copy_from_slice(LEGACY_MAGIC);
        let graph = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes))
            .expect("legacy graph must remain readable");
        assert_eq!(graph.assignment_size(), 2);
    }

    /// The shipping combination, on a default build: `SIGNET01` at version 1,
    /// uncompressed. Neither the envelope nor the body encoding is behind a flag.
    fn evaluates_a_raw_signet_v1_graph<F: GraphField>() {
        let bytes = signet_v1_graph_bytes::<F>(2);
        assert_eq!(&bytes[..8], MAGIC.as_slice());
        let graph =
            FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes)).expect("signet v1 must parse");
        let assignment = graph
            .calculate_json(r#"{"a":"5"}"#)
            .expect("signet v1 must evaluate");
        assert_eq!(assignment[1].into_bigint().0[0], 7);
    }

    /// Version 2 stays gated: a default build must refuse it rather than
    /// mis-parsing a body encoding it does not implement.
    #[cfg(not(feature = "signet-v2"))]
    fn refuses_version_2_without_the_flag<F: GraphField>() {
        let mut bytes = signet_v1_graph_bytes::<F>(2);
        bytes[8..10].copy_from_slice(&2_u16.to_le_bytes());
        let error = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes))
            .err()
            .expect("version 2 must be refused without the feature");
        assert!(matches!(error, WitnessError::UnsupportedVersion(2)));
    }

    #[cfg(feature = "signet-v2")]
    fn evaluates_v2_bitwise_xor_and_or_tags<F: GraphField>() {
        for (tag, expected) in [(wire::BIT_XOR, 6), (wire::BIT_OR, 7)] {
            let bytes = v2_graph_bytes_with_operation::<F>(tag, 3);
            let graph =
                FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes)).expect("v2 graph must parse");
            let assignment = graph
                .calculate_json(r#"{"a":"5"}"#)
                .expect("input must evaluate");
            assert_eq!(assignment[1].into_bigint().0[0], expected);
        }
    }

    #[cfg(feature = "signet-v2")]
    fn every_published_operation_tag_has_a_golden_v2_record<F: GraphField>() {
        assert_eq!(
            wire::ALL_OPERATION_TAGS,
            std::array::from_fn(|index| index as u8)
        );
        for tag in wire::ALL_OPERATION_TAGS {
            let bytes = v2_graph_bytes_with_operation::<F>(tag, 3);
            let graph = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes))
                .unwrap_or_else(|error| panic!("operation tag {tag} must parse: {error}"));
            graph
                .calculate_json(r#"{"a":"5"}"#)
                .unwrap_or_else(|error| panic!("operation tag {tag} must evaluate: {error}"));
        }
    }

    fn automatically_decodes_an_authenticated_zstd_graph<F: GraphField>() {
        let bytes = signet_v1_graph_bytes::<F>(2);
        let compressed = compress_to_vec(bytes.as_slice(), CompressionLevel::Uncompressed);
        let graph = FieldGraph::<F>::from_bytes(&compressed, &digest(&compressed))
            .expect("compressed graph must parse");
        let raw = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes)).unwrap();
        assert_eq!(graph.metadata(), raw.metadata());
        let metadata = graph.metadata();
        assert_eq!(metadata.magic, *MAGIC);
        assert_eq!(metadata.format_version, FORMAT_VERSION_V1);
        assert_eq!(metadata.field_identifier, F::FIELD_ID);
        assert_eq!(metadata.r1cs_sha256, [7; 32]);
        assert_eq!(metadata.node_count, 4);
        assert_eq!(metadata.signal_count, 2);
        assert_eq!(metadata.input_mapping_count, 1);
        assert_eq!(metadata.input_buffer_len, 2);
        let assignment = graph
            .calculate_json(r#"{"a":"5"}"#)
            .expect("compressed graph must evaluate");
        assert_eq!(assignment[1].into_bigint().0[0], 7);
    }

    fn authenticates_compressed_bytes_before_zstd_decoding<F: GraphField>() {
        let error = FieldGraph::<F>::from_bytes(&ZSTD_MAGIC, &"00".repeat(32))
            .err()
            .expect("digest must mismatch before the invalid frame is decoded");
        assert!(matches!(error, WitnessError::HashMismatch { .. }));
    }

    fn rejects_zstd_output_past_the_decoded_limit<F: GraphField>() {
        let bytes = signet_v1_graph_bytes::<F>(2);
        let compressed = compress_to_vec(bytes.as_slice(), CompressionLevel::Uncompressed);
        let error = decompress_graph_with_limits(
            &compressed,
            bytes.len() - 1,
            Limits::default().zstd_window_bytes,
        )
        .expect_err("decoded output limit must be enforced while streaming");
        assert!(matches!(error, WitnessError::ZstdOutputTooLarge { .. }));
    }

    fn rejects_oversized_zstd_windows_before_decoding<F: GraphField>() {
        // Non-single-segment frame with a 16 MiB window descriptor. No block is
        // needed: the configured 8 MiB ceiling rejects the header first.
        let mut compressed = ZSTD_MAGIC.to_vec();
        compressed.extend_from_slice(&[0x00, 0x70]);
        let error = FieldGraph::<F>::from_bytes(&compressed, &digest(&compressed))
            .err()
            .expect("oversized window must fail");
        assert!(matches!(
            error,
            WitnessError::ZstdWindowTooLarge {
                requested: 16_777_216,
                maximum,
            } if maximum == Limits::default().zstd_window_bytes
        ));
    }

    fn rejects_zstd_dictionaries_and_trailing_frames<F: GraphField>() {
        // Single-segment, one-byte dictionary id, one-byte content size.
        let mut dictionary_frame = ZSTD_MAGIC.to_vec();
        dictionary_frame.extend_from_slice(&[0x21, 0x01, 0x01]);
        let dictionary_error =
            FieldGraph::<F>::from_bytes(&dictionary_frame, &digest(&dictionary_frame))
                .err()
                .expect("dictionary frame must fail");
        assert!(matches!(
            dictionary_error,
            WitnessError::ZstdDictionaryUnsupported
        ));

        let bytes = signet_v1_graph_bytes::<F>(2);
        let mut with_trailing = compress_to_vec(bytes.as_slice(), CompressionLevel::Uncompressed);
        with_trailing.extend_from_slice(&ZSTD_MAGIC);
        let trailing_error = FieldGraph::<F>::from_bytes(&with_trailing, &digest(&with_trailing))
            .err()
            .expect("second frame must fail");
        assert!(matches!(trailing_error, WitnessError::ZstdTrailingData));
    }

    fn rejects_zstd_skippable_frames<F: GraphField>() {
        let skippable = [0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0];
        // A skippable frame is valid zstd but carries no graph, and honouring it
        // would let two distinct artifacts decode to the same graph. It is no longer
        // recognised as a compressed artifact at all, so it falls through to the
        // envelope check and fails there - earlier, and with a clearer error.
        let error = FieldGraph::<F>::from_bytes(&skippable, &digest(&skippable))
            .err()
            .expect("skippable frame must not bypass the compression policy");
        assert!(matches!(error, WitnessError::InvalidMagic));
    }

    fn rejects_a_zstd_checksum_mismatch<F: GraphField>() {
        let bytes = signet_v1_graph_bytes::<F>(2);
        let mut compressed = compress_to_vec(bytes.as_slice(), CompressionLevel::Uncompressed);
        let checksum_byte = compressed.last_mut().expect("encoder must emit a checksum");
        *checksum_byte ^= 1;
        let error = FieldGraph::<F>::from_bytes(&compressed, &digest(&compressed))
            .err()
            .expect("bad frame checksum must fail");
        assert!(matches!(error, WitnessError::ZstdChecksumMismatch));
    }

    /// The whole point of the seam: the same artifact is refused under the client
    /// budget and accepted under the batch-prover one. If these two ever agree, the
    /// limits have collapsed back into one global constant.
    fn limits_are_per_consumer<F: GraphField>() {
        assert!(Limits::batch_prover().nodes > Limits::client().nodes);
        assert!(Limits::batch_prover().graph_bytes > Limits::client().graph_bytes);

        let mut bytes = graph_bytes::<F>(2);
        let over_client = u32::try_from(Limits::client().nodes + 1).expect("fits u32");
        bytes[48..52].copy_from_slice(&over_client.to_le_bytes());
        let sha = digest(&bytes);

        let error = FieldGraph::<F>::from_bytes(&bytes, &sha)
            .err()
            .expect("client budget must refuse it");
        assert!(matches!(
            error,
            WitnessError::CountLimit {
                section: "node",
                maximum,
                ..
            } if maximum == Limits::client().nodes
        ));

        // The batch prover gets past the count check and fails later, on the body
        // that is not actually there - which is the preflight doing its job.
        let error = FieldGraph::<F>::from_bytes_with_limits(&bytes, &sha, Limits::batch_prover())
            .err()
            .expect("the stub body is still too short");
        assert!(matches!(error, WitnessError::Truncated), "{error}");
    }

    /// A published profile must load under the conservative default, or the default
    /// is wrong.
    #[test]
    fn the_client_budget_covers_every_published_profile() {
        let client = Limits::client();
        // pending(5,30), the largest published graph.
        assert!(client.nodes > 1_106_576);
        assert!(client.graph_bytes > 11_978_841);
        // pending(50,30) is deliberately out of reach without opting in.
        assert!(client.nodes < 7_442_816);
        assert!(Limits::batch_prover().nodes > 7_442_816);
    }

    fn rejects_impossible_body_size_before_node_allocation<F: GraphField>() {
        let mut bytes = graph_bytes::<F>(2);
        bytes.truncate(64);
        bytes[48..52].copy_from_slice(&(Limits::default().nodes as u32).to_le_bytes());
        bytes[52..56].copy_from_slice(&1_u32.to_le_bytes());
        bytes[56..60].copy_from_slice(&0_u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&1_u32.to_le_bytes());
        let error = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes))
            .err()
            .expect("impossible body must fail before reserving nodes");
        assert!(matches!(error, WitnessError::Truncated));
    }

    #[cfg(feature = "signet-v2")]
    fn rejects_non_canonical_v2_varints<F: GraphField>() {
        let mut bytes = v2_graph_bytes_with_operation::<F>(2, 2);
        let input_varint = 64 + 33 + 1;
        bytes.splice(input_varint..=input_varint, [0x81, 0x00]);
        let error = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes))
            .err()
            .expect("overlong varint must fail");
        assert!(matches!(error, WitnessError::NonCanonicalVarint));
    }

    #[test]
    fn stack_division_matches_bigint_division() {
        let big = |value: ark_ff::BigInt<4>| {
            BigUint::from_bytes_le(&ark_ff::BigInteger::to_bytes_le(&value))
        };
        // Operands of every limb width, so both divisor paths and long and
        // short quotients are reached.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |limbs: usize| {
            let mut value = [0_u64; 4];
            for limb in &mut value[..limbs] {
                state = state.wrapping_mul(0xD134_2543_DE82_EF95).wrapping_add(1);
                *limb = state.rotate_left(29);
            }
            value[3] >>= 2;
            ark_ff::BigInt(value)
        };
        for round in 0..4000 {
            let numerator = next(1 + round % 4);
            let divisor = next(1 + (round / 4) % 4);
            let (quotient, remainder) = super::div_rem(numerator, divisor);
            assert_eq!(big(quotient), big(numerator) / big(divisor));
            assert_eq!(big(remainder), big(numerator) % big(divisor));
        }
    }

    fn authenticates_before_parsing<F: GraphField>() {
        let error = FieldGraph::<F>::from_bytes(b"not a graph", &"00".repeat(32))
            .err()
            .expect("digest must mismatch");
        assert!(matches!(error, WitnessError::HashMismatch { .. }));
    }

    fn rejects_forward_references_without_panicking<F: GraphField>() {
        let bytes = graph_bytes::<F>(3);
        let error = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes))
            .err()
            .expect("self-reference must fail");
        assert!(matches!(
            error,
            WitnessError::ForwardReference {
                index: 3,
                reference: 3
            }
        ));
    }

    fn refuses_missing_and_unknown_inputs<F: GraphField>() {
        let bytes = graph_bytes::<F>(2);
        let graph = FieldGraph::<F>::from_bytes(&bytes, &digest(&bytes)).expect("graph must parse");
        assert!(matches!(
            graph.calculate_json("{}"),
            Err(WitnessError::MissingInput { signal_hash, missing: 1 }) if signal_hash == fnv1a("a")
        ));
        graph.calculate_zero_inputs().expect("all-zero input");
        assert!(matches!(
            graph.calculate_json(r#"{"b":"5"}"#),
            Err(WitnessError::UnknownInput(name)) if name == "b"
        ));
    }

    for_each_field!(
        evaluates_an_authenticated_graph,
        accepts_legacy_cvywit_magic_during_signet_migration,
        evaluates_a_raw_signet_v1_graph,
        #[cfg(not(feature = "signet-v2"))]
        refuses_version_2_without_the_flag,
        #[cfg(feature = "signet-v2")]
        evaluates_v2_bitwise_xor_and_or_tags,
        #[cfg(feature = "signet-v2")]
        every_published_operation_tag_has_a_golden_v2_record,
        automatically_decodes_an_authenticated_zstd_graph,
        authenticates_compressed_bytes_before_zstd_decoding,
        rejects_zstd_output_past_the_decoded_limit,
        rejects_oversized_zstd_windows_before_decoding,
        rejects_zstd_dictionaries_and_trailing_frames,
        rejects_zstd_skippable_frames,
        rejects_a_zstd_checksum_mismatch,
        limits_are_per_consumer,
        rejects_impossible_body_size_before_node_allocation,
        #[cfg(feature = "signet-v2")]
        rejects_non_canonical_v2_varints,
        authenticates_before_parsing,
        rejects_forward_references_without_panicking,
        refuses_missing_and_unknown_inputs,
    );
}
