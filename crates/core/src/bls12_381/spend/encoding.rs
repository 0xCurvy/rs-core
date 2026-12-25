//! The effects bytes, words, spend id and challenge of a spend.

use core::fmt;

use ark_bls12_381::Fq;
use ark_ff::{BigInteger, PrimeField};
use sha3::{Digest, Keccak256};

use crate::bls12_381::calldata::{CalldataBinding, calldata_commitment, calldata_evaluation};
use crate::bls12_381::field::{Fr, fr_to_be_32};
use crate::mlkem_delivery::{MAX_AMOUNT, NOTE_SLOTS};
use crate::protocol::field::from_be_bytes_mod;

/// The largest protocol fee rate, in parts per thousand.
pub const MAX_FEE_RATE: u16 = 1000;
/// Length of a proof's three points in the encoding of [`proof_points`].
pub const PROOF_POINTS_LEN: usize = 128 + 256 + 128;

const AGGREGATION: u8 = 1;
const WITHDRAWAL: u8 = 2;
const X_DOMAIN: &[u8] = b"curvy.spend.x.v1";

/// The number of input slots of a spend circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SpendSize {
    /// 2 inputs.
    Two = 2,
    /// 5 inputs.
    Five = 5,
    /// 10 inputs.
    Ten = 10,
}

impl SpendSize {
    /// The size with `inputs` slots: 2, 5 or 10.
    pub fn new(inputs: usize) -> Option<Self> {
        match inputs {
            2 => Some(Self::Two),
            5 => Some(Self::Five),
            10 => Some(Self::Ten),
            _ => None,
        }
    }

    /// The smallest size that holds `notes` notes, `None` above 10.
    pub fn for_notes(notes: usize) -> Option<Self> {
        [Self::Two, Self::Five, Self::Ten]
            .into_iter()
            .find(|size| notes <= size.inputs())
    }

    /// The number of input slots.
    pub fn inputs(self) -> usize {
        usize::from(self as u8)
    }
}

/// The pool a spend is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendTarget {
    /// The id of the pool's chain.
    pub chain_id: u64,
    /// The pool's address.
    pub pool: [u8; 20],
}

/// What an aggregation does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregationEffects {
    /// The circuit version, from 1.
    pub version: u16,
    /// The notes root the inputs are proven under.
    pub notes_root: Fr,
    /// The protocol fee rate, in parts per thousand, up to [`MAX_FEE_RATE`].
    pub fee_rate: u16,
    /// The owner of the protocol fee note.
    pub fee_pk_hash: Fr,
    /// Outputs 0 to 2, then the fee note; 0 for an empty slot.
    pub note_ids: [Fr; NOTE_SLOTS],
    /// The delivery word of each note's record; 0 for an empty slot.
    pub delivery_words: [Fr; NOTE_SLOTS],
}

/// What a withdrawal does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawalEffects {
    /// The circuit version, from 1.
    pub version: u16,
    /// The notes root the inputs are proven under.
    pub notes_root: Fr,
    /// The sum of the input notes.
    pub amount: u128,
    /// The notes' token.
    pub token: u32,
    /// The address that is paid.
    pub destination: [u8; 20],
    /// The relayer's fee, taken out of the amount.
    pub network_fee: u128,
    /// The gas limit of the payout call.
    pub payout_gas: u32,
}

/// What a spend does, apart from its nullifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SpendEffects {
    /// Notes become up to three notes and a fee note.
    Aggregation(AggregationEffects),
    /// Notes leave the pool for an address.
    Withdrawal(WithdrawalEffects),
}

/// A value that no spend's effects hold, by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidEffects(pub(super) &'static str);

impl fmt::Display for InvalidEffects {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is out of range", self.0)
    }
}

impl std::error::Error for InvalidEffects {}

impl SpendEffects {
    fn check(&self, size: SpendSize) -> Result<(), InvalidEffects> {
        let checks = match self {
            Self::Aggregation(effects) => [
                (effects.version >= 1, "version"),
                (effects.fee_rate <= MAX_FEE_RATE, "fee rate"),
                (true, ""),
            ],
            Self::Withdrawal(effects) => [
                (effects.version >= 1, "version"),
                (
                    (1..=MAX_AMOUNT * size.inputs() as u128).contains(&effects.amount),
                    "amount",
                ),
                (effects.network_fee <= MAX_AMOUNT, "network fee"),
            ],
        };
        match checks.iter().find(|(holds, _)| !holds) {
            Some((_, what)) => Err(InvalidEffects(what)),
            None => Ok(()),
        }
    }

    /// The effects of a spend of `size` inputs as the pool reads them: 326 bytes for
    /// an aggregation, 108 for a withdrawal.
    pub fn to_bytes(&self, size: SpendSize) -> Result<Vec<u8>, InvalidEffects> {
        self.check(size)?;
        let (family, version, notes_root) = match self {
            Self::Aggregation(effects) => (AGGREGATION, effects.version, &effects.notes_root),
            Self::Withdrawal(effects) => (WITHDRAWAL, effects.version, &effects.notes_root),
        };
        let mut out = vec![family, size as u8];
        out.extend(version.to_be_bytes());
        out.extend(fr_to_be_32(notes_root));
        match self {
            Self::Aggregation(effects) => {
                out.extend(effects.fee_rate.to_be_bytes());
                out.extend(fr_to_be_32(&effects.fee_pk_hash));
                for field in effects.note_ids.iter().chain(&effects.delivery_words) {
                    out.extend(fr_to_be_32(field));
                }
            }
            Self::Withdrawal(effects) => {
                out.extend([0; 16]);
                out.extend(effects.amount.to_be_bytes());
                out.extend(effects.token.to_be_bytes());
                out.extend(effects.destination);
                out.extend(&effects.network_fee.to_be_bytes()[4..]);
                out.extend(effects.payout_gas.to_be_bytes());
            }
        }
        Ok(out)
    }

    /// The words a proof of this spend commits to.
    fn words(&self, nullifiers: &[Fr]) -> Vec<Fr> {
        let mut words = nullifiers.to_vec();
        match self {
            Self::Aggregation(effects) => {
                words.extend(effects.note_ids);
                words.extend(effects.delivery_words);
                words.extend([
                    effects.notes_root,
                    Fr::from(effects.fee_rate),
                    effects.fee_pk_hash,
                ]);
            }
            Self::Withdrawal(effects) => words.extend([
                effects.notes_root,
                Fr::from(effects.amount),
                Fr::from(effects.token),
                from_be_bytes_mod(&effects.destination),
                Fr::from(effects.network_fee),
                Fr::from(effects.payout_gas),
            ]),
        }
        words
    }
}

/// The public values of a spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundSpend {
    /// The effects bytes.
    pub effects: Vec<u8>,
    /// The spend id: `keccak256(abi.encode(uint256[] nullifiers, bytes32
    /// keccak256(effects)))`. The same notes can be spent under several ids.
    pub spend_id: [u8; 32],
    /// The words the proof commits to.
    pub words: Vec<Fr>,
    /// The proof's public signals.
    pub binding: CalldataBinding,
}

/// Encodes a spend and derives the binding of its proof, as the pool does.
///
/// Refuses a number of nullifiers other than 2, 5 or 10.
pub fn bind_spend(
    target: &SpendTarget,
    nullifiers: &[Fr],
    effects: &SpendEffects,
) -> Result<BoundSpend, InvalidEffects> {
    let size = SpendSize::new(nullifiers.len()).ok_or(InvalidEffects("number of nullifiers"))?;
    let bytes = effects.to_bytes(size)?;
    let spend_id = spend_id(nullifiers, &bytes);
    let words = effects.words(nullifiers);
    let commitment = calldata_commitment(&words).expect("a spend has 8 to 21 words");
    let x = challenge(target, &spend_id, &commitment);
    let y = calldata_evaluation(&words, &x);
    Ok(BoundSpend {
        effects: bytes,
        spend_id,
        words,
        binding: CalldataBinding { commitment, x, y },
    })
}

fn word(value: u64) -> [u8; 32] {
    let mut out = [0; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

fn spend_id(nullifiers: &[Fr], effects: &[u8]) -> [u8; 32] {
    let mut hash = Keccak256::new()
        .chain_update(word(64))
        .chain_update(Keccak256::digest(effects))
        .chain_update(word(nullifiers.len() as u64));
    for nullifier in nullifiers {
        hash.update(fr_to_be_32(nullifier));
    }
    hash.finalize().into()
}

/// `keccak256(abi.encode(X_DOMAIN, chain id, pool, spend id, commitment)) mod r`.
fn challenge(target: &SpendTarget, spend_id: &[u8; 32], commitment: &Fr) -> Fr {
    let digest = Keccak256::new()
        .chain_update(Keccak256::digest(X_DOMAIN))
        .chain_update(word(target.chain_id))
        .chain_update([0; 12])
        .chain_update(target.pool)
        .chain_update(spend_id)
        .chain_update(fr_to_be_32(commitment))
        .finalize();
    from_be_bytes_mod(&digest)
}

/// The points A, B and C of a proof as the EIP-2537 precompiles read them: A and C in
/// 128 bytes, B in 256, every coordinate 64 bytes big-endian and `c0` before `c1`.
///
/// `proof_json` is the proof JSON of `curvy-prover` or snarkjs. Returns `None` for text
/// that is not a BLS12-381 Groth16 proof with affine points. It does not check that a
/// point is on the curve.
pub fn proof_points(proof_json: &str) -> Option<[u8; PROOF_POINTS_LEN]> {
    let proof: serde_json::Value = serde_json::from_str(proof_json).ok()?;
    let (a, b, c) = (&proof["pi_a"], &proof["pi_b"], &proof["pi_c"]);
    let affine = a[2] == "1" && c[2] == "1" && b[2][0] == "1" && b[2][1] == "0";
    if proof["curve"] != "bls12381" || proof["protocol"] != "groth16" || !affine {
        return None;
    }
    let coordinates = [
        &a[0], &a[1], &b[0][0], &b[0][1], &b[1][0], &b[1][1], &c[0], &c[1],
    ];
    let mut out = [0_u8; PROOF_POINTS_LEN];
    for (field, coordinate) in out.as_chunks_mut::<64>().0.iter_mut().zip(coordinates) {
        let digits = coordinate.as_str()?;
        let value: Fq = digits.parse().ok()?;
        // Parsing reduces a value at or above the modulus.
        if value.to_string() != digits {
            return None;
        }
        field[16..].copy_from_slice(&value.into_bigint().to_bytes_be());
    }
    Some(out)
}

/// How a spend names its notes root to the pool. The proof does not cover the name,
/// so one proof can be sent again under another name of the same root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotesRootName {
    /// The root when the spend lands.
    Current,
    /// The root the pool stored for a ring period, for 6 hours.
    Ring {
        /// `floor(block timestamp / the pool's period)`.
        period: u32,
    },
    /// A root the pool keeps for good.
    Kept {
        /// Its position in the kept list.
        index: u32,
    },
}

impl NotesRootName {
    /// The name with this `kind` byte and index: 0 current, whose index is 0, 1 ring,
    /// 2 kept.
    pub fn new(kind: u32, index: u32) -> Option<Self> {
        match (kind, index) {
            (0, 0) => Some(Self::Current),
            (1, period) => Some(Self::Ring { period }),
            (2, index) => Some(Self::Kept { index }),
            _ => None,
        }
    }

    /// `kind (1) ‖ index (4)`.
    pub fn to_bytes(self) -> [u8; 5] {
        let (kind, index) = match self {
            Self::Current => (0, 0),
            Self::Ring { period } => (1, period),
            Self::Kept { index } => (2, index),
        };
        let [a, b, c, d] = index.to_be_bytes();
        [kind, a, b, c, d]
    }
}

/// The records of an aggregation's four note slots as its proof bytes carry them:
/// each behind its 2-byte length, which is 0 for an empty slot.
///
/// `None` if a record is longer than 65,535 bytes.
pub fn encode_records(records: &[&[u8]; NOTE_SLOTS]) -> Option<Vec<u8>> {
    if records
        .iter()
        .any(|record| record.len() > usize::from(u16::MAX))
    {
        return None;
    }
    let mut out = Vec::with_capacity(records.iter().map(|record| 2 + record.len()).sum());
    for record in records {
        out.extend(u16::try_from(record.len()).ok()?.to_be_bytes());
        out.extend_from_slice(record);
    }
    Some(out)
}
