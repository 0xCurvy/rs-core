//! The effects bytes, words, spend id and challenge of a spend.

use core::fmt;
use core::num::{NonZeroU16, NonZeroU64};

use ark_bls12_381::Fq;
use ark_ff::{BigInteger, PrimeField};
use sha3::{Digest, Keccak256};

use crate::bls12_381::calldata::{CalldataBinding, calldata_commitment, calldata_evaluation};
use crate::bls12_381::field::{Fr, fr_from_be_32_checked, fr_to_be_32};
use crate::mlkem_delivery::{ANNOUNCEMENT_LEN, MAX_AMOUNT, NOTE_SLOTS, SHORT_RECORD_LEN};
use crate::protocol::field::from_be_bytes_mod;

/// The largest protocol fee rate the circuit takes, in parts per thousand. A pool
/// accepts only its own current rate, which its contract caps lower.
pub const MAX_FEE_RATE: u16 = 1000;
/// Length of a proof's three points in the encoding of [`proof_points`].
pub const PROOF_POINTS_LEN: usize = 128 + 256 + 128;

const AGGREGATION: u8 = 1;
const WITHDRAWAL: u8 = 2;
const X_DOMAIN_LABEL: &[u8] = b"curvy.spend.x.v1";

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
    pub chain_id: NonZeroU64,
    /// The pool's address.
    pub pool: [u8; 20],
}

/// What an aggregation does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregationEffects {
    /// The circuit version.
    pub version: NonZeroU16,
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
    /// The circuit version.
    pub version: NonZeroU16,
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

impl InvalidEffects {
    /// The name of the value.
    pub fn what(&self) -> &'static str {
        self.0
    }
}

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
                (effects.fee_rate <= MAX_FEE_RATE, "fee rate"),
                (true, ""),
                (true, ""),
            ],
            Self::Withdrawal(effects) => [
                (
                    (1..=MAX_AMOUNT * size.inputs() as u128).contains(&effects.amount),
                    "amount",
                ),
                (
                    effects.network_fee <= MAX_AMOUNT.min(effects.amount),
                    "network fee",
                ),
                (effects.destination != [0; 20], "destination"),
            ],
        };
        match checks.iter().find(|(holds, _)| !holds) {
            Some((_, what)) => Err(InvalidEffects(what)),
            None => Ok(()),
        }
    }

    /// The effects of a spend of `size` inputs as the pool reads them, every integer
    /// big-endian.
    ///
    /// | Aggregation, 326 bytes | Withdrawal, 108 bytes |
    /// |---|---|
    /// | `0x01` (1) | `0x02` (1) |
    /// | size (1) | size (1) |
    /// | version (2) | version (2) |
    /// | notes root (32) | notes root (32) |
    /// | fee rate (2) | amount (32) |
    /// | fee owner `pkHash` (32) | token id (4) |
    /// | four note ids (128) | destination (20) |
    /// | four delivery words (128) | network fee (12) |
    /// | | payout gas (4) |
    ///
    /// [`SpendEffects::from_bytes`] reads them.
    pub fn to_bytes(&self, size: SpendSize) -> Result<Vec<u8>, InvalidEffects> {
        self.check(size)?;
        let (family, version, notes_root) = match self {
            Self::Aggregation(effects) => (AGGREGATION, effects.version, &effects.notes_root),
            Self::Withdrawal(effects) => (WITHDRAWAL, effects.version, &effects.notes_root),
        };
        let mut out = vec![family, size as u8];
        out.extend(version.get().to_be_bytes());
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

    /// Reads [`SpendEffects::to_bytes`]: the effects and the spend's size. Refuses any
    /// other length and every value that `to_bytes` refuses.
    pub fn from_bytes(bytes: &[u8]) -> Result<(SpendSize, Self), InvalidEffects> {
        let mut rest = bytes;
        let [family, size] = take(&mut rest)?;
        let size = SpendSize::new(usize::from(size)).ok_or(InvalidEffects("size"))?;
        let version = NonZeroU16::new(u16::from_be_bytes(take(&mut rest)?));
        let version = version.ok_or(InvalidEffects("version"))?;
        let notes_root = take_field(&mut rest, "notes root")?;
        let effects = match family {
            AGGREGATION => {
                let fee_rate = u16::from_be_bytes(take(&mut rest)?);
                let fee_pk_hash = take_field(&mut rest, "fee owner")?;
                let mut fields = [Fr::from(0_u8); 2 * NOTE_SLOTS];
                for field in &mut fields {
                    *field = take_field(&mut rest, "note id or delivery word")?;
                }
                let (note_ids, delivery_words) = fields.split_at(NOTE_SLOTS);
                Self::Aggregation(AggregationEffects {
                    version,
                    notes_root,
                    fee_rate,
                    fee_pk_hash,
                    note_ids: note_ids.try_into().expect("four note ids"),
                    delivery_words: delivery_words.try_into().expect("four words"),
                })
            }
            WITHDRAWAL => {
                if take(&mut rest)? != [0; 16] {
                    return Err(InvalidEffects("amount"));
                }
                let amount = u128::from_be_bytes(take(&mut rest)?);
                let token = u32::from_be_bytes(take(&mut rest)?);
                let destination = take(&mut rest)?;
                let mut network_fee = [0; 16];
                network_fee[4..].copy_from_slice(&take::<12>(&mut rest)?);
                Self::Withdrawal(WithdrawalEffects {
                    version,
                    notes_root,
                    amount,
                    token,
                    destination,
                    network_fee: u128::from_be_bytes(network_fee),
                    payout_gas: u32::from_be_bytes(take(&mut rest)?),
                })
            }
            _ => return Err(InvalidEffects("family")),
        };
        if !rest.is_empty() {
            return Err(InvalidEffects("length"));
        }
        effects.check(size)?;
        Ok((size, effects))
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

/// The next `N` bytes of `rest`.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], InvalidEffects> {
    let (value, tail) = rest.split_first_chunk().ok_or(InvalidEffects("length"))?;
    *rest = tail;
    Ok(*value)
}

fn take_field(rest: &mut &[u8], what: &'static str) -> Result<Fr, InvalidEffects> {
    fr_from_be_32_checked(&take::<32>(rest)?).ok_or(InvalidEffects(what))
}

/// The public values of a spend.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
/// The challenge `x` is `keccak256` of five 32-byte words, reduced modulo `r`:
/// `keccak256("curvy.spend.x.v1")`, the chain id, the pool's address padded on the
/// left, the spend id and the commitment.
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

/// `keccak256(abi.encode(keccak256(X_DOMAIN_LABEL), chain id, pool, spend id,
/// commitment)) mod r`.
fn challenge(target: &SpendTarget, spend_id: &[u8; 32], commitment: &Fr) -> Fr {
    let digest = Keccak256::new()
        .chain_update(Keccak256::digest(X_DOMAIN_LABEL))
        .chain_update(word(target.chain_id.get()))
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
/// `proof_json` is the proof JSON of `curvy-prover` or snarkjs, without its public
/// signals. Returns `None` for text that is not a BLS12-381 Groth16 proof with affine
/// points: another curve or protocol, an array of another length, or a coordinate that
/// is not a canonical decimal below the base field modulus. It does not check that a
/// point is on the curve.
pub fn proof_points(proof_json: &str) -> Option<[u8; PROOF_POINTS_LEN]> {
    let proof: serde_json::Value = serde_json::from_str(proof_json).ok()?;
    if proof["curve"] != "bls12381" || proof["protocol"] != "groth16" {
        return None;
    }
    let [ax, ay, az] = elements(&proof["pi_a"])?;
    let [bx, by, bz] = elements(&proof["pi_b"])?;
    let [cx, cy, cz] = elements(&proof["pi_c"])?;
    let ([bx0, bx1], [by0, by1], [bz0, bz1]) = (elements(bx)?, elements(by)?, elements(bz)?);
    if az != "1" || cz != "1" || bz0 != "1" || bz1 != "0" {
        return None;
    }
    let mut out = [0_u8; PROOF_POINTS_LEN];
    let coordinates = [ax, ay, bx0, bx1, by0, by1, cx, cy];
    for (field, coordinate) in out.as_chunks_mut::<64>().0.iter_mut().zip(coordinates) {
        field[16..].copy_from_slice(&coordinate_bytes(coordinate.as_str()?)?);
    }
    Some(out)
}

/// The elements of a JSON array of exactly `N`.
fn elements<const N: usize>(value: &serde_json::Value) -> Option<&[serde_json::Value; N]> {
    value.as_array()?.as_slice().try_into().ok()
}

/// A canonical decimal below the base field modulus, as 48 big-endian bytes.
fn coordinate_bytes(digits: &str) -> Option<Vec<u8>> {
    /// The decimal digits of the modulus.
    const MAX_DIGITS: usize = 116;
    if digits.len() > MAX_DIGITS {
        return None;
    }
    let value: Fq = digits.parse().ok()?;
    // Parsing reduces a value at or above the modulus.
    (value.to_string() == digits).then(|| value.into_bigint().to_bytes_be())
}

/// How a spend names its notes root to the pool. The proof does not cover the name,
/// so one proof can be sent again under another name of the same root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotesRootName {
    /// The root when the spend lands. Any note appended before that makes the spend fail.
    Current,
    /// The root the pool stored in a ring period and accepts for 6 hours. It stays valid
    /// while other notes are appended, which replaces the current root.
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

/// The records of the four note slots, from the bytes [`encode_records`] made: the rest
/// of an aggregation's proof bytes after the points, the commitment and the root's
/// name. An empty slot gives an empty record.
///
/// `None` for any other bytes, and for a record that is neither empty, a short record
/// nor an announcement.
pub fn decode_records(bytes: &[u8]) -> Option<[&[u8]; NOTE_SLOTS]> {
    let mut rest = bytes;
    let mut records = [&bytes[..0]; NOTE_SLOTS];
    for record in &mut records {
        let (length, tail) = rest.split_first_chunk()?;
        let length = usize::from(u16::from_be_bytes(*length));
        if ![0, SHORT_RECORD_LEN, ANNOUNCEMENT_LEN].contains(&length) {
            return None;
        }
        (*record, rest) = tail.split_at_checked(length)?;
    }
    rest.is_empty().then_some(records)
}
