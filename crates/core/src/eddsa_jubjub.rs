//! EdDSA-Poseidon over Jubjub, published as `crate::bls12_381::eddsa`; that
//! module documents the scheme.

use std::fmt;

use ark_ff::{BigInt, BigInteger, PrimeField};
use blake2::digest::Output;
use blake2::{Blake2b512, Digest};
use crypto_bigint::{U256, U512, const_monty_params, ctutils::CtLt, modular::ConstMontyForm};
use num_bigint::BigUint;
use sha2::{Digest as _, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{DecimalU256Error, HexDecodeError, from_hex_exact_into, try_dec_to_le_32};
use crate::jubjub::{
    BASE_FIELD_MODULUS_DEC, Fq, JubjubError, JubjubPoint, JubjubScalar, JubjubSecretScalar,
    SUBGROUP_ORDER, secret_box,
};
use crate::poseidon_bls12_381::poseidon;

/// Seed length in bytes.
pub const SEED_LEN: usize = 32;

/// Length of [`Signature::to_bytes`] in bytes.
pub const SIGNATURE_BYTES_LEN: usize = 64;

/// Domain tag of the secret-scalar derivation.
pub const SECRET_SCALAR_TAG: &[u8] = b"curvy.eddsa.jubjub.v1.scalar";

/// Domain tag of the nonce-prefix derivation.
pub const NONCE_PREFIX_TAG: &[u8] = b"curvy.eddsa.jubjub.v1.prefix";

/// HMAC-SHA512 label of the [`ScalarSigningKey`] nonce.
pub const SCALAR_NONCE_LABEL: &[u8] = b"CURVY_JUBJUB_SCALAR_NONCE_V1";

const_monty_params!(
    OrderModulus,
    U256,
    "0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7"
);
const_monty_params!(
    WideOrderModulus,
    U512,
    "00000000000000000000000000000000000000000000000000000000000000000e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7"
);
type OrderElement = ConstMontyForm<OrderModulus, { U256::LIMBS }>;
type WideOrderElement = ConstMontyForm<WideOrderModulus, { U512::LIMBS }>;

/// The largest multiple of `l` that is at most `2^512`. A 512-bit digest below
/// it reduces modulo `l` without bias.
const NONCE_LIMIT: U512 = U512::from_be_hex(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb09ab8472ed8977962548053fd9165aae4f310f631c03d9988e655b6a1a88cf",
);

/// Failure to derive a key, parse an input or produce a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EddsaJubjubError {
    /// A scalar, point or encoding that [`crate::jubjub`] refuses, including a
    /// zero secret scalar.
    Jubjub(JubjubError),
    /// Seed material that is not exactly 32 bytes of unprefixed hex.
    InvalidSeedKey(HexDecodeError),
    /// The derived nonce is zero.
    ZeroNonce,
    /// A message that is not an unsigned decimal integer.
    InvalidMessageDecimal,
    /// A message decimal with a leading zero.
    NonCanonicalMessageDecimal,
    /// A message that is not below the BLS12-381 scalar field modulus.
    MessageOutOfRange,
    /// No counter below `2^32` gave an acceptable nonce.
    NonceCounterExhausted,
    /// A stored public key that is not the public key of the seed.
    PublicKeyMismatch,
    /// The signature the signer produced does not verify.
    InternalVerificationFailed,
}

impl fmt::Display for EddsaJubjubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Jubjub(e) => write!(f, "invalid Jubjub value: {e}"),
            Self::InvalidSeedKey(e) => write!(f, "invalid seed-backed signing key: {e}"),
            Self::ZeroNonce => f.write_str("derived nonce is zero"),
            Self::InvalidMessageDecimal => f.write_str("invalid unsigned decimal message"),
            Self::NonCanonicalMessageDecimal => f.write_str("non-canonical decimal message"),
            Self::MessageOutOfRange => f.write_str(
                "message is greater than or equal to the BLS12-381 scalar field modulus",
            ),
            Self::NonceCounterExhausted => f.write_str("deterministic nonce counter exhausted"),
            Self::PublicKeyMismatch => f.write_str("public key does not match the signing seed"),
            Self::InternalVerificationFailed => {
                f.write_str("signature failed internal verification")
            }
        }
    }
}

impl std::error::Error for EddsaJubjubError {}

impl From<JubjubError> for EddsaJubjubError {
    fn from(value: JubjubError) -> Self {
        Self::Jubjub(value)
    }
}

impl From<HexDecodeError> for EddsaJubjubError {
    fn from(value: HexDecodeError) -> Self {
        Self::InvalidSeedKey(value)
    }
}

fn fq_from_le_bytes(bytes: &[u8; 32]) -> Option<Fq> {
    let mut limbs = [0_u64; 4];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    Fq::from_bigint(BigInt::new(limbs))
}

fn fq_to_le_32(value: &Fq) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&value.into_bigint().to_bytes_le());
    bytes
}

/// Parse a canonical message: an unsigned decimal in `[0, r)` with ASCII digits
/// and no leading zero.
pub fn message_from_dec(s: &str) -> Result<Fq, EddsaJubjubError> {
    if s.len() > BASE_FIELD_MODULUS_DEC.len() {
        return Err(EddsaJubjubError::MessageOutOfRange);
    }
    let bytes = try_dec_to_le_32(s).map_err(|error| match error {
        DecimalU256Error::InvalidDecimal => EddsaJubjubError::InvalidMessageDecimal,
        DecimalU256Error::OutOfRange => EddsaJubjubError::MessageOutOfRange,
    })?;
    if s.len() > 1 && s.starts_with('0') {
        return Err(EddsaJubjubError::NonCanonicalMessageDecimal);
    }
    fq_from_le_bytes(&bytes).ok_or(EddsaJubjubError::MessageOutOfRange)
}

/// Parse a message from 32 little-endian bytes, refusing values `≥ r`.
pub fn message_from_le_bytes(bytes: &[u8; 32]) -> Result<Fq, EddsaJubjubError> {
    fq_from_le_bytes(bytes).ok_or(EddsaJubjubError::MessageOutOfRange)
}

/// The canonical decimal of a message.
pub fn message_to_dec(message: &Fq) -> String {
    BigUint::from_bytes_le(&fq_to_le_32(message)).to_str_radix(10)
}

/// `BLAKE2b-512(len(tag) as one byte ‖ tag ‖ data)`, written to `out`.
fn tagged_hash_into(tag: &[u8], data: &[u8], out: &mut [u8; 64]) {
    let tag_len = u8::try_from(tag.len()).expect("domain tags are shorter than 256 bytes");
    blake2b_into(&[&[tag_len], tag, data], out);
}

/// The block length of BLAKE2b, and of its hasher's input buffer.
const BLAKE2B_BLOCK_LEN: usize = 128;

/// `BLAKE2b-512` of the concatenated `parts`, written to `out`.
///
/// The hasher state is overwritten before it is dropped: the reset restores the
/// initial chaining value, and a full block of zeros replaces the input bytes in
/// the block buffer, which holds a full block until more input arrives.
fn blake2b_into(parts: &[&[u8]], out: &mut [u8; 64]) {
    let mut hasher = Blake2b512::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize_into_reset(Output::<Blake2b512>::from_mut_slice(out));
    hasher.update([0_u8; BLAKE2B_BLOCK_LEN]);
    // Keeps the overwrite of a state that is not read again.
    std::hint::black_box(&hasher);
}

/// `LE(bytes) mod l` written to `out` as 32 little-endian bytes, in fixed-width
/// arithmetic.
fn reduce_wide_into(bytes: &[u8; 64], out: &mut [u8; 32]) {
    let n = Zeroizing::new(U512::from_le_slice(bytes));
    let value = Zeroizing::new(WideOrderElement::new(&n));
    let reduced: Zeroizing<[u8; 64]> = Zeroizing::new(value.retrieve().to_le_bytes().into());
    out.copy_from_slice(&reduced[..32]);
}

/// `LE(hash) mod l` as a secret scalar, or `None` when the residue is zero.
fn scalar_from_hash(hash: &[u8; 64]) -> Option<JubjubSecretScalar> {
    let mut reduced = Zeroizing::new([0_u8; 32]);
    reduce_wide_into(hash, &mut reduced);
    JubjubSecretScalar::try_from_le_bytes(&reduced).ok()
}

/// The secret scalar `s` of a seed: `LE(H(SECRET_SCALAR_TAG, seed)) mod l`.
pub fn derive_secret_scalar(seed: &[u8; SEED_LEN]) -> Result<JubjubSecretScalar, EddsaJubjubError> {
    let mut hash = Zeroizing::new([0_u8; 64]);
    tagged_hash_into(SECRET_SCALAR_TAG, seed, &mut hash);
    scalar_from_hash(&hash).ok_or(EddsaJubjubError::Jubjub(JubjubError::ZeroSecretScalar))
}

/// The public key `A = s·G` of a seed. The scalar multiplication runs in
/// constant time; whether the derived secret scalar is zero is observable.
pub fn derive_public_key(seed: &[u8; SEED_LEN]) -> Result<JubjubPoint, EddsaJubjubError> {
    Ok(derive_secret_scalar(seed)?.public_key())
}

/// Signs `message` with the keys derived from `seed`. `public_key` is the
/// seed's public key when the caller holds it.
fn sign_with_seed(
    seed: &[u8; SEED_LEN],
    public_key: Option<&JubjubPoint>,
    message: Fq,
) -> Result<Signature, EddsaJubjubError> {
    let secret = derive_secret_scalar(seed)?;
    let mut prefix = Zeroizing::new([0_u8; 64]);
    tagged_hash_into(NONCE_PREFIX_TAG, seed, &mut prefix);
    let derived;
    let public_key = match public_key {
        Some(public_key) => public_key,
        None => {
            derived = secret.public_key();
            &derived
        }
    };
    sign_seeded(&secret, &prefix, public_key, message)
}

/// `n = LE(BLAKE2b-512(prefix ‖ LE32(M))) mod l`.
fn derive_nonce(prefix: &[u8; 64], message: &Fq) -> Result<JubjubSecretScalar, EddsaJubjubError> {
    let mut hash = Zeroizing::new([0_u8; 64]);
    blake2b_into(&[prefix, &fq_to_le_32(message)], &mut hash);
    scalar_from_hash(&hash).ok_or(EddsaJubjubError::ZeroNonce)
}

/// A reduced non-zero nonce from a 512-bit digest below [`NONCE_LIMIT`].
fn nonce_candidate(bytes: &[u8; 64]) -> Option<JubjubSecretScalar> {
    let n = Zeroizing::new(U512::from_le_slice(bytes));
    if !bool::from(n.ct_lt(&NONCE_LIMIT)) {
        return None;
    }
    scalar_from_hash(bytes)
}

/// The challenge scalar `c = 8·h mod l` with
/// `h = Poseidon(R8.x, R8.y, A.x, A.y, M)`.
fn challenge(r8: &JubjubPoint, public_key: &JubjubPoint, message: Fq) -> JubjubScalar {
    let h = poseidon(&[r8.x(), r8.y(), public_key.x(), public_key.y(), message]);
    let wide = BigUint::from_bytes_le(&fq_to_le_32(&h)) * 8_u8;
    JubjubScalar::try_from_biguint(wide % &*SUBGROUP_ORDER).expect("reduced modulo l")
}

/// `S = (n + c·s) mod l` in fixed-width arithmetic.
fn response(
    nonce: &JubjubSecretScalar,
    challenge: &JubjubScalar,
    secret: &JubjubSecretScalar,
) -> JubjubScalar {
    let nonce_int = Zeroizing::new(U256::from_le_slice(&nonce.as_le_bytes()[..]));
    let secret_int = Zeroizing::new(U256::from_le_slice(&secret.as_le_bytes()[..]));
    let r = Zeroizing::new(OrderElement::new(&nonce_int));
    let s = Zeroizing::new(OrderElement::new(&secret_int));
    let c = OrderElement::new(&U256::from_le_slice(&challenge.to_le_32()));
    let cs = Zeroizing::new(c.mul(&s));
    let result = Zeroizing::new(r.add(&cs));
    let bytes: [u8; 32] = result.retrieve().to_le_bytes().into();
    JubjubScalar::try_from_le_bytes(bytes).expect("the response is reduced modulo l")
}

/// Sign with a given secret scalar, public key and nonce, then verify.
fn sign_with_nonce(
    secret: &JubjubSecretScalar,
    public_key: &JubjubPoint,
    nonce: &JubjubSecretScalar,
    message: Fq,
) -> Result<Signature, EddsaJubjubError> {
    let r8 = nonce.public_key();
    let c = challenge(&r8, public_key, message);
    let s = response(nonce, &c, secret);
    let signature = Signature { r8, s };
    if !verify(message, &signature, public_key) {
        return Err(EddsaJubjubError::InternalVerificationFailed);
    }
    Ok(signature)
}

fn sign_seeded(
    secret: &JubjubSecretScalar,
    prefix: &[u8; 64],
    public_key: &JubjubPoint,
    message: Fq,
) -> Result<Signature, EddsaJubjubError> {
    let nonce = derive_nonce(prefix, &message)?;
    sign_with_nonce(secret, public_key, &nonce, message)
}

/// Sign `message` with the keys derived from `seed`, as described in the
/// [module documentation](crate::bls12_381::eddsa). Deterministic. The result is verified before it
/// is returned.
pub fn sign(seed: &[u8; SEED_LEN], message: Fq) -> Result<Signature, EddsaJubjubError> {
    sign_with_seed(seed, None, message)
}

/// Verify `signature` over `message` for `public_key`: `public_key` and `R8` are
/// non-identity subgroup points and `S·G = R8 + (8·h mod l)·A`. Variable-time.
pub fn verify(message: Fq, signature: &Signature, public_key: &JubjubPoint) -> bool {
    if public_key.is_identity() || signature.r8.is_identity() {
        return false;
    }
    let c = challenge(&signature.r8, public_key, message);
    let left = JubjubPoint::generator().mul(&signature.s);
    let right = signature.r8.add(&public_key.mul(&c));
    left == right
}

/// [`verify`] on raw affine coordinates `(x, y)` of `R8` and the public key.
/// Returns `false` unless both points are on the curve, in the prime-order
/// subgroup and not the identity.
pub fn verify_affine(message: Fq, r8: (Fq, Fq), s: &JubjubScalar, public_key: (Fq, Fq)) -> bool {
    let Ok(public_key) = JubjubPoint::try_from_xy_non_identity(public_key.0, public_key.1) else {
        return false;
    };
    let Ok(r8) = JubjubPoint::try_from_xy_non_identity(r8.0, r8.1) else {
        return false;
    };
    verify(message, &Signature { r8, s: s.clone() }, &public_key)
}

/// Parse a public key from its 32-byte encoding, refusing a non-canonical
/// encoding, a point outside the prime-order subgroup and the identity.
pub fn public_key_from_bytes(bytes: [u8; 32]) -> Result<JubjubPoint, EddsaJubjubError> {
    let point = JubjubPoint::from_bytes(bytes)?;
    if point.is_identity() {
        return Err(JubjubError::IdentityPoint.into());
    }
    Ok(point)
}

/// An EdDSA-Poseidon signature: the point `R8` (a non-identity subgroup point)
/// and the scalar `S` in `[0, l)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    r8: JubjubPoint,
    s: JubjubScalar,
}

impl Signature {
    /// Assemble a signature from checked parts, refusing `R8` equal to the
    /// identity.
    pub fn new(r8: JubjubPoint, s: JubjubScalar) -> Result<Self, EddsaJubjubError> {
        if r8.is_identity() {
            return Err(JubjubError::IdentityPoint.into());
        }
        Ok(Self { r8, s })
    }

    #[inline]
    pub fn r8(&self) -> &JubjubPoint {
        &self.r8
    }

    #[inline]
    pub fn s(&self) -> &JubjubScalar {
        &self.s
    }

    /// The 64-byte form: the encoding of `R8`, then `S` little-endian.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES_LEN] {
        let mut out = [0_u8; SIGNATURE_BYTES_LEN];
        out[..32].copy_from_slice(&self.r8.to_bytes());
        out[32..].copy_from_slice(&self.s.to_le_32());
        out
    }

    /// Parse the 64-byte form, refusing a non-canonical or off-subgroup `R8`,
    /// `R8` equal to the identity and `S ≥ l`.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_BYTES_LEN]) -> Result<Self, EddsaJubjubError> {
        let (r8_bytes, s_bytes) = bytes.split_at(32);
        let r8 = JubjubPoint::from_bytes(r8_bytes.try_into().expect("32 bytes"))?;
        let s = JubjubScalar::try_from_le_bytes(s_bytes.try_into().expect("32 bytes"))?;
        Self::new(r8, s)
    }

    /// `[R8.x, R8.y, S]` as canonical decimals.
    pub fn to_dec(&self) -> [String; 3] {
        let (x, y) = self.r8.to_dec();
        [x, y, self.s.to_dec()]
    }

    /// `[S, R8.x, R8.y]` as canonical decimals.
    pub fn to_witness_dec(&self) -> [String; 3] {
        let [x, y, s] = self.to_dec();
        [s, x, y]
    }

    /// Parse canonical decimals `R8.x`, `R8.y` and `S`, refusing coordinates
    /// that are not below `r`, an `R8` off the curve, outside the subgroup or
    /// equal to the identity, and `S ≥ l`.
    pub fn from_dec(r8_x: &str, r8_y: &str, s: &str) -> Result<Self, EddsaJubjubError> {
        let r8 = JubjubPoint::try_from_dec(r8_x, r8_y)?;
        let s = JubjubScalar::try_from_dec(s)?;
        Self::new(r8, s)
    }
}

/// Source of a Jubjub public key and EdDSA-Poseidon signatures. A caller that
/// signs through one object cannot pair a signature with another key.
pub trait NoteSigner {
    fn public_key(&self) -> JubjubPoint;
    fn sign(&self, message: Fq) -> Result<Signature, EddsaJubjubError>;
}

/// Seed-backed signer: the key and nonce derivation of the [module
/// documentation](crate::bls12_381::eddsa).
///
/// The seed is validated at construction, so a signer holds a non-zero secret
/// scalar. It is cleared on drop.
pub struct SeedNoteSigner {
    seed: Box<[u8; SEED_LEN]>,
    public_key: JubjubPoint,
}

impl SeedNoteSigner {
    /// Import exactly 32 bytes of unprefixed hex.
    pub fn new(seed_hex: &str) -> Result<Self, EddsaJubjubError> {
        let mut seed = Zeroizing::new([0_u8; SEED_LEN]);
        from_hex_exact_into(seed_hex, &mut seed)?;
        Self::from_bytes(&seed)
    }

    /// [`Self::new`] for callers that store the public key next to the seed:
    /// refuses a `public_key` that is not the seed's public key.
    pub fn from_parts(seed_hex: &str, public_key: &JubjubPoint) -> Result<Self, EddsaJubjubError> {
        let signer = Self::new(seed_hex)?;
        if signer.public_key != *public_key {
            return Err(EddsaJubjubError::PublicKeyMismatch);
        }
        Ok(signer)
    }

    /// Import a 32-byte seed. The signer keeps its own copy in a heap
    /// allocation that it clears on drop; the caller's array is not changed, so
    /// the caller clears it.
    pub fn from_bytes(seed: &[u8; SEED_LEN]) -> Result<Self, EddsaJubjubError> {
        let public_key = derive_public_key(seed)?;
        Ok(Self {
            seed: secret_box(seed),
            public_key,
        })
    }

    #[inline]
    pub fn verifying_key(&self) -> &JubjubPoint {
        &self.public_key
    }

    /// Sign `message`; identical to [`sign`] with this signer's seed.
    pub fn sign(&self, message: Fq) -> Result<Signature, EddsaJubjubError> {
        sign_with_seed(&self.seed, Some(&self.public_key), message)
    }
}

impl Drop for SeedNoteSigner {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for SeedNoteSigner {}

impl NoteSigner for SeedNoteSigner {
    fn public_key(&self) -> JubjubPoint {
        self.public_key
    }

    fn sign(&self, message: Fq) -> Result<Signature, EddsaJubjubError> {
        SeedNoteSigner::sign(self, message)
    }
}

/// Scalar-backed signer: an owned canonical secret scalar in `[1, l)` and its
/// public key `s·G`. Seed hashing is never invoked. The nonce is the
/// HMAC-SHA512 construction of the [module documentation](crate::bls12_381::eddsa).
pub struct ScalarSigningKey {
    secret: JubjubSecretScalar,
    public_key: JubjubPoint,
}

impl ScalarSigningKey {
    pub fn from_secret(secret: JubjubSecretScalar) -> Self {
        let public_key = secret.public_key();
        Self { secret, public_key }
    }

    /// Parse a canonical decimal secret scalar in `[1, l)`.
    pub fn from_decimal(value: &str) -> Result<Self, EddsaJubjubError> {
        Ok(Self::from_secret(JubjubSecretScalar::try_from_dec(value)?))
    }

    /// Parse a little-endian secret scalar in `[1, l)`. The key keeps its own
    /// copy; the caller's array is not changed, so the caller clears it.
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Result<Self, EddsaJubjubError> {
        Ok(Self::from_secret(JubjubSecretScalar::try_from_le_bytes(
            bytes,
        )?))
    }

    #[inline]
    pub fn verifying_key(&self) -> &JubjubPoint {
        &self.public_key
    }

    /// Sign `message` with the deterministic nonce of the [module
    /// documentation](crate::bls12_381::eddsa). The result is verified before it is returned.
    pub fn sign(&self, message: Fq) -> Result<Signature, EddsaJubjubError> {
        let nonce = scalar_nonce(&self.secret, &self.public_key, &message)?;
        sign_with_nonce(&self.secret, &self.public_key, &nonce, message)
    }
}

impl ZeroizeOnDrop for ScalarSigningKey {}

impl NoteSigner for ScalarSigningKey {
    fn public_key(&self) -> JubjubPoint {
        self.public_key
    }

    fn sign(&self, message: Fq) -> Result<Signature, EddsaJubjubError> {
        ScalarSigningKey::sign(self, message)
    }
}

/// HMAC block size of SHA-512 in bytes.
const HMAC_BLOCK_BYTES: usize = 128;

/// `HMAC-SHA512(key, parts[0] ‖ parts[1] ‖ …)` of RFC 2104.
///
/// The two padded key blocks `ipad` and `opad` are held in [`Zeroizing`]
/// arrays, the digests are cleared after use, and [`Sha512`] clears its state
/// when dropped. A key longer than the block is hashed first.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut ipad = Zeroizing::new([0x36_u8; HMAC_BLOCK_BYTES]);
    let mut opad = Zeroizing::new([0x5c_u8; HMAC_BLOCK_BYTES]);
    let mut xor_key = |key: &[u8]| {
        for ((inner, outer), byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key) {
            *inner ^= byte;
            *outer ^= byte;
        }
    };
    if key.len() > HMAC_BLOCK_BYTES {
        let mut hashed = Sha512::digest(key);
        xor_key(hashed.as_slice());
        hashed.as_mut_slice().zeroize();
    } else {
        xor_key(key);
    }

    let mut inner = Sha512::new();
    inner.update(&ipad[..]);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(&opad[..]);
    outer.update(inner_digest.as_slice());
    inner_digest.as_mut_slice().zeroize();
    let mut digest = outer.finalize();
    let mut mac = Zeroizing::new([0_u8; 64]);
    mac.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    mac
}

/// The public input of the scalar signer's nonce: `LE32(A.x) ‖ LE32(A.y) ‖ LE32(M)`.
fn scalar_nonce_context(public_key: &JubjubPoint, message: &Fq) -> [u8; 96] {
    let mut context = [0_u8; 96];
    context[..32].copy_from_slice(&fq_to_le_32(&public_key.x()));
    context[32..64].copy_from_slice(&fq_to_le_32(&public_key.y()));
    context[64..].copy_from_slice(&fq_to_le_32(message));
    context
}

/// The digest of nonce candidate `counter`:
/// `HMAC-SHA512(key = LE32(s), SCALAR_NONCE_LABEL ‖ context ‖ BE4(counter))`,
/// with `BE4` the counter as 4 big-endian bytes.
fn scalar_nonce_digest(key: &[u8; 32], context: &[u8; 96], counter: u32) -> Zeroizing<[u8; 64]> {
    hmac_sha512(key, &[SCALAR_NONCE_LABEL, context, &counter.to_be_bytes()])
}

/// The nonce of candidate `counter`, or `None` when its digest is not below
/// [`NONCE_LIMIT`] or reduces to zero.
fn scalar_nonce_candidate(
    key: &[u8; 32],
    context: &[u8; 96],
    counter: u32,
) -> Option<JubjubSecretScalar> {
    nonce_candidate(&scalar_nonce_digest(key, context, counter))
}

fn scalar_nonce(
    secret: &JubjubSecretScalar,
    public_key: &JubjubPoint,
    message: &Fq,
) -> Result<JubjubSecretScalar, EddsaJubjubError> {
    let key = secret.as_le_bytes();
    let context = scalar_nonce_context(public_key, message);
    for counter in 0..=u32::MAX {
        if let Some(nonce) = scalar_nonce_candidate(key, &context, counter) {
            return Ok(nonce);
        }
    }
    Err(EddsaJubjubError::NonceCounterExhausted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_bigint::modular::ConstMontyParams;
    use hmac::{Hmac, KeyInit, Mac};

    fn order() -> BigUint {
        SUBGROUP_ORDER.clone()
    }

    fn wide_bytes(value: &BigUint) -> [u8; 64] {
        let mut out = [0_u8; 64];
        let bytes = value.to_bytes_le();
        out[..bytes.len()].copy_from_slice(&bytes);
        out
    }

    fn to_le_32(value: &BigUint) -> [u8; 32] {
        let mut out = [0_u8; 32];
        let bytes = value.to_bytes_le();
        out[..bytes.len()].copy_from_slice(&bytes);
        out
    }

    fn reduce_wide(bytes: &[u8; 64]) -> [u8; 32] {
        let mut out = [0_u8; 32];
        reduce_wide_into(bytes, &mut out);
        out
    }

    #[test]
    fn constants_match_the_subgroup_order() {
        let l = order();
        assert_eq!(
            U256::from_le_slice(&to_le_32(&l)),
            *OrderModulus::PARAMS.modulus().as_ref()
        );
        assert_eq!(
            U512::from_le_slice(&wide_bytes(&l)),
            *WideOrderModulus::PARAMS.modulus().as_ref()
        );
        let limit = (BigUint::from(1_u8) << 512_u32) / &l * &l;
        assert_eq!(BigUint::from_bytes_le(&NONCE_LIMIT.to_le_bytes()), limit);
        assert!(limit.bits() == 512);
    }

    #[test]
    fn wide_reduction_matches_biguint() {
        let l = order();
        let max: BigUint = (BigUint::from(1_u8) << 512_u32) - 1_u8;
        let mut cases = vec![
            BigUint::from(0_u8),
            BigUint::from(1_u8),
            &l - 1_u8,
            l.clone(),
            &l + 1_u8,
            &l * 2_u8,
            &l * 12345_u32,
            (BigUint::from(1_u8) << 256_u32) - 1_u8,
            BigUint::from(1_u8) << 256_u32,
            max.clone(),
            &max - &l,
        ];
        let limit = (BigUint::from(1_u8) << 512_u32) / &l * &l;
        cases.push(&limit - 1_u8);
        cases.push(limit);
        for i in 0..64_u32 {
            let bytes: Vec<u8> = (0..64_u32)
                .map(|j| (i.wrapping_mul(131) ^ j.wrapping_mul(29) ^ (i * j)) as u8)
                .collect();
            cases.push(BigUint::from_bytes_le(&bytes));
        }
        for value in cases {
            let reduced = reduce_wide(&wide_bytes(&value));
            assert_eq!(BigUint::from_bytes_le(&reduced), &value % &l);
        }
    }

    #[test]
    fn a_hash_reducing_to_zero_gives_no_scalar() {
        let l = order();
        for k in [0_u32, 1, 2, 7, 1 << 20] {
            let value = &l * k;
            assert!(scalar_from_hash(&wide_bytes(&value)).is_none(), "k = {k}");
        }
        let one = scalar_from_hash(&wide_bytes(&(&l + 1_u8))).expect("l + 1 reduces to 1");
        assert_eq!(one.to_le_32(), to_le_32(&BigUint::from(1_u8)));
    }

    #[test]
    fn the_nonce_limit_decides_candidates() {
        let l = order();
        let limit = (BigUint::from(1_u8) << 512_u32) / &l * &l;
        assert!(nonce_candidate(&wide_bytes(&(&limit - 1_u8))).is_some());
        assert!(nonce_candidate(&wide_bytes(&limit)).is_none());
        assert!(nonce_candidate(&[0xff; 64]).is_none());
        assert!(nonce_candidate(&[0; 64]).is_none());
        // `limit - l` is a multiple of `l`: zero residue.
        assert!(nonce_candidate(&wide_bytes(&(&limit - &l))).is_none());
        let candidate = nonce_candidate(&wide_bytes(&(&limit - &l + 5_u8))).unwrap();
        assert_eq!(candidate.to_le_32(), to_le_32(&BigUint::from(5_u8)));
    }

    #[test]
    fn response_matches_biguint() {
        let l = order();
        let cases = [
            (
                BigUint::from(1_u8),
                BigUint::from(0_u8),
                BigUint::from(1_u8),
            ),
            (&l - 1_u8, &l - 1_u8, &l - 1_u8),
            (
                BigUint::from(123_456_789_u64),
                BigUint::from(987_654_321_u64),
                BigUint::from(555_u64),
            ),
            (&l - 2_u8, BigUint::from(1_u8) << 200_u32, &l - 3_u8),
        ];
        for (r, c, s) in cases {
            let nonce = JubjubSecretScalar::try_from_biguint(r.clone()).unwrap();
            let secret = JubjubSecretScalar::try_from_biguint(s.clone()).unwrap();
            let challenge = JubjubScalar::try_from_biguint(c.clone()).unwrap();
            let got = response(&nonce, &challenge, &secret);
            assert_eq!(*got.as_biguint(), (&r + &c * &s) % &l);
        }
    }

    #[test]
    fn challenge_is_eight_times_poseidon_modulo_the_order() {
        let public_key = JubjubPoint::generator();
        let r8 = JubjubPoint::generator().add(&JubjubPoint::generator());
        let message = Fq::from(77_u64);
        let h = poseidon(&[r8.x(), r8.y(), public_key.x(), public_key.y(), message]);
        let expected = (BigUint::from_bytes_le(&fq_to_le_32(&h)) * 8_u8) % order();
        assert_eq!(*challenge(&r8, &public_key, message).as_biguint(), expected);
    }
    fn reference_hmac(key: &[u8], message: &[u8]) -> [u8; 64] {
        let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    fn random_bytes(length: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; length];
        getrandom::getrandom(&mut bytes).expect("system randomness");
        bytes
    }

    #[test]
    fn blake2b_into_is_blake2b_512_of_the_concatenation() {
        let data = (0..=255_u8).cycle().take(400).collect::<Vec<_>>();
        for length in [0, 1, 63, 64, 96, 127, 128, 129, 255, 256, 257, 400] {
            let expected: [u8; 64] = Blake2b512::digest(&data[..length]).into();
            for split in [0, 1, length / 2, length] {
                let (left, right) = data[..length].split_at(split.min(length));
                let mut out = [0xff_u8; 64];
                blake2b_into(&[left, right], &mut out);
                assert_eq!(out, expected, "{length} bytes split at {split}");
            }
        }
    }

    #[test]
    fn hmac_sha512_matches_the_rfc_4231_vectors() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let cases: [(&[u8], &[u8], &str); 3] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                 daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                 9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
            (
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
                 6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ),
        ];
        for (key, message, expected) in cases {
            assert_eq!(hex(&*hmac_sha512(key, &[message])), expected);
        }
    }

    #[test]
    fn hmac_sha512_matches_the_hmac_crate_on_random_input() {
        // Key lengths around the 128-byte block and message lengths around the
        // block and the padding boundary at 112 bytes.
        let key_lengths = [0, 1, 31, 32, 33, 127, 128, 129, 200, 256, 1000];
        let message_lengths = [0, 1, 63, 111, 112, 113, 127, 128, 129, 255, 256, 257, 1000];
        for key_length in key_lengths {
            for message_length in message_lengths {
                let key = random_bytes(key_length);
                let message = random_bytes(message_length);
                let expected = reference_hmac(&key, &message);
                assert_eq!(
                    *hmac_sha512(&key, &[&message]),
                    expected,
                    "key {key:02x?} message {message:02x?}"
                );
                let (head, tail) = message.split_at(message_length / 3);
                assert_eq!(
                    *hmac_sha512(&key, &[head, &[], tail]),
                    expected,
                    "key {key:02x?} message {message:02x?} in parts"
                );
            }
        }
    }

    #[test]
    fn nonce_candidates_follow_the_counter_as_four_big_endian_bytes() {
        let secret = JubjubSecretScalar::try_from_dec("123456789").unwrap();
        let public_key = secret.public_key();
        let message = Fq::from(424_242_u64);
        let key = secret.to_le_32();
        let context = scalar_nonce_context(&public_key, &message);
        let mut digests = Vec::new();
        for counter in [0_u32, 1, 2, 255, 256, 0x0102_0304, u32::MAX] {
            let mut input = Vec::new();
            input.extend_from_slice(SCALAR_NONCE_LABEL);
            input.extend_from_slice(&fq_to_le_32(&public_key.x()));
            input.extend_from_slice(&fq_to_le_32(&public_key.y()));
            input.extend_from_slice(&fq_to_le_32(&message));
            input.extend_from_slice(&[
                (counter >> 24) as u8,
                (counter >> 16) as u8,
                (counter >> 8) as u8,
                counter as u8,
            ]);
            let expected = reference_hmac(&key, &input);

            let digest = scalar_nonce_digest(&key, &context, counter);
            assert_eq!(*digest, expected, "counter {counter}");
            let nonce = scalar_nonce_candidate(&key, &context, counter)
                .expect("a digest below the limit with a non-zero residue");
            assert_eq!(
                BigUint::from_bytes_le(&nonce.to_le_32()),
                BigUint::from_bytes_le(&expected) % order(),
                "counter {counter}"
            );
            digests.push(expected);
        }
        digests.sort();
        digests.dedup();
        assert_eq!(digests.len(), 7, "every counter gives its own digest");
    }

    #[test]
    fn the_scalar_nonce_is_the_first_candidate() {
        let secret = JubjubSecretScalar::try_from_dec("987654321").unwrap();
        let public_key = secret.public_key();
        let message = Fq::from(7_u64);
        let nonce = scalar_nonce(&secret, &public_key, &message).unwrap();
        let candidate = scalar_nonce_candidate(
            &secret.to_le_32(),
            &scalar_nonce_context(&public_key, &message),
            0,
        )
        .unwrap();
        assert_eq!(nonce.to_le_32(), candidate.to_le_32());
    }
}
