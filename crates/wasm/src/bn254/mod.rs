//! The BN254 exports (feature `bn254`), all deprecated.
//!
//! Scalars are decimal strings, reduced modulo the field; raw 256-bit inputs are
//! not. Bulk Merkle values are packed canonical 32-byte fields.
#![allow(deprecated)]

use curvy_core::babyjubjub::{BabyJubPoint, BabyJubScalar};
use curvy_core::cipher::{decrypt_amount_token_be_32, encrypt_amount_token_be_32};
use curvy_core::eddsa::{
    ScalarSignature, ScalarSigningKey, ephemeral_pub_key_bytes, pub_from_private_key_hex, sign_hex,
    verify_scalar_compat,
};
use curvy_core::encoding::{try_dec_to_le_32, try_dec_to_u256};
use curvy_core::field::{Bn254Fr, Fr, fr_to_be_32, fr_to_be_32_packed, fr_to_dec, try_fr_from_dec};
use curvy_core::hash_utils::sha256_bigint as core_sha256_bigint;
use curvy_core::imt::{
    CompletedShard, FrontierAppend, InclusionProof, IndexedMerkleTree, NOTES_SHARD_HEIGHT,
    NOTES_SHARD_SIZE, NOTES_TREE_DEPTH, NOTES_TREE_VERSION, NotesFrontier as CoreNotesFrontier,
    OrderedMerkleTree, OwnedNoteWitness, ShardedNotesTree as CoreShardedNotesTree, TreeError,
    verify_proof_at_depth,
};
use curvy_core::note;
use curvy_core::poseidon::poseidon as core_poseidon;
use curvy_core::stealth;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

mod bound;
mod signers;

pub use bound::{WasmBoundPendingCommitment, WasmCalldataBinding, bind_calldata};
pub use signers::{ScalarSigner, SeedSigner};

use crate::common::{decode_field, decode_fields, erasing_pool_stacks, erasing_stack, input_bytes};

fn field_input(s: &str) -> Result<Fr, JsError> {
    if s.len() > 4096 {
        return Err(JsError::new("field decimal exceeds 4096 characters"));
    }
    try_fr_from_dec(s).map_err(|e| JsError::new(&e.to_string()))
}
fn raw_input(s: &str) -> Result<num_bigint::BigUint, JsError> {
    try_dec_to_u256(s).map_err(JsError::new)
}

/// A raw 256-bit decimal as big-endian bytes.
fn raw_be_32(s: &str) -> Result<Zeroizing<[u8; 32]>, JsError> {
    let mut bytes = try_dec_to_le_32(s).map_err(|error| JsError::new(&error.to_string()))?;
    bytes.reverse();
    Ok(bytes)
}

/// Poseidon hash of `1..=16` decimal field elements.
///
/// @deprecated BN254 is removed in a future release; use `bls12381Poseidon`
#[deprecated(note = "BN254 is removed in a future release; use `bls12381Poseidon`")]
#[wasm_bindgen]
pub fn poseidon(inputs: Vec<String>) -> Result<String, JsError> {
    erasing_stack(|| {
        let inputs = Zeroizing::new(inputs);
        if !(1..=16).contains(&inputs.len()) {
            return Err(JsError::new("Poseidon requires 1..=16 inputs"));
        }
        let fes = Zeroizing::new(
            inputs
                .iter()
                .map(|s| field_input(s))
                .collect::<Result<Vec<_>, _>>()?,
        );
        Ok(fr_to_dec(&core_poseidon(&fes)))
    })
}

/// `ownerHash = Poseidon([pub.x, pub.y, sharedSecret])`.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = ownerHash)]
pub fn owner_hash(pub_x: String, pub_y: String, shared_secret: String) -> Result<String, JsError> {
    erasing_stack(|| {
        let pub_x = Zeroizing::new(pub_x);
        let pub_y = Zeroizing::new(pub_y);
        let shared_secret = Zeroizing::new(shared_secret);
        Ok(fr_to_dec(&note::owner_hash(
            (field_input(&pub_x)?, field_input(&pub_y)?),
            field_input(&shared_secret)?,
        )))
    })
}

/// `id = Poseidon([ownerHash, amount, token])`.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = noteId)]
pub fn note_id(owner_hash: String, amount: String, token: String) -> Result<String, JsError> {
    let owner_hash = Zeroizing::new(owner_hash);
    let amount = Zeroizing::new(amount);
    let token = Zeroizing::new(token);
    Ok(fr_to_dec(&note::note_id(
        field_input(&owner_hash)?,
        field_input(&amount)?,
        field_input(&token)?,
    )))
}

/// `nullifier = Poseidon([sharedSecret, pub.x, pub.y])`.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen]
pub fn nullifier(shared_secret: String, pub_x: String, pub_y: String) -> Result<String, JsError> {
    erasing_stack(|| {
        let shared_secret = Zeroizing::new(shared_secret);
        let pub_x = Zeroizing::new(pub_x);
        let pub_y = Zeroizing::new(pub_y);
        Ok(fr_to_dec(&note::nullifier(
            field_input(&shared_secret)?,
            (field_input(&pub_x)?, field_input(&pub_y)?),
        )))
    })
}

/// Returns a BabyJubJub public key or throws for malformed private-key hex.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = pubFromPrivateKey)]
pub fn pub_from_private_key(private_key_hex: String) -> Result<Vec<String>, JsError> {
    erasing_stack(|| {
        let private_key_hex = Zeroizing::new(private_key_hex);
        let (x, y) = pub_from_private_key_hex(&private_key_hex)
            .map_err(|e| JsError::new(&format!("invalid EdDSA private key: {e}")))?;
        Ok(vec![fr_to_dec(&x), fr_to_dec(&y)])
    })
}

/// Ephemeral public key `R = scalar · Base8` as `[x, y]` (`ephemeralPubKey`).
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = ephemeralPubKey)]
pub fn ephemeral_pub_key_wasm(scalar: String) -> Result<Vec<String>, JsError> {
    erasing_stack(|| {
        let scalar = Zeroizing::new(scalar);
        let bytes = try_dec_to_le_32(&scalar).map_err(|error| JsError::new(&error.to_string()))?;
        let (x, y) = ephemeral_pub_key_bytes(&bytes);
        Ok(vec![fr_to_dec(&x), fr_to_dec(&y)])
    })
}

/// Returns an EdDSA-Poseidon signature or throws for malformed private-key hex.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen]
pub fn sign(message: String, private_key_hex: String) -> Result<Vec<String>, JsError> {
    erasing_stack(|| {
        let message = Zeroizing::new(message);
        let private_key_hex = Zeroizing::new(private_key_hex);
        let sig = sign_hex(&raw_input(&message)?, &private_key_hex)
            .map_err(|e| JsError::new(&format!("invalid EdDSA private key: {e}")))?;
        Ok(vec![
            fr_to_dec(&sig.r8.0),
            fr_to_dec(&sig.r8.1),
            sig.s.to_string(),
        ])
    })
}

/// BabyJubJub public key `[x, y] = scalar * Base8` from a canonical subgroup
/// scalar. This path performs no seed hashing, pruning, or clamping.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = pubFromScalar)]
pub fn pub_from_scalar(scalar: String) -> Result<Vec<String>, JsError> {
    erasing_stack(|| {
        let scalar = Zeroizing::new(scalar);
        let key =
            ScalarSigningKey::from_decimal(&scalar).map_err(|e| JsError::new(&e.to_string()))?;
        let public = key.verifying_key();
        Ok(vec![fr_to_dec(&public.x()), fr_to_dec(&public.y())])
    })
}

/// Curvy-compatible direct-scalar signature `[R8.x, R8.y, S]` from a canonical
/// BabyJubjub subgroup scalar and canonical BN254 field message.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = signWithScalar)]
pub fn sign_with_scalar(message: String, scalar: String) -> Result<Vec<String>, JsError> {
    erasing_stack(|| {
        let message = Zeroizing::new(message);
        let scalar = Zeroizing::new(scalar);
        let message = Bn254Fr::try_from_dec(&message).map_err(|e| JsError::new(&e.to_string()))?;
        let key =
            ScalarSigningKey::from_decimal(&scalar).map_err(|e| JsError::new(&e.to_string()))?;
        let signature = key
            .sign_curvy_v1(message)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(vec![
            fr_to_dec(&signature.r8.x()),
            fr_to_dec(&signature.r8.y()),
            signature.s.to_dec(),
        ])
    })
}

/// Verify a scalar-native Curvy signature. Malformed or non-canonical boundary
/// values throw; a well-formed but invalid signature returns `false`.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = verifyScalarSignature)]
pub fn verify_scalar_signature(
    message: String,
    public_x: String,
    public_y: String,
    r8_x: String,
    r8_y: String,
    s: String,
) -> Result<bool, JsError> {
    let message = Zeroizing::new(message);
    let public_x = Zeroizing::new(public_x);
    let public_y = Zeroizing::new(public_y);
    let r8_x = Zeroizing::new(r8_x);
    let r8_y = Zeroizing::new(r8_y);
    let s = Zeroizing::new(s);
    let message = Bn254Fr::try_from_dec(&message).map_err(|e| JsError::new(&e.to_string()))?;
    let public = BabyJubPoint::try_from_dec(&public_x, &public_y)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let r8 = BabyJubPoint::try_from_dec(&r8_x, &r8_y).map_err(|e| JsError::new(&e.to_string()))?;
    let s = BabyJubScalar::try_from_dec(&s).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(verify_scalar_compat(
        message,
        &public,
        &ScalarSignature { r8, s },
    ))
}

/// Encrypt `(amount, token)` -> `[encryptedAmount, encryptedToken]`.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = encryptAmountToken)]
pub fn encrypt_amount_token_wasm(
    amount: String,
    token: String,
    shared_secret: String,
    ephemeral_key_x: String,
    ephemeral_key_y: String,
) -> Result<Vec<String>, JsError> {
    erasing_stack(|| {
        let amount = Zeroizing::new(amount);
        let token = Zeroizing::new(token);
        let shared_secret = Zeroizing::new(shared_secret);
        let ephemeral_key_x = Zeroizing::new(ephemeral_key_x);
        let ephemeral_key_y = Zeroizing::new(ephemeral_key_y);
        let ss = raw_be_32(&shared_secret)?;
        let ex = raw_be_32(&ephemeral_key_x)?;
        let ey = raw_be_32(&ephemeral_key_y)?;
        let out = encrypt_amount_token_be_32(
            field_input(&amount)?,
            field_input(&token)?,
            &ss,
            (&ex, &ey),
        );
        Ok(vec![
            fr_to_dec(&out.encrypted_amount),
            fr_to_dec(&out.encrypted_token),
        ])
    })
}

/// Decrypt `(encryptedAmount, encryptedToken)` -> `[amount, token]`.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = decryptAmountToken)]
pub fn decrypt_amount_token_wasm(
    encrypted_amount: String,
    encrypted_token: String,
    shared_secret: String,
    ephemeral_key_x: String,
    ephemeral_key_y: String,
) -> Result<Vec<String>, JsError> {
    erasing_stack(|| {
        let encrypted_amount = Zeroizing::new(encrypted_amount);
        let encrypted_token = Zeroizing::new(encrypted_token);
        let shared_secret = Zeroizing::new(shared_secret);
        let ephemeral_key_x = Zeroizing::new(ephemeral_key_x);
        let ephemeral_key_y = Zeroizing::new(ephemeral_key_y);
        let ss = raw_be_32(&shared_secret)?;
        let ex = raw_be_32(&ephemeral_key_x)?;
        let ey = raw_be_32(&ephemeral_key_y)?;
        let (amount, token) = decrypt_amount_token_be_32(
            field_input(&encrypted_amount)?,
            field_input(&encrypted_token)?,
            &ss,
            (&ex, &ey),
        );
        Ok(vec![fr_to_dec(&amount), fr_to_dec(&token)])
    })
}

/// `sha256BigInt`: raw 256-bit decimal inputs -> decimal digest (no field reduction).
#[wasm_bindgen(js_name = sha256BigInt)]
pub fn sha256_bigint(inputs: Vec<String>) -> Result<String, JsError> {
    let ints = inputs
        .iter()
        .map(|s| raw_input(s))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(core_sha256_bigint(&ints).to_string())
}

// Stateful notes trees

/// Generic incremental Merkle tree with a reverse leaf index.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = MerkleTree)]
pub struct WasmMerkleTree {
    inner: IndexedMerkleTree,
}

#[wasm_bindgen(js_class = MerkleTree)]
impl WasmMerkleTree {
    #[wasm_bindgen(constructor)]
    pub fn new(depth: u32) -> Result<WasmMerkleTree, JsError> {
        Ok(Self {
            inner: IndexedMerkleTree::new(depth as usize).map_err(js_tree_error)?,
        })
    }

    #[wasm_bindgen(js_name = fromLeaves)]
    pub fn from_leaves(
        depth: u32,
        packed_leaves: &js_sys::Uint8Array,
    ) -> Result<WasmMerkleTree, JsError> {
        Ok(Self {
            inner: IndexedMerkleTree::from_leaves(
                depth as usize,
                &decode_fields(packed_leaves, "leaves")?,
            )
            .map_err(js_tree_error)?,
        })
    }

    pub fn insert(&mut self, leaf: &js_sys::Uint8Array) -> Result<u32, JsError> {
        let index = self
            .inner
            .insert(decode_field(leaf, "leaf")?)
            .map_err(js_tree_error)?;
        Ok(index as u32)
    }

    #[wasm_bindgen(js_name = insertMany)]
    pub fn insert_many(&mut self, packed_leaves: &js_sys::Uint8Array) -> Result<(), JsError> {
        self.inner
            .insert_many(&decode_fields(packed_leaves, "leaves")?)
            .map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = getIndex)]
    pub fn get_index(&self, leaf: &js_sys::Uint8Array) -> Result<Option<u32>, JsError> {
        Ok(self
            .inner
            .get_index(decode_field(leaf, "leaf")?)
            .map(|index| index as u32))
    }

    pub fn proof(&self, leaf: &js_sys::Uint8Array) -> Result<WasmInclusionProof, JsError> {
        Ok(WasmInclusionProof(
            self.inner
                .create_proof(decode_field(leaf, "leaf")?)
                .map_err(js_tree_error)?,
        ))
    }

    #[wasm_bindgen(js_name = proofAt)]
    pub fn proof_at(&self, index: u32) -> Result<WasmInclusionProof, JsError> {
        Ok(WasmInclusionProof(
            self.inner
                .create_proof_at(index as usize)
                .map_err(js_tree_error)?,
        ))
    }

    pub fn truncate(&mut self, leaf_count: u32) -> Result<(), JsError> {
        self.inner
            .truncate(leaf_count as usize)
            .map_err(js_tree_error)
    }

    pub fn root(&self) -> Vec<u8> {
        fr_to_be_32(&self.inner.root()).to_vec()
    }

    pub fn leaves(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.inner.leaves())
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }
}

/// Position-addressed tree for public vectors whose values may repeat.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = OrderedMerkleTree)]
pub struct WasmOrderedMerkleTree {
    inner: OrderedMerkleTree,
}

#[wasm_bindgen(js_class = OrderedMerkleTree)]
impl WasmOrderedMerkleTree {
    #[wasm_bindgen(constructor)]
    pub fn new(depth: u32) -> Result<WasmOrderedMerkleTree, JsError> {
        Ok(Self {
            inner: OrderedMerkleTree::new(depth as usize).map_err(js_tree_error)?,
        })
    }

    #[wasm_bindgen(js_name = fromLeaves)]
    pub fn from_leaves(
        depth: u32,
        packed_leaves: &js_sys::Uint8Array,
    ) -> Result<WasmOrderedMerkleTree, JsError> {
        Ok(Self {
            inner: OrderedMerkleTree::from_leaves(
                depth as usize,
                &decode_fields(packed_leaves, "leaves")?,
            )
            .map_err(js_tree_error)?,
        })
    }

    pub fn insert(&mut self, leaf: &js_sys::Uint8Array) -> Result<u32, JsError> {
        let index = self
            .inner
            .insert(decode_field(leaf, "leaf")?)
            .map_err(js_tree_error)?;
        Ok(index as u32)
    }

    #[wasm_bindgen(js_name = insertMany)]
    pub fn insert_many(&mut self, packed_leaves: &js_sys::Uint8Array) -> Result<(), JsError> {
        self.inner
            .insert_many(&decode_fields(packed_leaves, "leaves")?)
            .map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = proofAt)]
    pub fn proof_at(&self, index: u32) -> Result<WasmInclusionProof, JsError> {
        Ok(WasmInclusionProof(
            self.inner
                .create_proof_at(index as usize)
                .map_err(js_tree_error)?,
        ))
    }

    pub fn root(&self) -> Vec<u8> {
        fr_to_be_32(&self.inner.root()).to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }
}

/// Verify a packed conventional inclusion proof against a tree of the
/// expected `depth` without reimplementing Poseidon/path ordering in JavaScript.
///
/// Returns `true` only when `packedSiblings` holds exactly `depth` fields and
/// the path from `leaf` at `index` reaches `root`. A proof for another depth,
/// including a truncated proof whose `leaf` is an internal node, returns
/// `false`. Throws for malformed field encodings.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = verifyMerkleProof)]
pub fn verify_merkle_proof(
    depth: u32,
    leaf: &js_sys::Uint8Array,
    index: u32,
    packed_siblings: &js_sys::Uint8Array,
    root: &js_sys::Uint8Array,
) -> Result<bool, JsError> {
    let proof = InclusionProof {
        leaf: decode_field(leaf, "leaf")?,
        index: index as usize,
        siblings: decode_fields(packed_siblings, "siblings")?,
        root: decode_field(root, "root")?,
    };
    Ok(verify_proof_at_depth(&proof, depth as usize))
}

/// Constant-space append frontier. It retains no
/// leaves or witnesses and emits a shard descriptor only at an exact boundary.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = NotesFrontier)]
pub struct WasmNotesFrontier {
    inner: CoreNotesFrontier,
}

#[wasm_bindgen(js_class = NotesFrontier)]
impl WasmNotesFrontier {
    #[wasm_bindgen(constructor)]
    pub fn new(depth: u32, shard_height: u32) -> Result<WasmNotesFrontier, JsError> {
        Ok(Self {
            inner: CoreNotesFrontier::new(depth as usize, shard_height as usize)
                .map_err(js_tree_error)?,
        })
    }

    /// An empty frontier with the production notes-tree geometry, so callers
    /// stop restating `depth = 30` / `shardHeight = 14` on the JS side.
    #[wasm_bindgen(js_name = production)]
    pub fn production() -> WasmNotesFrontier {
        Self {
            inner: CoreNotesFrontier::production(),
        }
    }

    #[wasm_bindgen(js_name = restore)]
    pub fn restore(snapshot: &js_sys::Uint8Array) -> Result<WasmNotesFrontier, JsError> {
        Ok(Self {
            inner: CoreNotesFrontier::from_snapshot_bytes(&input_bytes(snapshot, "snapshot")?)
                .map_err(js_tree_error)?,
        })
    }

    pub fn append(&mut self, leaf: &js_sys::Uint8Array) -> Result<WasmFrontierAppend, JsError> {
        Ok(WasmFrontierAppend(
            self.inner
                .append(decode_field(leaf, "leaf")?)
                .map_err(js_tree_error)?,
        ))
    }

    #[wasm_bindgen(js_name = appendMany)]
    pub fn append_many(
        &mut self,
        packed_leaves: &js_sys::Uint8Array,
    ) -> Result<Vec<WasmCompletedShard>, JsError> {
        Ok(self
            .inner
            .append_many(&decode_fields(packed_leaves, "leaves")?)
            .map_err(js_tree_error)?
            .into_iter()
            .map(WasmCompletedShard)
            .collect())
    }

    pub fn root(&self) -> Vec<u8> {
        fr_to_be_32(&self.inner.root()).to_vec()
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.inner.encode_snapshot()
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = shardHeight)]
    pub fn shard_height(&self) -> u32 {
        self.inner.shard_height() as u32
    }

    #[wasm_bindgen(getter, js_name = shardSize)]
    pub fn shard_size(&self) -> u32 {
        self.inner.shard_size() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }

    #[wasm_bindgen(getter, js_name = shardCount)]
    pub fn shard_count(&self) -> u32 {
        self.inner.shard_count() as u32
    }
}

/// Protocol notes-tree parameters, exported so JavaScript consumers read them
/// from the core rather than hardcoding a second copy.
#[wasm_bindgen(js_name = notesTreeDepth)]
pub fn notes_tree_depth() -> u32 {
    NOTES_TREE_DEPTH as u32
}

#[wasm_bindgen(js_name = notesShardHeight)]
pub fn notes_shard_height() -> u32 {
    NOTES_SHARD_HEIGHT as u32
}

#[wasm_bindgen(js_name = notesShardSize)]
pub fn notes_shard_size() -> u32 {
    NOTES_SHARD_SIZE as u32
}

#[wasm_bindgen(js_name = notesTreeVersion)]
pub fn notes_tree_version() -> u32 {
    NOTES_TREE_VERSION
}

/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = NotesFrontierAppend)]
pub struct WasmFrontierAppend(FrontierAppend);

#[wasm_bindgen(js_class = NotesFrontierAppend)]
impl WasmFrontierAppend {
    #[wasm_bindgen(getter, js_name = leafIndex)]
    pub fn leaf_index(&self) -> u32 {
        self.0.leaf_index as u32
    }

    #[wasm_bindgen(getter, js_name = hasCompletedShard)]
    pub fn has_completed_shard(&self) -> bool {
        self.0.completed_shard.is_some()
    }

    #[wasm_bindgen(getter, js_name = completedShardIndex)]
    pub fn completed_shard_index(&self) -> Option<u32> {
        self.0
            .completed_shard
            .as_ref()
            .map(|shard| shard.shard_index as u32)
    }

    #[wasm_bindgen(getter, js_name = completedShardRoot)]
    pub fn completed_shard_root(&self) -> Vec<u8> {
        self.0
            .completed_shard
            .as_ref()
            .map(|shard| fr_to_be_32(&shard.root).to_vec())
            .unwrap_or_default()
    }
}

/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = NotesFrontierCompletedShard)]
pub struct WasmCompletedShard(CompletedShard);

#[wasm_bindgen(js_class = NotesFrontierCompletedShard)]
impl WasmCompletedShard {
    #[wasm_bindgen(getter, js_name = shardIndex)]
    pub fn shard_index(&self) -> u32 {
        self.0.shard_index as u32
    }

    #[wasm_bindgen(getter)]
    pub fn root(&self) -> Vec<u8> {
        fr_to_be_32(&self.0.root).to_vec()
    }
}

/// Rust-owned sharded notes tree. Field elements cross this bulk boundary as
/// canonical packed 32-byte big-endian values, avoiding one JS↔wasm call and one
/// decimal-string allocation per Poseidon node.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = ShardedNotesTree)]
pub struct WasmShardedNotesTree {
    inner: CoreShardedNotesTree,
}

#[wasm_bindgen(js_class = ShardedNotesTree)]
impl WasmShardedNotesTree {
    #[wasm_bindgen(constructor)]
    pub fn new(depth: u32, shard_height: u32) -> Result<WasmShardedNotesTree, JsError> {
        Ok(Self {
            inner: CoreShardedNotesTree::new(depth as usize, shard_height as usize)
                .map_err(js_tree_error)?,
        })
    }

    /// Restore a versioned snapshot previously returned by [`Self::snapshot`].
    #[wasm_bindgen(js_name = restore)]
    pub fn restore(snapshot: &js_sys::Uint8Array) -> Result<WasmShardedNotesTree, JsError> {
        Ok(Self {
            inner: CoreShardedNotesTree::from_snapshot_bytes(&input_bytes(snapshot, "snapshot")?)
                .map_err(js_tree_error)?,
        })
    }

    /// Restore public tree state from storage tables before account-scoped
    /// witnesses are marked/adopted.
    #[wasm_bindgen(js_name = restoreParts)]
    pub fn restore_parts(
        depth: u32,
        shard_height: u32,
        packed_completed_roots: &js_sys::Uint8Array,
        packed_live_leaves: &js_sys::Uint8Array,
    ) -> Result<WasmShardedNotesTree, JsError> {
        Ok(Self {
            inner: CoreShardedNotesTree::from_parts(
                depth as usize,
                shard_height as usize,
                decode_fields(packed_completed_roots, "completed shard roots")?,
                decode_fields(packed_live_leaves, "live leaves")?,
            )
            .map_err(js_tree_error)?,
        })
    }

    /// Append one canonical 32-byte note commitment.
    pub fn append(&mut self, note_id: &js_sys::Uint8Array) -> Result<(), JsError> {
        self.inner
            .append(decode_field(note_id, "note id")?)
            .map_err(js_tree_error)
    }

    /// Append `N` concatenated 32-byte note commitments in one wasm call.
    #[wasm_bindgen(js_name = appendMany)]
    pub fn append_many(&mut self, packed_note_ids: &js_sys::Uint8Array) -> Result<(), JsError> {
        let note_ids = decode_fields(packed_note_ids, "note ids")?;
        self.inner.append_many(&note_ids).map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = markOwned)]
    pub fn mark_owned(
        &mut self,
        note_id: &js_sys::Uint8Array,
        leaf_index: u32,
    ) -> Result<(), JsError> {
        self.inner
            .mark_owned(decode_field(note_id, "note id")?, leaf_index as usize)
            .map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = unmarkOwned)]
    pub fn unmark_owned(&mut self, note_id: &js_sys::Uint8Array) -> Result<bool, JsError> {
        Ok(self.inner.unmark_owned(decode_field(note_id, "note id")?))
    }

    #[wasm_bindgen(js_name = adoptFrozenWitness)]
    pub fn adopt_frozen_witness(
        &mut self,
        note_id: &js_sys::Uint8Array,
        leaf_index: u32,
        packed_siblings: &js_sys::Uint8Array,
    ) -> Result<(), JsError> {
        self.inner
            .adopt_frozen_witness(
                decode_field(note_id, "note id")?,
                leaf_index as usize,
                decode_fields(packed_siblings, "within-shard siblings")?,
            )
            .map_err(js_tree_error)
    }

    pub fn witness(&self, note_id: &js_sys::Uint8Array) -> Result<WasmInclusionProof, JsError> {
        Ok(WasmInclusionProof(
            self.inner
                .witness(decode_field(note_id, "note id")?)
                .map_err(js_tree_error)?,
        ))
    }

    /// Rewind only within the current live shard. Restore an earlier persisted
    /// snapshot when a rollback crosses a completed-shard boundary.
    #[wasm_bindgen(js_name = rewindLiveTo)]
    pub fn rewind_live_to(&mut self, leaf_count: u32) -> Result<Vec<u8>, JsError> {
        let removed = self
            .inner
            .rewind_live_to(leaf_count as usize)
            .map_err(js_tree_error)?;
        Ok(fr_to_be_32_packed(&removed))
    }

    pub fn root(&self) -> Vec<u8> {
        fr_to_be_32(&self.inner.root()).to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = shardHeight)]
    pub fn shard_height(&self) -> u32 {
        self.inner.shard_height() as u32
    }

    #[wasm_bindgen(getter, js_name = shardSize)]
    pub fn shard_size(&self) -> u32 {
        self.inner.shard_size() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }

    #[wasm_bindgen(getter, js_name = completedShardCount)]
    pub fn completed_shard_count(&self) -> u32 {
        self.inner.completed_shard_count() as u32
    }

    #[wasm_bindgen(getter, js_name = ownedNoteCount)]
    pub fn owned_note_count(&self) -> u32 {
        self.inner.owned_note_count() as u32
    }

    #[wasm_bindgen(js_name = completedShardRoots)]
    pub fn completed_shard_roots(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.inner.completed_roots())
    }

    #[wasm_bindgen(js_name = completedShardRoot)]
    pub fn completed_shard_root(&self, shard_index: u32) -> Result<Vec<u8>, JsError> {
        Ok(fr_to_be_32(
            &self
                .inner
                .completed_shard_root(shard_index as usize)
                .map_err(js_tree_error)?,
        )
        .to_vec())
    }

    #[wasm_bindgen(js_name = liveLeaves)]
    pub fn live_leaves(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.inner.live_leaves())
    }

    #[wasm_bindgen(js_name = drainDirtyOwnedNotes)]
    pub fn drain_dirty_owned_notes(&mut self) -> Vec<WasmOwnedNoteWitness> {
        self.inner
            .drain_dirty_owned_notes()
            .into_iter()
            .map(WasmOwnedNoteWitness)
            .collect()
    }

    #[wasm_bindgen(js_name = ownedNotes)]
    pub fn owned_notes(&self) -> Vec<WasmOwnedNoteWitness> {
        self.inner
            .owned_notes()
            .into_iter()
            .map(WasmOwnedNoteWitness)
            .collect()
    }

    /// Deterministic versioned binary state. Storage layers should associate
    /// chain/deployment/block metadata with this opaque tree blob.
    pub fn snapshot(&self) -> Result<Vec<u8>, JsError> {
        self.inner.encode_snapshot().map_err(js_tree_error)
    }
}

/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = ShardedInclusionProof)]
pub struct WasmInclusionProof(InclusionProof);

#[wasm_bindgen(js_class = ShardedInclusionProof)]
impl WasmInclusionProof {
    #[wasm_bindgen(getter)]
    pub fn leaf(&self) -> Vec<u8> {
        fr_to_be_32(&self.0.leaf).to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn index(&self) -> u32 {
        self.0.index as u32
    }

    #[wasm_bindgen(getter)]
    pub fn siblings(&self) -> Vec<u8> {
        fr_to_be_32_packed(&self.0.siblings)
    }

    #[wasm_bindgen(getter)]
    pub fn root(&self) -> Vec<u8> {
        fr_to_be_32(&self.0.root).to_vec()
    }
}

/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = ShardedOwnedNoteWitness)]
pub struct WasmOwnedNoteWitness(OwnedNoteWitness);

#[wasm_bindgen(js_class = ShardedOwnedNoteWitness)]
impl WasmOwnedNoteWitness {
    #[wasm_bindgen(getter, js_name = noteId)]
    pub fn note_id(&self) -> Vec<u8> {
        fr_to_be_32(&self.0.note_id).to_vec()
    }

    #[wasm_bindgen(getter, js_name = leafIndex)]
    pub fn leaf_index(&self) -> u32 {
        self.0.leaf_index as u32
    }

    #[wasm_bindgen(getter)]
    pub fn frozen(&self) -> bool {
        self.0.within_shard_siblings.is_some()
    }

    #[wasm_bindgen(getter, js_name = withinShardSiblings)]
    pub fn within_shard_siblings(&self) -> Vec<u8> {
        self.0
            .within_shard_siblings
            .as_deref()
            .map(fr_to_be_32_packed)
            .unwrap_or_default()
    }
}

fn js_tree_error(error: TreeError) -> JsError {
    JsError::new(&error.to_string())
}

// Stealth API. Points use "x.y"; view tags and private keys use hex.

/// Fresh random meta-keys `[k, v, K, V]` = spend priv, view priv, spend pub, view pub.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(unchecked_return_type = "string[]")]
pub fn new_meta() -> Result<js_sys::Array, JsError> {
    erasing_stack(|| {
        let (k, v, big_k, big_v) = stealth::new_meta()?;
        Ok(string_array(
            &Zeroizing::new(k),
            &Zeroizing::new(v),
            &big_k,
            &big_v,
        ))
    })
}

/// The four strings as a JavaScript array, copied from memory that the caller erases.
fn string_array(a: &str, b: &str, c: &str, d: &str) -> js_sys::Array {
    [a, b, c, d].map(JsValue::from_str).iter().collect()
}

/// Public meta-keys `[k, v, K, V]` for the given private spend (`k`) / view (`v`) keys.
/// Throws on degenerate keys (zero reduction).
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(unchecked_return_type = "string[]")]
pub fn get_meta(k: String, v: String) -> Result<js_sys::Array, JsError> {
    let (k, v) = (Zeroizing::new(k), Zeroizing::new(v));
    erasing_stack(|| {
        let (big_k, big_v) = stealth::get_meta(&k, &v)?;
        Ok(string_array(&k, &v, &big_k, &big_v))
    })
}

/// Announces a payment as `[r, R, viewTag, spendingPubKey]`.
/// Throws for malformed or off-curve recipient keys.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(unchecked_return_type = "string[]")]
pub fn send(big_k: String, big_v: String) -> Result<js_sys::Array, JsError> {
    erasing_stack(|| {
        let big_k = Zeroizing::new(big_k);
        let big_v = Zeroizing::new(big_v);
        let (r, out) = stealth::send(&big_k, &big_v)?;
        let r = Zeroizing::new(r);
        Ok(string_array(
            &r,
            &out.big_r,
            &out.view_tag,
            &out.spending_pub_key,
        ))
    })
}

/// Returns tag-matching announcements in input order.
///
/// Matches are candidates because one-byte view tags admit false positives.
/// Malformed announcements are skipped; invalid caller inputs throw.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen]
pub fn scan(
    k: String,
    v: String,
    rs: Vec<String>,
    view_tags: Vec<String>,
) -> Result<Vec<ScanMatch>, JsError> {
    let k = Zeroizing::new(k);
    let v = Zeroizing::new(v);
    erasing_pool_stacks(|| {
        Ok(stealth::scan(&k, &v, &rs, &view_tags)?
            .into_iter()
            .map(|found| ScanMatch {
                index: found.index,
                spending_pub_key: found.spending_pub_key,
                spending_priv_key: found.spending_priv_key,
            })
            .collect())
    })
}

/// Viewer scan (view key `v` + recipient spend pub `K`, no spend key): the same
/// sparse candidate list, spending PUBLIC keys only.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = viewerScan)]
pub fn viewer_scan(
    v: String,
    big_k: String,
    rs: Vec<String>,
    view_tags: Vec<String>,
) -> Result<Vec<ViewerMatch>, JsError> {
    let v = Zeroizing::new(v);
    erasing_pool_stacks(|| {
        Ok(stealth::viewer_scan(&v, &big_k, &rs, &view_tags)?
            .into_iter()
            .map(|found| ViewerMatch {
                index: found.index,
                spending_pub_key: found.spending_pub_key,
            })
            .collect())
    })
}

/// One scan candidate from `scan`: `index` into the input arrays and the derived keys.
/// Call `free()` to erase the private key.
#[wasm_bindgen]
pub struct ScanMatch {
    index: u32,
    spending_pub_key: String,
    spending_priv_key: Zeroizing<String>,
}

#[wasm_bindgen]
impl ScanMatch {
    #[wasm_bindgen(getter)]
    pub fn index(&self) -> u32 {
        self.index
    }
    #[wasm_bindgen(getter, js_name = spendingPubKey)]
    pub fn spending_pub_key(&self) -> String {
        self.spending_pub_key.clone()
    }
    #[wasm_bindgen(getter, js_name = spendingPrivKey)]
    pub fn spending_priv_key(&self) -> js_sys::JsString {
        js_sys::JsString::from(self.spending_priv_key.as_str())
    }
}

/// One viewer-scan candidate from `viewerScan`: `index` and the derived spending public
/// key.
#[wasm_bindgen]
pub struct ViewerMatch {
    index: u32,
    spending_pub_key: String,
}

#[wasm_bindgen]
impl ViewerMatch {
    #[wasm_bindgen(getter)]
    pub fn index(&self) -> u32 {
        self.index
    }
    #[wasm_bindgen(getter, js_name = spendingPubKey)]
    pub fn spending_pub_key(&self) -> String {
        self.spending_pub_key.clone()
    }
}

/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[wasm_bindgen(js_name = dbg_isValidBN254Point)]
pub fn dbg_is_valid_bn254_point(point: String) -> bool {
    let point = Zeroizing::new(point);
    stealth::is_valid_bn254_point(&point)
}

#[wasm_bindgen(js_name = dbg_isValidSECP256k1Point)]
pub fn dbg_is_valid_secp256k1_point(point: String) -> bool {
    let point = Zeroizing::new(point);
    stealth::is_valid_secp256k1_point(&point)
}
