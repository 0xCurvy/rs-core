//! The notes trees over any [`ProtocolField`]: parsing of untrusted field
//! elements, the indexed tree, the frontier and the SHA-256 pending-notes
//! commitment. Each curve's `#[napi]` classes wrap [`IndexedTree`] and
//! [`Frontier`] and forward to them. Field elements cross as canonical decimal
//! strings, or packed as 32-byte big-endian values in the `*_packed` calls;
//! nothing is reduced.

use std::{collections::HashSet, fmt};

use curvy_core::{
    hash_utils::sha256_bigint,
    protocol::{
        field::{CanonicalFr, ProtocolField, from_be_32_packed, to_be_32, to_biguint, to_dec},
        tree::{IndexedMerkleTree, NotesFrontier, TreeError},
        witness::MAX_PENDING_BATCH_SIZE,
    },
};
use napi::{Error, Result, Status};
use serde::de::{self, DeserializeSeed, Deserializer, SeqAccess, Visitor};

use crate::{PendingCommitmentInput, native_error};

/// The integer from `min` to `max` that a JavaScript number holds. A `u32`
/// conversion would wrap `2 ** 32 + 4` and truncate `4.9`, both to 4.
fn integer_from_js(value: f64, min: u32, max: u32) -> Option<u32> {
    (value.fract() == 0.0 && (f64::from(min)..=f64::from(max)).contains(&value))
        .then_some(value as u32)
}

/// A JavaScript number is a batch size only as an integer from 1 to
/// `MAX_PENDING_BATCH_SIZE`, padding included.
pub(crate) fn batch_size_from_js(batch_size: f64) -> Result<usize> {
    integer_from_js(batch_size, 1, MAX_PENDING_BATCH_SIZE as u32)
        .map(|size| size as usize)
        .ok_or_else(|| {
            Error::new(
                Status::InvalidArg,
                format!("batchSize must be an integer between 1 and {MAX_PENDING_BATCH_SIZE}"),
            )
        })
}

/// A JavaScript number is a tree depth or shard height only as an integer from
/// 0 to `u32::MAX`. The error names `name` and the value received.
pub(crate) fn u32_from_js(value: f64, name: &str) -> Result<u32> {
    integer_from_js(value, 0, u32::MAX).ok_or_else(|| {
        Error::new(
            Status::InvalidArg,
            format!(
                "{name} must be an integer between 0 and {}; received {}",
                u32::MAX,
                js_number(value)
            ),
        )
    })
}

/// A number as JavaScript prints it: `NaN` and the infinities by name, and an
/// exponent for magnitudes that would otherwise print as dozens of digits.
fn js_number(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value.is_infinite() {
        if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned()
    } else if value != 0.0 && !(1e-6..1e21).contains(&value.abs()) {
        format!("{value:e}")
    } else {
        value.to_string()
    }
}

/// JSON bytes budgeted per decimal field element: 77 digits, two quotes and a
/// comma, with room to spare. Both fields have 77-digit moduli.
pub(crate) const DECIMAL_JSON_BYTES_PER_FIELD: usize = 82;

/// Resource ceiling for one frontier `append` call: 32 MiB of packed leaves.
const MAX_APPEND_LEAVES: usize = 1 << 20;
/// `leafCount` is a `u32`, which holds every count up to a full depth-31 tree.
const MAX_FRONTIER_DEPTH: u32 = 31;

/// A JSON array of at most `max` canonical decimal field elements. A longer
/// array is refused with `too_many(length)` before any value is parsed, and
/// only the first `max` strings are held while it is read. A value that is not
/// a canonical decimal is the caller's mistake, like a malformed array.
pub(crate) fn parse_fields_json_at_most<F: ProtocolField>(
    json: &str,
    label: &str,
    max: usize,
    too_many: impl FnOnce(usize) -> Error,
) -> Result<Vec<F>> {
    fields_from_decimals(&strings_json_at_most(json, label, max, too_many)?, label)
}

/// The strings of a JSON array of at most `max` strings.
fn strings_json_at_most(
    json: &str,
    label: &str,
    max: usize,
    too_many: impl FnOnce(usize) -> Error,
) -> Result<Vec<String>> {
    let strings = decimal_strings_json(json, label, max)?;
    if strings.length > max {
        return Err(too_many(strings.length));
    }
    Ok(strings.kept)
}

/// The first `max` strings of a JSON array and the array's length.
struct DecimalStrings {
    kept: Vec<String>,
    length: usize,
}

fn decimal_strings_json(json: &str, label: &str, max: usize) -> Result<DecimalStrings> {
    let malformed = |_| {
        Error::new(
            Status::InvalidArg,
            format!("expected {label} as a JSON array of decimal strings"),
        )
    };
    let mut deserializer = serde_json::Deserializer::from_str(json);
    let strings = BoundedStrings { max }
        .deserialize(&mut deserializer)
        .map_err(malformed)?;
    deserializer.end().map_err(malformed)?;
    Ok(strings)
}

/// Reads a JSON array of strings into a [`DecimalStrings`]. Strings past the
/// first `max` are checked to be strings and counted, not kept.
struct BoundedStrings {
    max: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedStrings {
    type Value = DecimalStrings;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<DecimalStrings, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for BoundedStrings {
    type Value = DecimalStrings;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an array of strings")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<DecimalStrings, A::Error> {
        let mut kept = Vec::new();
        while kept.len() < self.max {
            match seq.next_element::<String>()? {
                Some(value) => kept.push(value),
                None => {
                    let length = kept.len();
                    return Ok(DecimalStrings { kept, length });
                }
            }
        }
        let mut length = kept.len();
        while seq.next_element_seed(DroppedString)?.is_some() {
            length += 1;
        }
        Ok(DecimalStrings { kept, length })
    }
}

/// A JSON string that is read and not kept.
struct DroppedString;

impl<'de> DeserializeSeed<'de> for DroppedString {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<(), D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for DroppedString {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, _: &str) -> std::result::Result<(), E> {
        Ok(())
    }
}

fn fields_from_decimals<F: ProtocolField>(values: &[String], label: &str) -> Result<Vec<F>> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            CanonicalFr::<F>::try_from_dec(value)
                .map(CanonicalFr::into_inner)
                .map_err(|error| {
                    Error::new(
                        Status::InvalidArg,
                        format!("{label} field element {index}: {error}"),
                    )
                })
        })
        .collect()
}

/// Pending note ids as JSON, refused before parsing once they exceed the byte
/// budget of a full batch, or the batch size.
pub(crate) fn parse_pending_note_ids_json<F: ProtocolField>(
    json: &str,
    batch_size: usize,
) -> Result<Vec<F>> {
    let budget = batch_size * DECIMAL_JSON_BYTES_PER_FIELD + 2;
    if json.len() > budget {
        return Err(Error::new(
            Status::InvalidArg,
            format!("pending note ids JSON exceeds the batch byte budget of {budget} bytes"),
        ));
    }
    parse_fields_json_at_most(json, "pending note ids", batch_size, |count| {
        Error::new(
            Status::InvalidArg,
            format!("pending note id count {count} exceeds batch size {batch_size}"),
        )
    })
}

pub(crate) fn parse_fields_packed<F: ProtocolField>(bytes: &[u8], label: &str) -> Result<Vec<F>> {
    from_be_32_packed(bytes)
        .map_err(|error| Error::new(Status::InvalidArg, format!("{label}: {error}")))
}

/// Native indexed Poseidon tree over `F`.
pub(crate) struct IndexedTree<F: ProtocolField> {
    pub(crate) tree: IndexedMerkleTree<F>,
}

impl<F: ProtocolField> IndexedTree<F> {
    /// A tree of `depth` over the leaves of a JSON array of at most `2 ** depth`
    /// decimals.
    pub(crate) fn new(depth: u32, leaves_json: &str) -> Result<Self> {
        let capacity = 1usize.checked_shl(depth).ok_or_else(|| {
            tree_error(TreeError::CapacityOverflow {
                depth: depth as usize,
            })
        })?;
        let leaves = parse_fields_json_at_most(leaves_json, "leaves", capacity, |_| {
            tree_error(TreeError::TreeFull {
                depth: depth as usize,
            })
        })?;
        Self::from_leaves(depth, &leaves)
    }

    pub(crate) fn from_packed_leaves(depth: u32, packed_leaves: &[u8]) -> Result<Self> {
        let leaves = parse_fields_packed(packed_leaves, "leaves")?;
        Self::from_leaves(depth, &leaves)
    }

    fn from_leaves(depth: u32, leaves: &[F]) -> Result<Self> {
        let tree = IndexedMerkleTree::from_leaves(depth as usize, leaves).map_err(tree_error)?;
        Ok(Self { tree })
    }

    pub(crate) fn root(&self) -> String {
        to_dec(&self.tree.root())
    }

    pub(crate) fn root_packed(&self) -> Vec<u8> {
        to_be_32(&self.tree.root()).to_vec()
    }

    pub(crate) fn leaf_count(&self) -> u32 {
        self.tree.leaf_count() as u32
    }

    pub(crate) fn build_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: &str,
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_json(&mut self.tree, batch_size, pending_note_ids_json)
    }

    pub(crate) fn build_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        pending_note_ids: &[u8],
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_packed(&mut self.tree, batch_size, pending_note_ids)
    }
}

/// Constant-space frontier of the notes tree over `F`.
pub(crate) struct Frontier<F: ProtocolField> {
    pub(crate) frontier: NotesFrontier<F>,
}

impl<F: ProtocolField> Frontier<F> {
    pub(crate) fn new(depth: u32, shard_height: u32) -> Result<Self> {
        validate_frontier_depth(depth as usize)?;
        let frontier = NotesFrontier::new(depth as usize, shard_height as usize)
            .map_err(|error| native_error("initialize notes frontier", error))?;
        Ok(Self { frontier })
    }

    pub(crate) fn production() -> Self {
        Self {
            frontier: NotesFrontier::production(),
        }
    }

    pub(crate) fn from_snapshot(snapshot: &[u8]) -> Result<Self> {
        let frontier = NotesFrontier::from_snapshot_bytes(snapshot)
            .map_err(|error| native_error("restore notes frontier", error))?;
        validate_frontier_depth(frontier.depth())?;
        Ok(Self { frontier })
    }

    pub(crate) fn snapshot(&self) -> Vec<u8> {
        self.frontier.encode_snapshot()
    }

    pub(crate) fn root(&self) -> String {
        to_dec(&self.frontier.root())
    }

    pub(crate) fn root_packed(&self) -> Vec<u8> {
        self.frontier.root_be_32().to_vec()
    }

    pub(crate) fn leaf_count(&self) -> u32 {
        self.frontier.leaf_count() as u32
    }

    pub(crate) fn depth(&self) -> u32 {
        self.frontier.depth() as u32
    }

    pub(crate) fn append(&mut self, leaves_json: &str) -> Result<()> {
        let leaves = fields_from_decimals(&append_strings_json(leaves_json)?, "leaves")?;
        self.append_fields(leaves)
    }

    pub(crate) fn append_packed(&mut self, leaves: &[u8]) -> Result<()> {
        if leaves.len() > MAX_APPEND_LEAVES * 32 {
            return Err(too_many_leaves());
        }
        self.append_fields(parse_fields_packed(leaves, "leaves")?)
    }

    fn append_fields(&mut self, leaves: Vec<F>) -> Result<()> {
        let mut work = self.frontier.clone();
        work.append_many(&leaves)
            .map_err(|error| native_error("append leaves", error))?;
        self.frontier = work;
        Ok(())
    }

    pub(crate) fn build_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: &str,
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_json(&mut self.frontier, batch_size, pending_note_ids_json)
    }

    pub(crate) fn build_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        pending_note_ids: &[u8],
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_packed(&mut self.frontier, batch_size, pending_note_ids)
    }
}

fn tree_error(error: TreeError) -> Error {
    native_error("initialize native Merkle tree", error)
}

fn validate_frontier_depth(depth: usize) -> Result<()> {
    if depth > MAX_FRONTIER_DEPTH as usize {
        return Err(Error::new(
            Status::InvalidArg,
            format!("frontier depth must be at most {MAX_FRONTIER_DEPTH}; received {depth}"),
        ));
    }
    Ok(())
}

/// The strings of an `append` JSON array: at most `MAX_APPEND_LEAVES`, counted
/// as the array is read, in at most that many leaves' worth of JSON bytes.
fn append_strings_json(json: &str) -> Result<Vec<String>> {
    if json.len() > MAX_APPEND_LEAVES * DECIMAL_JSON_BYTES_PER_FIELD + 2 {
        return Err(too_many_leaves());
    }
    strings_json_at_most(json, "leaves", MAX_APPEND_LEAVES, |_| too_many_leaves())
}

fn too_many_leaves() -> Error {
    Error::new(
        Status::InvalidArg,
        format!("append accepts at most {MAX_APPEND_LEAVES} leaves per call"),
    )
}

fn pending_commitment_json<T: PendingNotesTree>(
    tree: &mut T,
    batch_size: f64,
    pending_note_ids_json: &str,
) -> Result<PendingCommitmentInput> {
    let batch_size = batch_size_from_js(batch_size)?;
    let pending_note_ids = parse_pending_note_ids_json(pending_note_ids_json, batch_size)?;
    build_pending_commitment_input(tree, batch_size, pending_note_ids)
}

fn pending_commitment_packed<T: PendingNotesTree>(
    tree: &mut T,
    batch_size: f64,
    pending_note_ids: &[u8],
) -> Result<PendingCommitmentInput> {
    let batch_size = batch_size_from_js(batch_size)?;
    if pending_note_ids.len() > batch_size * 32 {
        return Err(Error::new(
            Status::InvalidArg,
            "pending note ids exceed batch size",
        ));
    }
    let pending_note_ids = parse_fields_packed(pending_note_ids, "pending note ids")?;
    build_pending_commitment_input(tree, batch_size, pending_note_ids)
}

/// What the pending-commitment adapter needs from a notes tree: take one note,
/// and say which siblings prove it in the tree as it then stands.
pub(crate) trait PendingNotesTree: Clone {
    type Field: ProtocolField;

    fn depth(&self) -> usize;
    fn root(&self) -> Self::Field;
    fn leaf_count(&self) -> usize;
    fn insert_with_siblings(&mut self, note_id: Self::Field) -> Result<Vec<Self::Field>>;

    /// The refusals the tree itself cannot make while inserting. The default
    /// has none: a tree that holds its leaves refuses a repeat as it inserts.
    fn check_batch(&self, _note_ids: &[Self::Field]) -> Result<()> {
        Ok(())
    }
}

impl<F: ProtocolField> PendingNotesTree for IndexedMerkleTree<F> {
    type Field = F;

    fn depth(&self) -> usize {
        IndexedMerkleTree::depth(self)
    }

    fn root(&self) -> F {
        IndexedMerkleTree::root(self)
    }

    fn leaf_count(&self) -> usize {
        IndexedMerkleTree::leaf_count(self)
    }

    fn insert_with_siblings(&mut self, note_id: F) -> Result<Vec<F>> {
        self.insert(note_id)
            .map_err(|error| native_error("insert pending note", error))?;
        let proof = self
            .create_proof(note_id)
            .map_err(|error| native_error("create pending note proof", error))?;
        Ok(proof.siblings)
    }
}

impl<F: ProtocolField> PendingNotesTree for NotesFrontier<F> {
    type Field = F;

    fn depth(&self) -> usize {
        NotesFrontier::depth(self)
    }

    fn root(&self) -> F {
        NotesFrontier::root(self)
    }

    fn leaf_count(&self) -> usize {
        NotesFrontier::leaf_count(self)
    }

    fn insert_with_siblings(&mut self, note_id: F) -> Result<Vec<F>> {
        self.append_with_siblings(note_id)
            .map(|(_, siblings)| siblings)
            .map_err(|error| native_error("insert pending note", error))
    }

    /// A frontier holds no leaves, so the only repeat it can see is one inside
    /// the batch.
    fn check_batch(&self, note_ids: &[F]) -> Result<()> {
        let mut seen = HashSet::with_capacity(note_ids.len());
        let zero = F::from(0u64);
        for note_id in note_ids {
            if *note_id != zero && !seen.insert(*note_id) {
                return Err(native_error(
                    "insert pending note",
                    TreeError::DuplicateLeaf,
                ));
            }
        }
        Ok(())
    }
}

/// The pending-notes-commitment circuit input for appending `pending_note_ids`
/// to `tree`. One implementation for both tree forms, so they cannot drift.
/// `tree` changes only after every insertion, sibling proof and the input hash
/// have succeeded.
fn build_pending_commitment_input<T: PendingNotesTree>(
    tree: &mut T,
    batch_size: usize,
    pending_note_ids: Vec<T::Field>,
) -> Result<PendingCommitmentInput> {
    tree.check_batch(&pending_note_ids)?;
    if pending_note_ids.is_empty() {
        return Err(Error::new(
            Status::InvalidArg,
            "pending note ids must not be empty".to_owned(),
        ));
    }
    if pending_note_ids.len() > batch_size {
        return Err(Error::new(
            Status::InvalidArg,
            format!(
                "pending note id count {} exceeds batch size {batch_size}",
                pending_note_ids.len()
            ),
        ));
    }

    let current_notes_root = tree.root();
    let current_note_index = tree.leaf_count();
    let zero = T::Field::from(0u64);
    let mut padded_note_ids = pending_note_ids;
    padded_note_ids.resize(batch_size, zero);

    let mut work = tree.clone();
    let mut siblings = Vec::with_capacity(batch_size);
    for &note_id in &padded_note_ids {
        if note_id == zero {
            siblings.push(vec!["0".to_owned(); tree.depth()]);
            continue;
        }
        let proof_siblings = work.insert_with_siblings(note_id)?;
        siblings.push(proof_siblings.iter().map(to_dec).collect::<Vec<_>>());
    }

    let new_notes_root = work.root();
    let new_note_index = work.leaf_count();
    let mut hash_inputs = padded_note_ids.iter().map(to_biguint).collect::<Vec<_>>();
    hash_inputs.push(to_biguint(&current_notes_root));
    hash_inputs.push(to_biguint(&new_notes_root));
    hash_inputs.push(current_note_index.into());
    hash_inputs.push(new_note_index.into());
    let input_hash = sha256_bigint(&hash_inputs).to_str_radix(10);
    let padded_note_ids = padded_note_ids.iter().map(to_dec).collect::<Vec<_>>();
    let current_notes_root = to_dec(&current_notes_root);
    let new_notes_root = to_dec(&new_notes_root);

    let circuit_input_json = serde_json::json!({
        "currentNoteIndex": current_note_index.to_string(),
        "inputHash": input_hash,
        "currentNotesRoot": current_notes_root,
        "pendingNoteIds": padded_note_ids,
        "siblings": siblings,
    })
    .to_string();

    *tree = work;
    Ok(PendingCommitmentInput {
        circuit_input_json,
        input_hash,
        padded_note_ids,
        new_notes_root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A quoted modulus-sized decimal and its comma fit the per-element budget.
    fn budget_covers<F: ProtocolField>() {
        assert!(F::MODULUS_DEC.len() + 3 <= DECIMAL_JSON_BYTES_PER_FIELD);
    }

    #[test]
    fn the_json_budget_covers_every_field() {
        budget_covers::<ark_bn254::Fr>();
        budget_covers::<curvy_core::bls12_381::Fr>();
    }

    type Bn254Fr = ark_bn254::Fr;
    type Bls12381Fr = curvy_core::bls12_381::Fr;

    fn invalid_arg(error: &Error) -> &str {
        assert_eq!(error.status, Status::InvalidArg);
        &error.reason
    }

    #[test]
    fn integers_are_taken_from_numbers_that_hold_one() {
        assert_eq!(integer_from_js(0.0, 0, 9), Some(0));
        assert_eq!(integer_from_js(-0.0, 0, 9), Some(0));
        assert_eq!(integer_from_js(9.0, 0, 9), Some(9));
        assert_eq!(
            integer_from_js(4_294_967_295.0, 0, u32::MAX),
            Some(u32::MAX)
        );
        for value in [
            -1.0,
            10.0,
            4.9,
            0.5,
            4_294_967_296.0,
            4_294_967_300.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(integer_from_js(value, 0, 9), None, "{value}");
        }
        assert_eq!(integer_from_js(0.0, 1, 9), None);
        assert_eq!(integer_from_js(-0.0, 1, 9), None);
    }

    #[test]
    fn a_geometry_error_names_the_parameter_and_the_value() {
        assert_eq!(u32_from_js(7.0, "depth").unwrap(), 7);
        for (value, shown) in [
            (4_294_967_298.0, "4294967298"),
            (4.9, "4.9"),
            (-1.0, "-1"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
            (1e300, "1e300"),
            (1e-7, "1e-7"),
        ] {
            let error = u32_from_js(value, "shardHeight").unwrap_err();
            assert_eq!(
                invalid_arg(&error),
                format!(
                    "shardHeight must be an integer between 0 and 4294967295; received {shown}"
                )
            );
        }
        let error = batch_size_from_js(4097.0).unwrap_err();
        assert_eq!(
            invalid_arg(&error),
            "batchSize must be an integer between 1 and 4096"
        );
        assert_eq!(batch_size_from_js(4096.0).unwrap(), 4096);
    }

    #[test]
    fn an_array_is_read_up_to_its_bound_and_counted_past_it() {
        let strings = decimal_strings_json(r#"["1","2","3","4","5"]"#, "values", 2).unwrap();
        assert_eq!(strings.kept, ["1", "2"]);
        assert_eq!(strings.length, 5);

        let strings = decimal_strings_json(r#"[ "1" , "\u0032" ]"#, "values", 5).unwrap();
        assert_eq!(strings.kept, ["1", "2"]);
        assert_eq!(strings.length, 2);
        let strings = decimal_strings_json("[]", "values", 0).unwrap();
        assert_eq!((strings.kept.len(), strings.length), (0, 0));

        // A value past the bound is counted before it is parsed as a decimal.
        let refused =
            parse_fields_json_at_most::<Bn254Fr>(r#"["1","x","y"]"#, "values", 1, |count| {
                Error::new(Status::InvalidArg, format!("{count} values"))
            })
            .unwrap_err();
        assert_eq!(invalid_arg(&refused), "3 values");
        let refused =
            parse_fields_json_at_most::<Bn254Fr>(r#"["x"]"#, "values", 1, |_| unreachable!())
                .unwrap_err();
        assert!(invalid_arg(&refused).starts_with("values field element 0:"));

        // Whatever stands past the bound is still a string in an array.
        for json in [
            r#"["1","2",3]"#,
            r#"["1","2","3",null]"#,
            r#"["1","2",["3"]]"#,
            r#"["1","2","3""#,
            r#"["1","2","3"] ["4"]"#,
            r#"["1","2","3",]"#,
            r#"{"a":"1"}"#,
            "",
        ] {
            let error = decimal_strings_json(json, "values", 1).err().expect(json);
            assert_eq!(
                invalid_arg(&error),
                "expected values as a JSON array of decimal strings",
                "{json}"
            );
        }
    }

    #[test]
    fn append_takes_exactly_a_million_and_forty_eight_thousand_leaves() {
        let leaves = |count: usize| format!("[{}]", vec![r#""1""#; count].join(","));
        let refusal = "append accepts at most 1048576 leaves per call";
        assert_eq!(
            append_strings_json(&leaves(1_048_576)).unwrap().len(),
            1_048_576
        );
        for json in [
            leaves(1_048_577),
            format!(r#"["x",{}"#, &leaves(1_048_576)[1..]),
        ] {
            let error = append_strings_json(&json).unwrap_err();
            assert_eq!(invalid_arg(&error), refusal);
        }

        // The byte budget is 82 bytes for each leaf, and 2.
        let padded = |length: usize| format!("[{}]", " ".repeat(length - 2));
        assert!(append_strings_json(&padded(85_983_234)).unwrap().is_empty());
        let error = append_strings_json(&padded(85_983_235)).unwrap_err();
        assert_eq!(invalid_arg(&error), refusal);
    }

    #[test]
    fn pending_ids_have_a_byte_budget_of_82_bytes_a_note_and_2() {
        for batch_size in [1, 4, 4096] {
            let budget = 82 * batch_size + 2;
            let padded = |length: usize| format!(r#"["1"]{}"#, " ".repeat(length - 5));
            let ids = parse_pending_note_ids_json::<Bn254Fr>(&padded(budget), batch_size).unwrap();
            assert_eq!(ids.len(), 1);
            let error = parse_pending_note_ids_json::<Bls12381Fr>(&padded(budget + 1), batch_size)
                .unwrap_err();
            assert_eq!(
                invalid_arg(&error),
                format!("pending note ids JSON exceeds the batch byte budget of {budget} bytes")
            );
        }
    }

    #[test]
    fn a_decimal_is_parsed_in_its_own_field() {
        let bn254_modulus = <ark_bn254::Fr as ProtocolField>::MODULUS_DEC.to_owned();
        let values = vec![bn254_modulus];
        assert!(fields_from_decimals::<ark_bn254::Fr>(&values, "leaves").is_err());
        assert_eq!(
            fields_from_decimals::<curvy_core::bls12_381::Fr>(&values, "leaves")
                .expect("below the BLS12-381 modulus")
                .len(),
            1
        );
    }
}
