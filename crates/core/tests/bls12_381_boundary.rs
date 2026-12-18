//! The BLS12-381 boundary type and parsers, the calldata binding's limits and
//! the pending-notes builders' refusals (feature `poseidon-bls12-381`).
//!
//! `bls12_381_vectors.rs` holds the values checked against the reference; this
//! file holds the contracts around them.
#![cfg(feature = "poseidon-bls12-381")]

use ark_ff::{AdditiveGroup, BigInteger, PrimeField};
use curvy_core::bls12_381::calldata::{
    CALLDATA_WORDS_PER_HASH, CalldataError, MAX_CALLDATA_WORDS, bind_calldata,
    bind_calldata_packed, calldata_challenge, calldata_commitment, calldata_commitment_domain,
    calldata_evaluation,
};
use curvy_core::bls12_381::field::{
    Bls12381Fr, Bls12381FrError, FIELD_MODULUS_DEC, Fr, PackedFieldsError, fr_from_be_32_checked,
    fr_from_be_32_packed, fr_from_be_bytes_mod, fr_from_biguint, fr_from_dec, fr_to_be_32,
    fr_to_be_32_packed, fr_to_biguint, fr_to_dec, try_fr_from_dec,
};
use curvy_core::bls12_381::imt::{
    AppendableNotesTree, Imt, IndexedMerkleTree, NOTES_TREE_DEPTH, NotesFrontier, TreeError,
};
use curvy_core::bls12_381::witness::{
    BoundPendingCommitment, MAX_PENDING_BATCH_SIZE, Note, PendingCommitmentError, Proof,
    build_bound_pending_commitment, build_bound_pending_commitment_packed,
    build_pending_commitment,
};
use curvy_core::poseidon_bls12_381::poseidon;
use num_bigint::BigUint;

const BN254_MODULUS_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

// ── Field boundary ──────────────────────────────────────────────────────────────

#[test]
fn modulus_constant_matches_arkworks() {
    let modulus = BigUint::from_bytes_be(&<Fr as PrimeField>::MODULUS.to_bytes_be());
    assert_eq!(modulus.to_str_radix(10), FIELD_MODULUS_DEC);
    assert_eq!(
        FIELD_MODULUS_DEC,
        "52435875175126190479447740508185965837690552500527637822603658699938581184513"
    );
}

#[test]
fn trusted_decimal_parser_reduces_modulo_the_field() {
    let plus_five = "52435875175126190479447740508185965837690552500527637822603658699938581184518";
    assert_eq!(fr_from_dec(plus_five), Fr::from(5u64));
    assert_eq!(fr_from_dec("-1"), -Fr::from(1u64));
    assert_eq!(fr_from_dec("-0"), Fr::ZERO);
    assert_eq!(
        fr_to_dec(&-Fr::from(1u64)),
        "52435875175126190479447740508185965837690552500527637822603658699938581184512"
    );
    assert_eq!(
        fr_from_dec(BN254_MODULUS_DEC),
        fr_from_biguint(&BigUint::parse_bytes(BN254_MODULUS_DEC.as_bytes(), 10).unwrap())
    );
    for invalid in ["", "-", "+5", "5_", "1e2", " 5", "5 "] {
        assert_eq!(
            try_fr_from_dec(invalid),
            Err(Bls12381FrError::InvalidDecimal),
            "{invalid:?}"
        );
    }
    for value in [0u64, 1, 42, u64::MAX] {
        assert_eq!(
            fr_to_biguint(&fr_from_dec(&value.to_string())),
            BigUint::from(value)
        );
    }
}

#[test]
fn canonical_parser_rejects_what_it_would_reduce() {
    assert_eq!(Bls12381Fr::try_from_dec("0").unwrap().to_dec(), "0");
    assert_eq!(Bls12381Fr::try_from_dec("42").unwrap().to_dec(), "42");
    assert_eq!(
        Bls12381Fr::try_from_dec("00"),
        Err(Bls12381FrError::NonCanonicalDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec("042"),
        Err(Bls12381FrError::NonCanonicalDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec("-1"),
        Err(Bls12381FrError::InvalidDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec(""),
        Err(Bls12381FrError::InvalidDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec("12a"),
        Err(Bls12381FrError::InvalidDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec(FIELD_MODULUS_DEC),
        Err(Bls12381FrError::OutOfRange)
    );
    // 79 digits and a value above 2^256 are both refused as out of range.
    assert_eq!(
        Bls12381Fr::try_from_dec(&"9".repeat(79)),
        Err(Bls12381FrError::OutOfRange)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec(&"9".repeat(78)),
        Err(Bls12381FrError::OutOfRange)
    );

    let largest = "52435875175126190479447740508185965837690552500527637822603658699938581184512";
    let parsed = Bls12381Fr::try_from_dec(largest).unwrap();
    assert_eq!(*parsed.as_fr(), -Fr::from(1u64));
    assert_eq!(parsed.to_dec(), largest);
    assert_eq!(parsed.into_inner(), -Fr::from(1u64));
    assert_eq!(Bls12381Fr::from_fr(Fr::from(5u64)).to_le_32()[0], 5);
    // The BN254 modulus is below this field's modulus.
    assert_eq!(
        Bls12381Fr::try_from_dec(BN254_MODULUS_DEC)
            .unwrap()
            .to_dec(),
        BN254_MODULUS_DEC
    );
}

#[test]
fn error_messages_name_the_boundary_without_echoing_input() {
    assert_eq!(
        Bls12381FrError::OutOfRange.to_string(),
        "field element is greater than or equal to the field modulus"
    );
    let message = Bls12381Fr::try_from_dec("12345x").unwrap_err().to_string();
    assert!(!message.contains("12345"));
}

#[test]
fn byte_codecs_are_canonical_big_endian() {
    let one = fr_to_be_32(&Fr::from(1u64));
    assert_eq!(one[31], 1);
    assert!(one[..31].iter().all(|byte| *byte == 0));
    assert_eq!(fr_from_be_32_checked(&one), Some(Fr::from(1u64)));
    assert_eq!(fr_from_be_32_checked(&one[..31]), None);
    assert_eq!(fr_from_be_32_checked(&[0; 33]), None);

    let modulus = <Fr as PrimeField>::MODULUS.to_bytes_be();
    assert_eq!(fr_from_be_32_checked(&modulus), None);
    let mut below = modulus.clone();
    *below.last_mut().unwrap() -= 1;
    assert_eq!(fr_from_be_32_checked(&below), Some(-Fr::from(1u64)));
    assert_eq!(fr_to_be_32(&-Fr::from(1u64)).as_slice(), below.as_slice());

    // 2^256 - 1 reduces; the checked decoder refuses it.
    assert_eq!(fr_from_be_32_checked(&[0xff; 32]), None);
    let reduced = fr_from_be_bytes_mod(&[0xff; 32]);
    let expected = (BigUint::from(1u8) << 256usize) - 1u8;
    assert_eq!(
        fr_to_biguint(&reduced),
        expected % BigUint::from_bytes_be(&modulus)
    );
    assert_eq!(fr_from_be_bytes_mod(&[]), Fr::ZERO);
}

#[test]
fn packed_fields_round_trip_and_reject_reduction_and_partial_elements() {
    let fields = [Fr::ZERO, Fr::from(5u64), -Fr::from(1u64)];
    let packed = fr_to_be_32_packed(&fields);
    assert_eq!(packed.len(), 96);
    assert_eq!(fr_from_be_32_packed(&packed), Ok(fields.to_vec()));
    assert_eq!(fr_from_be_32_packed(&[]), Ok(Vec::new()));
    assert_eq!(
        fr_from_be_32_packed(&packed[..95]),
        Err(PackedFieldsError::Length(95))
    );
    let mut with_modulus = packed.clone();
    with_modulus[32..64].copy_from_slice(&<Fr as PrimeField>::MODULUS.to_bytes_be());
    assert_eq!(
        fr_from_be_32_packed(&with_modulus),
        Err(PackedFieldsError::NonCanonical(1))
    );
    assert_eq!(
        PackedFieldsError::NonCanonical(1).to_string(),
        "packed element 1 is not canonical: it is at or above the field modulus"
    );
}

// ── Calldata binding ────────────────────────────────────────────────────────────

#[test]
fn calldata_domain_is_the_circuit_constant_of_both_fields() {
    assert_eq!(
        fr_to_dec(&calldata_commitment_domain()),
        "18300137031496085478185388970637918535872325576548268881419552869913137247915"
    );
}

#[test]
fn an_empty_list_and_an_oversized_list_are_errors() {
    assert_eq!(calldata_commitment(&[]), Err(CalldataError::NoWords));
    assert_eq!(
        calldata_challenge(&[], &Fr::ZERO),
        Err(CalldataError::NoWords)
    );
    assert_eq!(bind_calldata(&[]), Err(CalldataError::NoWords));
    assert_eq!(bind_calldata_packed(&[]), Err(CalldataError::NoWords));

    let words = vec![Fr::from(1u64); MAX_CALLDATA_WORDS + 1];
    let too_many = CalldataError::TooManyWords {
        count: MAX_CALLDATA_WORDS + 1,
    };
    assert_eq!(calldata_commitment(&words), Err(too_many));
    assert_eq!(calldata_challenge(&words, &Fr::ZERO), Err(too_many));
    assert_eq!(bind_calldata(&words), Err(too_many));
    assert_eq!(
        bind_calldata_packed(&vec![0; (MAX_CALLDATA_WORDS + 1) * 32]),
        Err(too_many)
    );
    assert!(bind_calldata(&words[..MAX_CALLDATA_WORDS]).is_ok());
}

#[test]
fn packed_words_bind_like_field_words_and_must_be_canonical() {
    let words = [Fr::from(3u64), Fr::ZERO, -Fr::from(1u64)];
    assert_eq!(
        bind_calldata_packed(&fr_to_be_32_packed(&words)),
        bind_calldata(&words)
    );
    assert_eq!(
        bind_calldata_packed(&[0; 33]),
        Err(CalldataError::PackedWords(PackedFieldsError::Length(33)))
    );
    assert_eq!(
        bind_calldata_packed(&[0xff; 64]),
        Err(CalldataError::PackedWords(PackedFieldsError::NonCanonical(
            0
        )))
    );
    // The BN254 modulus is a word here; the BLS12-381 modulus is not.
    let mut bn254_word = [0u8; 32];
    bn254_word.copy_from_slice(
        &BigUint::parse_bytes(BN254_MODULUS_DEC.as_bytes(), 10)
            .unwrap()
            .to_bytes_be(),
    );
    assert!(bind_calldata_packed(&bn254_word).is_ok());
    assert_eq!(
        bind_calldata_packed(&<Fr as PrimeField>::MODULUS.to_bytes_be()),
        Err(CalldataError::PackedWords(PackedFieldsError::NonCanonical(
            0
        )))
    );
}

#[test]
fn the_public_signals_are_commitment_y_x() {
    let binding = bind_calldata(&[Fr::from(3u64), Fr::from(5u64)]).expect("words");
    assert_eq!(
        binding.public_signals(),
        [binding.commitment, binding.y, binding.x]
    );
}

#[test]
fn the_evaluation_is_the_polynomial_at_x() {
    let words = [Fr::from(3u64), Fr::from(5u64), Fr::from(7u64)];
    assert_eq!(
        calldata_evaluation(&words, &Fr::from(10u64)),
        Fr::from(753u64)
    );
    assert_eq!(calldata_evaluation(&[], &Fr::from(10u64)), Fr::ZERO);
}

#[test]
fn the_commitment_absorbs_fifteen_words_per_call_from_the_domain_plus_the_count() {
    assert_eq!(CALLDATA_WORDS_PER_HASH, 15);
    let words: Vec<Fr> = (1..=16u64).map(Fr::from).collect();
    let mut first = vec![calldata_commitment_domain() + Fr::from(16u64)];
    first.extend_from_slice(&words[..15]);
    let state = poseidon(&first);
    let mut second = vec![state, words[15]];
    second.resize(16, Fr::ZERO);
    assert_eq!(calldata_commitment(&words), Ok(poseidon(&second)));

    // A list and the same list followed by a zero fill the same Poseidon call,
    // and the word count keeps their commitments apart.
    let fourteen: Vec<Fr> = (1..=14u64).map(Fr::from).collect();
    let mut padded = fourteen.clone();
    padded.push(Fr::ZERO);
    assert_ne!(calldata_commitment(&fourteen), calldata_commitment(&padded));
}

#[test]
#[allow(deprecated)]
fn the_binding_differs_between_the_fields() {
    let words = [1u64, 2, 3];
    let bls = bind_calldata(&words.map(Fr::from)).unwrap();
    let bn254 =
        curvy_core::calldata::bind_calldata(&words.map(curvy_core::field::Fr::from)).unwrap();
    assert_ne!(
        fr_to_dec(&bls.commitment),
        curvy_core::field::fr_to_dec(&bn254.commitment)
    );
    assert_ne!(fr_to_dec(&bls.x), curvy_core::field::fr_to_dec(&bn254.x));
}

// ── Pending-notes builders ──────────────────────────────────────────────────────

fn ids(range: std::ops::Range<u64>) -> Vec<Fr> {
    range.map(|i| Fr::from(1_000 + i)).collect()
}

fn assert_refused<T: AppendableNotesTree<Field = Fr>>(
    tree: &mut T,
    batch_size: usize,
    note_ids: &[Fr],
    expected: PendingCommitmentError,
) {
    let (root, leaf_count) = (tree.root(), tree.leaf_count());
    assert_eq!(
        build_bound_pending_commitment(tree, batch_size, note_ids),
        Err(expected)
    );
    assert_eq!((tree.root(), tree.leaf_count()), (root, leaf_count));
}

fn assert_refused_packed<T: AppendableNotesTree<Field = Fr>>(
    tree: &mut T,
    batch_size: usize,
    packed: &[u8],
    expected: PendingCommitmentError,
) {
    let (root, leaf_count) = (tree.root(), tree.leaf_count());
    assert_eq!(
        build_bound_pending_commitment_packed(tree, batch_size, packed),
        Err(expected)
    );
    assert_eq!((tree.root(), tree.leaf_count()), (root, leaf_count));
}

fn both_forms(depth: usize, existing: &[Fr]) -> (IndexedMerkleTree, NotesFrontier) {
    let indexed = IndexedMerkleTree::from_leaves(depth, existing).expect("leaves fit");
    let shard_height = if depth > 3 { 3 } else { 1 };
    let mut frontier = NotesFrontier::new(depth, shard_height).expect("geometry is valid");
    frontier.append_many(existing).expect("leaves fit");
    (indexed, frontier)
}

#[test]
fn a_bound_commitment_refuses_before_changing_the_tree() {
    let existing = ids(0..5);
    let (mut indexed, mut frontier) = both_forms(6, &existing);
    let cases = [
        (vec![], PendingCommitmentError::NoNotes),
        (
            ids(10..14),
            PendingCommitmentError::BatchTooLarge {
                count: 4,
                batch_size: 3,
            },
        ),
        (
            vec![Fr::from(10u64), Fr::ZERO],
            PendingCommitmentError::ZeroNoteId,
        ),
        (
            vec![Fr::from(10u64), Fr::from(10u64)],
            PendingCommitmentError::DuplicateNoteId,
        ),
    ];
    for (note_ids, expected) in cases {
        assert!(expected.is_caller_error(), "{expected}");
        assert_refused(&mut indexed, 3, &note_ids, expected.clone());
        assert_refused(&mut frontier, 3, &note_ids, expected);
    }

    // Only the indexed tree knows its leaves, so only it refuses one again.
    let present = PendingCommitmentError::Tree(TreeError::DuplicateLeaf);
    assert!(present.is_caller_error());
    assert_refused(&mut indexed, 3, &[Fr::from(10u64), existing[0]], present);
}

#[test]
fn a_batch_size_out_of_range_is_refused_before_anything_is_allocated() {
    let existing = ids(0..5);
    let (mut indexed, mut frontier) = both_forms(6, &existing);
    let batch = ids(10..12);
    let packed = fr_to_be_32_packed(&batch);
    for batch_size in [0, MAX_PENDING_BATCH_SIZE + 1, usize::MAX / 32, usize::MAX] {
        let expected = PendingCommitmentError::InvalidBatchSize { batch_size };
        assert!(expected.is_caller_error());
        assert_refused(&mut indexed, batch_size, &batch, expected.clone());
        assert_refused(&mut frontier, batch_size, &batch, expected.clone());
        assert_refused_packed(&mut indexed, batch_size, &packed, expected.clone());
        assert_refused_packed(&mut frontier, batch_size, &packed, expected);
    }

    let commitment = build_bound_pending_commitment(&mut frontier, MAX_PENDING_BATCH_SIZE, &batch)
        .expect("commit builds");
    assert_eq!(commitment.pending_note_ids.len(), MAX_PENDING_BATCH_SIZE);
    assert_eq!(commitment.words().len(), MAX_PENDING_BATCH_SIZE + 4);
    assert!(commitment.words().len() <= MAX_CALLDATA_WORDS);
}

#[test]
fn packed_ids_build_like_field_ids_and_are_checked_before_decoding() {
    let existing = ids(0..5);
    let (mut indexed, mut frontier) = both_forms(6, &existing);
    let batch = ids(10..12);
    let packed = fr_to_be_32_packed(&batch);
    let cases = [
        (
            fr_to_be_32_packed(&ids(10..14)),
            PendingCommitmentError::BatchTooLarge {
                count: 4,
                batch_size: 3,
            },
        ),
        (
            vec![0xff; 3 * 32 + 1],
            PendingCommitmentError::BatchTooLarge {
                count: 4,
                batch_size: 3,
            },
        ),
        (
            packed[..40].to_vec(),
            PendingCommitmentError::PackedNoteIds(PackedFieldsError::Length(40)),
        ),
        (
            [packed.as_slice(), &[0xff; 32]].concat(),
            PendingCommitmentError::PackedNoteIds(PackedFieldsError::NonCanonical(2)),
        ),
        (Vec::new(), PendingCommitmentError::NoNotes),
    ];
    for (bytes, expected) in cases {
        assert!(expected.is_caller_error(), "{expected}");
        assert_refused_packed(&mut indexed, 3, &bytes, expected.clone());
        assert_refused_packed(&mut frontier, 3, &bytes, expected);
    }

    let mut reference = indexed.clone();
    assert_eq!(
        build_bound_pending_commitment_packed(&mut indexed, 3, &packed),
        build_bound_pending_commitment(&mut reference, 3, &batch)
    );
    assert_eq!(indexed.root(), reference.root());
}

#[test]
fn a_full_tree_is_a_failure_of_the_call_not_of_the_request() {
    let depth = 3;
    assert!(!PendingCommitmentError::Tree(TreeError::TreeFull { depth }).is_caller_error());
    assert!(
        !PendingCommitmentError::Tree(TreeError::InvalidSnapshot("corrupt".to_owned()))
            .is_caller_error()
    );

    let (mut indexed, mut frontier) = both_forms(depth, &ids(0..7));
    let full = PendingCommitmentError::Tree(TreeError::TreeFull { depth });
    assert_refused(&mut indexed, 4, &ids(10..12), full.clone());
    assert_refused(&mut frontier, 4, &ids(10..12), full);
}

#[test]
fn a_bound_commitment_appends_like_the_tree_from_every_start() {
    let depth = 6;
    for existing in 0..20u64 {
        for count in 1..=5u64 {
            let mut tree =
                IndexedMerkleTree::from_leaves(depth, &ids(0..existing)).expect("leaves fit");
            let commitment: BoundPendingCommitment =
                build_bound_pending_commitment(&mut tree, 8, &ids(existing..existing + count))
                    .expect("commit builds");
            let reference = Imt::from_leaves(depth, &ids(0..existing + count));
            assert_eq!(commitment.new_notes_root, reference.root());
            assert_eq!(commitment.current_note_index, existing);
            assert_eq!(commitment.new_note_index, existing + count);
            assert_eq!(
                &commitment.pending_note_ids[count as usize..],
                &[Fr::ZERO; 8][count as usize..]
            );
            assert_eq!(
                bind_calldata(&commitment.words()).expect("words are not empty"),
                commitment.binding
            );
        }
    }
}

#[test]
fn the_circuit_input_names_the_circuit_signals() {
    let mut tree = NotesFrontier::new(4, 2).expect("geometry is valid");
    let commitment =
        build_bound_pending_commitment(&mut tree, 3, &ids(0..2)).expect("commit builds");
    let input = serde_json::to_value(commitment.circuit_input()).expect("serializes");
    assert_eq!(input["currentNoteIndex"], "0");
    assert_eq!(input["pendingNoteIds"].as_array().map(Vec::len), Some(3));
    assert_eq!(input["pendingNoteIds"][2], "0");
    assert_eq!(input["frontier"].as_array().map(Vec::len), Some(4));
    assert_eq!(input["x"], fr_to_dec(&commitment.binding.x));
    assert_eq!(input.as_object().map(|object| object.len()), Some(5));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&commitment.circuit_input_json()).unwrap(),
        input
    );
    assert_eq!(NOTES_TREE_DEPTH, 30);
}

#[test]
#[should_panic(expected = "batch size exceeds 4096")]
fn the_sha256_builder_refuses_a_batch_size_past_the_ceiling() {
    build_pending_commitment(&Imt::new(2), 2, usize::MAX, &[]);
}

#[test]
#[should_panic(expected = "tree_depth is not the tree's depth")]
fn the_sha256_builder_refuses_a_depth_other_than_the_trees() {
    build_pending_commitment(&Imt::new(2), 3, 1, &[Fr::from(5u64)]);
}

#[test]
#[should_panic(expected = "imt: tree is full")]
fn the_sha256_builder_refuses_ids_that_do_not_fit() {
    let tree = Imt::from_leaves(1, &[Fr::from(5u64)]);
    build_pending_commitment(&tree, 1, 2, &[Fr::from(6u64), Fr::from(7u64)]);
}

#[test]
fn the_sha256_builder_skips_zero_ids_and_counts_only_the_others() {
    let tree = Imt::from_leaves(1, &[Fr::from(5u64)]);
    let witness = build_pending_commitment(&tree, 1, 2, &[Fr::from(6u64), Fr::ZERO]);
    assert_eq!(witness.pending_note_ids, ["6", "0"]);
    assert_eq!(witness.siblings[1], ["0"]);
    assert_eq!(witness.current_note_index, "1");
}

#[test]
fn note_and_proof_shapes_flatten_in_circuit_order() {
    let note = Note {
        amount: Fr::from(4u64),
        token: Fr::from(5u64),
        owner_pub: (Fr::from(1u64), Fr::from(2u64)),
        shared_secret: Fr::from(3u64),
        ephemeral_key: (Fr::from(6u64), Fr::from(7u64)),
        view_tag: Fr::ZERO,
    };
    assert_eq!(note.flat(), ["1", "2", "3", "4", "5"]);
    assert_eq!(
        note.owner_hash(),
        poseidon(&[Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)])
    );
    assert_eq!(
        note.id(),
        poseidon(&[note.owner_hash(), Fr::from(4u64), Fr::from(5u64)])
    );
    assert_eq!(
        note.nullifier(),
        poseidon(&[Fr::from(3u64), Fr::from(1u64), Fr::from(2u64)])
    );
    let proof = Proof {
        leaf_index: 6,
        siblings: vec![Fr::from(8u64), Fr::from(9u64)],
    };
    assert_eq!(proof.flat(), ["6", "8", "9"]);
}
