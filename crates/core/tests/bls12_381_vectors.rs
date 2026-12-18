//! The protocol layer over the BLS12-381 scalar field (feature
//! `poseidon-bls12-381`) against reference values.
//!
//! - The 33 empty-subtree roots, the calldata binding of the words 1, 2, 3 and the
//!   pending-notes witness input are taken from curvy-monorepo
//!   `packages/zk-circuits` (the BLS12-381 circuits):
//!   `circuits/merkle-tree/emptySubtreeRoots.circom`,
//!   `test/v2/calldata-binding/calldataBinding.test.ts` and
//!   `test/witness-inputs/v2/bls12381/verifyPendingNotesCommitmentBound_256_30.json`.
//! - Every other vector in `testdata/bls12_381_protocol_vectors.json` is computed
//!   by `testdata/bls12_381_protocol_vectors.py`, a standard-library Python model
//!   of the definitions that reproduces the three references above.
#![cfg(feature = "poseidon-bls12-381")]

use ark_ff::AdditiveGroup;
use curvy_core::bls12_381::calldata::{bind_calldata, bind_calldata_packed};
use curvy_core::bls12_381::field::{Fr, fr_from_dec, fr_to_be_32_packed, fr_to_dec};
use curvy_core::bls12_381::imt::{
    Imt, IndexedMerkleTree, NOTES_TREE_DEPTH, NotesFrontier, OrderedMerkleTree, ShardedNotesTree,
    sharded_root, sharded_witness, verify_proof_at_depth, zero_roots,
};
use curvy_core::bls12_381::note::{note_id, nullifier, owner_hash};
use curvy_core::bls12_381::witness::{
    BoundPendingCommitment, PendingCommitmentError, build_bound_pending_commitment,
    build_bound_pending_commitment_packed, build_pending_commitment,
};
use serde::Deserialize;

const VECTORS: &str = include_str!("../testdata/bls12_381_protocol_vectors.json");
const BOUND_INPUT: &str = include_str!("../testdata/bls12_381_pending_notes_bound_256_30.json");

/// `bls12381Roots` of `emptySubtreeRoot` in `emptySubtreeRoots.circom`.
const EMPTY_SUBTREE_ROOTS: [&str; 33] = [
    "0",
    "39704413365395714732902920194612999065094381874203236779011164022408220537174",
    "21166726007557165859108861978192436261247706897160813168115151462471933547702",
    "22266494533080330912844406311692361201211643331299081411114169713574553641140",
    "39643505668929318800761613065632025437640457988003400911762888279761911346572",
    "35973945982587488861679794074768591010923352720732766260029940454595653017162",
    "3930961669521476135772664890663932851362300818744708760016053865841687904126",
    "23806237722277003943096277805984313851094796100863837458295555318522337963262",
    "47210809588643966700214401859473047070648379947155163299066410921060773252864",
    "4591617193999824347307328297196059753362500832632613904519476381700700609525",
    "5327242887549327120057346098515760806097548443635884502569965858633152875010",
    "22659915930573439167234753150450124635998854879080269419973469521480996040607",
    "52430028437881448958121796760152652865247155819628534270812827072261894878832",
    "38810434137580499300242631167939836115349424792741486515274888042493620935665",
    "43983993268371070889235860634607245828395322553265174445301627050661878225179",
    "34674854239948579732650171003500118615673560224064814665996021744372267677708",
    "20083028690985261695946781120919487036917497208716091392551723264234622545894",
    "35030716823667097169446126819754796261579457922175883892647688351857842047033",
    "15666081779322237597187101429989603118931796160467442883726411875842804872172",
    "44177428391993943101835370550606990935842243689902105884303373661359816029012",
    "4114431861717178184197895769374077586304410975344107986503971619477680900247",
    "43634721619533499314758700866161774740871197468988842116523321397657480408361",
    "24066014483340884860450720872349911426845219175252384539308495960304856238894",
    "16808178132321466050884242457637427898577443359682123337986866716615454022325",
    "9781213598660415152569868729569757018176973510656087133633908582266249945988",
    "45457972705119206570069645706857165292728710619351831662006746524378443397569",
    "33454327203992863168732802528535696697686553765589476130941182906055338969679",
    "21946284049367038758120957487733896427157510213316085823057826080306379904687",
    "16467664970293683387676063744941100915889525808499738215949432581024640719417",
    "28729996083174242340459222693382959055249566138503161715637090001224635027117",
    "2130997914059443754874647641774884507096402649322831277063304742145938124093",
    "34045835636816792752464471222636807073453238826967909380288815031139434754618",
    "11938249487989944818884801836881639319917955403898696616195430373921051040500",
];

#[derive(Deserialize)]
struct Vectors {
    notes: Vec<NoteVector>,
    calldata: Vec<CalldataVector>,
    trees: Vec<TreeVector>,
    sharded: ShardedVectors,
    #[serde(rename = "boundPending")]
    bound_pending: BoundPendingVectors,
    #[serde(rename = "shaPending")]
    sha_pending: ShaPendingVectors,
}

#[derive(Deserialize)]
struct NoteVector {
    #[serde(rename = "publicKey")]
    public_key: [String; 2],
    #[serde(rename = "sharedSecret")]
    shared_secret: String,
    amount: String,
    token: String,
    #[serde(rename = "ownerHash")]
    owner_hash: String,
    id: String,
    nullifier: String,
}

#[derive(Deserialize)]
struct CalldataVector {
    name: String,
    words: Vec<String>,
    commitment: String,
    x: String,
    y: String,
}

#[derive(Deserialize)]
struct Proof {
    index: usize,
    siblings: Vec<String>,
}

#[derive(Deserialize)]
struct TreeVector {
    depth: usize,
    leaves: Vec<String>,
    root: String,
    #[serde(rename = "nextLeafFrontier")]
    next_leaf_frontier: Option<Vec<String>>,
    proofs: Vec<Proof>,
}

#[derive(Deserialize)]
struct ShardedWitness {
    #[serde(rename = "leafIndex")]
    leaf_index: usize,
    siblings: Vec<String>,
}

#[derive(Deserialize)]
struct ShardedCase {
    leaves: Vec<String>,
    root: String,
    witnesses: Vec<ShardedWitness>,
}

#[derive(Deserialize)]
struct ShardedVectors {
    depth: usize,
    #[serde(rename = "shardHeight")]
    shard_height: usize,
    cases: Vec<ShardedCase>,
}

#[derive(Deserialize)]
struct BoundPendingCase {
    existing: Vec<String>,
    #[serde(rename = "noteIds")]
    note_ids: Vec<String>,
    #[serde(rename = "currentNoteIndex")]
    current_note_index: String,
    #[serde(rename = "currentNotesRoot")]
    current_notes_root: String,
    frontier: Vec<String>,
    #[serde(rename = "newNotesRoot")]
    new_notes_root: String,
    #[serde(rename = "newNoteIndex")]
    new_note_index: String,
    words: Vec<String>,
    commitment: String,
    x: String,
    y: String,
}

#[derive(Deserialize)]
struct BoundPendingVectors {
    #[serde(rename = "batchSize")]
    batch_size: usize,
    #[serde(rename = "treeDepth")]
    tree_depth: usize,
    cases: Vec<BoundPendingCase>,
}

#[derive(Deserialize)]
struct ShaPendingCase {
    existing: Vec<String>,
    #[serde(rename = "pendingNoteIds")]
    pending_note_ids: Vec<String>,
    #[serde(rename = "currentNoteIndex")]
    current_note_index: String,
    #[serde(rename = "inputHash")]
    input_hash: String,
    #[serde(rename = "currentNotesRoot")]
    current_notes_root: String,
    #[serde(rename = "paddedPendingNoteIds")]
    padded_pending_note_ids: Vec<String>,
    siblings: Vec<Vec<String>>,
    #[serde(rename = "newNotesRoot")]
    new_notes_root: String,
}

#[derive(Deserialize)]
struct ShaPendingVectors {
    #[serde(rename = "batchSize")]
    batch_size: usize,
    #[serde(rename = "treeDepth")]
    tree_depth: usize,
    cases: Vec<ShaPendingCase>,
}

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS).expect("BLS12-381 protocol vectors parse")
}

fn frs(values: &[String]) -> Vec<Fr> {
    values.iter().map(|value| fr_from_dec(value)).collect()
}

fn decs(values: &[Fr]) -> Vec<String> {
    values.iter().map(fr_to_dec).collect()
}

#[test]
fn empty_subtree_roots_match_the_circuit() {
    let roots = zero_roots(32);
    assert_eq!(decs(&roots), EMPTY_SUBTREE_ROOTS);
    // The root of the empty notes tree is level 30.
    assert_eq!(Imt::new(30).root(), roots[30]);
    assert_eq!(NotesFrontier::production().root(), roots[30]);
}

#[test]
fn note_commitments_match_the_definitions() {
    for vector in vectors().notes {
        let public_key = (
            fr_from_dec(&vector.public_key[0]),
            fr_from_dec(&vector.public_key[1]),
        );
        let shared_secret = fr_from_dec(&vector.shared_secret);
        let owner = owner_hash(public_key, shared_secret);
        assert_eq!(fr_to_dec(&owner), vector.owner_hash);
        let id = note_id(
            owner,
            fr_from_dec(&vector.amount),
            fr_from_dec(&vector.token),
        );
        assert_eq!(fr_to_dec(&id), vector.id);
        assert_eq!(
            fr_to_dec(&nullifier(shared_secret, public_key)),
            vector.nullifier
        );
    }
}

/// `KNOWN.bls12381` of `calldataBinding.test.ts`.
#[test]
fn calldata_binding_of_the_words_1_2_3_matches_the_circuit_tests() {
    let binding = bind_calldata(&[Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)])
        .expect("words are not empty");
    assert_eq!(
        fr_to_dec(&binding.commitment),
        "10855474731355853343805641235361809991112699948243199371777541276611060055944"
    );
    assert_eq!(
        fr_to_dec(&binding.x),
        "11803849896597247254042521430127988868207229689344086513497377315353929143347"
    );
    assert_eq!(
        fr_to_dec(&binding.y),
        "1508746167632794316697443433512729192768801869667142933033099093731592640806"
    );
}

#[test]
fn calldata_binding_matches_the_definitions() {
    for vector in vectors().calldata {
        let words = frs(&vector.words);
        let binding = bind_calldata(&words).expect("words are not empty");
        let name = &vector.name;
        assert_eq!(fr_to_dec(&binding.commitment), vector.commitment, "{name}");
        assert_eq!(fr_to_dec(&binding.x), vector.x, "{name}");
        assert_eq!(fr_to_dec(&binding.y), vector.y, "{name}");
        assert_eq!(
            bind_calldata_packed(&fr_to_be_32_packed(&words)),
            Ok(binding),
            "{name}"
        );
    }
}

#[test]
fn trees_match_the_definitions() {
    for vector in vectors().trees {
        let leaves = frs(&vector.leaves);
        let case = format!("depth {} with {} leaves", vector.depth, leaves.len());

        let bulk = Imt::from_leaves(vector.depth, &leaves);
        let mut incremental = Imt::new(vector.depth);
        for leaf in &leaves {
            incremental.insert(*leaf);
        }
        let mut batched = Imt::new(vector.depth);
        batched.insert_many(&leaves).expect("leaves fit");
        let indexed = IndexedMerkleTree::from_leaves(vector.depth, &leaves).expect("leaves fit");
        let ordered = OrderedMerkleTree::from_leaves(vector.depth, &leaves).expect("leaves fit");
        for root in [
            bulk.root(),
            incremental.root(),
            batched.root(),
            indexed.root(),
            ordered.root(),
        ] {
            assert_eq!(fr_to_dec(&root), vector.root, "{case}");
        }

        for proof in &vector.proofs {
            let expected = frs(&proof.siblings);
            for created in [
                bulk.create_proof(proof.index),
                indexed.create_proof_at(proof.index).expect("leaf exists"),
                ordered.create_proof_at(proof.index).expect("leaf exists"),
            ] {
                assert_eq!(created.siblings, expected, "{case}, leaf {}", proof.index);
                assert_eq!(created.leaf, leaves[proof.index], "{case}");
                assert_eq!(fr_to_dec(&created.root), vector.root, "{case}");
                assert!(verify_proof_at_depth(&created, vector.depth), "{case}");
            }
        }

        if let Some(frontier) = &vector.next_leaf_frontier {
            let expected = frs(frontier);
            assert_eq!(bulk.next_leaf_frontier(), Ok(expected.clone()), "{case}");
            assert_eq!(indexed.next_leaf_frontier(), Ok(expected.clone()), "{case}");
            if vector.depth >= 2 {
                let mut tracker = NotesFrontier::new(vector.depth, 1).expect("geometry is valid");
                tracker.append_many(&leaves).expect("leaves fit");
                assert_eq!(fr_to_dec(&tracker.root()), vector.root, "{case}");
                assert_eq!(tracker.next_leaf_frontier(), Ok(expected), "{case}");
            }
        }
    }
}

#[test]
fn sharded_trees_match_the_definitions() {
    let sharded = vectors().sharded;
    for case in &sharded.cases {
        let leaves = frs(&case.leaves);
        let name = format!("{} leaves", leaves.len());
        assert_eq!(
            fr_to_dec(&sharded_root(&leaves, sharded.depth, sharded.shard_height)),
            case.root,
            "{name}"
        );

        let mut tree = ShardedNotesTree::new(sharded.depth, sharded.shard_height).expect("valid");
        let mut frontier =
            NotesFrontier::new(sharded.depth, sharded.shard_height).expect("geometry is valid");
        for witness in &case.witnesses {
            tree.mark_owned(leaves[witness.leaf_index], witness.leaf_index)
                .expect("owned note is in range");
        }
        tree.append_many(&leaves).expect("leaves fit");
        frontier.append_many(&leaves).expect("leaves fit");
        assert_eq!(fr_to_dec(&tree.root()), case.root, "{name}");
        assert_eq!(fr_to_dec(&frontier.root()), case.root, "{name}");

        for witness in &case.witnesses {
            let expected = frs(&witness.siblings);
            let stateless = sharded_witness(
                &leaves,
                witness.leaf_index,
                sharded.depth,
                sharded.shard_height,
            );
            let stateful = tree
                .witness(leaves[witness.leaf_index])
                .expect("note is marked");
            for proof in [stateless, stateful] {
                assert_eq!(
                    proof.siblings, expected,
                    "{name}, leaf {}",
                    witness.leaf_index
                );
                assert_eq!(fr_to_dec(&proof.root), case.root, "{name}");
                assert!(verify_proof_at_depth(&proof, sharded.depth), "{name}");
            }
        }
    }
}

fn assert_bound_commitment(commitment: &BoundPendingCommitment, case: &BoundPendingCase) {
    assert_eq!(
        commitment.current_note_index.to_string(),
        case.current_note_index
    );
    assert_eq!(
        fr_to_dec(&commitment.current_notes_root),
        case.current_notes_root
    );
    assert_eq!(commitment.frontier, frs(&case.frontier));
    assert_eq!(commitment.note_ids(), frs(&case.note_ids).as_slice());
    assert_eq!(fr_to_dec(&commitment.new_notes_root), case.new_notes_root);
    assert_eq!(commitment.new_note_index.to_string(), case.new_note_index);
    assert_eq!(commitment.words(), frs(&case.words));
    assert_eq!(fr_to_dec(&commitment.binding.commitment), case.commitment);
    assert_eq!(fr_to_dec(&commitment.binding.x), case.x);
    assert_eq!(fr_to_dec(&commitment.binding.y), case.y);
}

#[test]
fn bound_pending_commitments_match_the_definitions() {
    let pending = vectors().bound_pending;
    for case in &pending.cases {
        let existing = frs(&case.existing);
        let note_ids = frs(&case.note_ids);

        let mut indexed = IndexedMerkleTree::from_leaves(pending.tree_depth, &existing)
            .expect("existing leaves fit");
        let mut frontier = NotesFrontier::new(pending.tree_depth, 2).expect("geometry is valid");
        frontier
            .append_many(&existing)
            .expect("existing leaves fit");

        let from_indexed =
            build_bound_pending_commitment(&mut indexed, pending.batch_size, &note_ids)
                .expect("commit builds");
        let from_frontier =
            build_bound_pending_commitment(&mut frontier, pending.batch_size, &note_ids)
                .expect("commit builds");
        assert_eq!(from_indexed, from_frontier);
        assert_bound_commitment(&from_indexed, case);
        assert_eq!(indexed.root(), frontier.root());

        let mut packed = IndexedMerkleTree::from_leaves(pending.tree_depth, &existing)
            .expect("existing leaves fit");
        assert_eq!(
            build_bound_pending_commitment_packed(
                &mut packed,
                pending.batch_size,
                &fr_to_be_32_packed(&note_ids)
            ),
            Ok(from_indexed)
        );
    }
}

/// `witnessInputs.test.ts` writes this input from the notes 11 to 15 already in
/// the notes tree and the batch 21, 22, 23, at the `x` the contract derives from
/// the call's words.
#[test]
fn bound_pending_commitment_reproduces_the_circuit_witness_input() {
    #[derive(Deserialize)]
    struct CircuitInput {
        #[serde(rename = "currentNoteIndex")]
        current_note_index: u64,
        #[serde(rename = "currentNotesRoot")]
        current_notes_root: String,
        #[serde(rename = "pendingNoteIds")]
        pending_note_ids: Vec<String>,
        frontier: Vec<String>,
        x: String,
    }
    let expected: CircuitInput = serde_json::from_str(BOUND_INPUT).expect("witness input parses");
    assert_eq!(expected.pending_note_ids.len(), 256);
    assert_eq!(expected.frontier.len(), NOTES_TREE_DEPTH);

    let existing: Vec<Fr> = (11..=15u64).map(Fr::from).collect();
    let batch: Vec<Fr> = (21..=23u64).map(Fr::from).collect();

    let mut indexed = IndexedMerkleTree::from_leaves(NOTES_TREE_DEPTH, &existing).expect("fits");
    let mut frontier = NotesFrontier::production();
    frontier.append_many(&existing).expect("fits");
    let from_indexed =
        build_bound_pending_commitment(&mut indexed, 256, &batch).expect("commit builds");
    let from_frontier =
        build_bound_pending_commitment(&mut frontier, 256, &batch).expect("commit builds");
    assert_eq!(from_indexed, from_frontier);

    let input = from_indexed.circuit_input();
    assert_eq!(
        input.current_note_index,
        expected.current_note_index.to_string()
    );
    assert_eq!(input.current_notes_root, expected.current_notes_root);
    assert_eq!(input.pending_note_ids, expected.pending_note_ids);
    assert_eq!(input.frontier, expected.frontier);
    assert_eq!(input.x, expected.x);
}

#[test]
fn sha256_pending_commitments_match_the_definitions() {
    let pending = vectors().sha_pending;
    for case in &pending.cases {
        let existing = frs(&case.existing);
        let tree = Imt::from_leaves(pending.tree_depth, &existing);
        let witness = build_pending_commitment(
            &tree,
            pending.tree_depth,
            pending.batch_size,
            &frs(&case.pending_note_ids),
        );
        assert_eq!(witness.current_note_index, case.current_note_index);
        assert_eq!(witness.input_hash, case.input_hash);
        assert_eq!(witness.current_notes_root, case.current_notes_root);
        assert_eq!(witness.pending_note_ids, case.padded_pending_note_ids);
        assert_eq!(witness.siblings, case.siblings);
        assert_eq!(witness.new_notes_root, case.new_notes_root);
    }
}

#[test]
fn bound_pending_commitment_refuses_a_repeat_and_a_zero_before_changing_the_tree() {
    let mut tree = NotesFrontier::production();
    let root = tree.root();
    assert_eq!(
        build_bound_pending_commitment(&mut tree, 4, &[Fr::from(5u64), Fr::from(5u64)]),
        Err(PendingCommitmentError::DuplicateNoteId)
    );
    assert_eq!(
        build_bound_pending_commitment(&mut tree, 4, &[Fr::ZERO]),
        Err(PendingCommitmentError::ZeroNoteId)
    );
    assert_eq!(tree.root(), root);
    assert_eq!(tree.leaf_count(), 0);
}
