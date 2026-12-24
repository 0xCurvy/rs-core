//! The notes tree against the published roots and paths, and against a plain
//! rebuild from its definition over 100,000 random appends.
#![cfg(feature = "poseidon-bls12-381")]

use std::collections::HashMap;

use ark_ff::Zero;
use curvy_core::bls12_381::field::{Fr, fr_to_be_32, fr_to_dec};
use curvy_core::bls12_381::notes_mmr::{
    BLOCK_HEIGHT, BLOCK_NOTES, InvalidNotePath, MAX_NOTES, NotePath, NotesMmr, NotesMmrError,
    UPPER_LEVELS, node_tags,
};
use curvy_core::bls12_381::poseidon_tagged;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../testdata/v4_notes_mmr.json")).unwrap()
}

/// Leaf `i` of the test trees is the integer `i + 1`.
fn leaves(range: std::ops::Range<u32>) -> Vec<Fr> {
    range.map(|i| Fr::from(i + 1)).collect()
}

fn tree(count: u32) -> NotesMmr {
    let mut tree = NotesMmr::new();
    assert_eq!(tree.append(&leaves(0..count)), Ok(0));
    tree
}

fn field(value: &Value) -> Fr {
    value.as_str().unwrap().parse().unwrap()
}

fn index(value: &Value) -> u32 {
    value.as_u64().unwrap() as u32
}

/// A published path in the byte form: the three run lengths, then the steps.
fn path_bytes(case: &Value) -> Vec<u8> {
    let run = |name: &str| case[name].as_array().unwrap();
    let names = ["node", "upper", "chain"];
    let mut out: Vec<u8> = names.iter().map(|name| run(name).len() as u8).collect();
    for step in names.iter().flat_map(|name| run(name)) {
        out.push(index(&step[0]) as u8);
        match &step[1] {
            Value::Array(siblings) => {
                siblings
                    .iter()
                    .for_each(|s| out.extend(fr_to_be_32(&field(s))));
            }
            sibling => out.extend(fr_to_be_32(&field(sibling))),
        }
    }
    out
}

#[test]
fn published_tags_roots_and_paths_match() {
    let v = vectors();
    let tags = node_tags();
    for (tag, name) in [
        (tags.node, "NODE"),
        (tags.upper, "UPPER"),
        (tags.chain, "CHAIN"),
    ] {
        assert_eq!(fr_to_dec(&tag), v["tags"][name]["value"].as_str().unwrap());
    }
    // One tree gives the roots and paths of every count it has had.
    let grown = tree(4097);
    let roots = v["roots"].as_array().unwrap();
    for case in roots {
        let count = index(&case["count"]);
        let expected = field(&case["root"]);
        assert_eq!(grown.root_at(count), Ok(expected), "count {count}");
        assert_eq!(tree(count).root_at(count), Ok(expected), "count {count}");
    }
    let paths = v["paths"].as_array().unwrap();
    for case in paths {
        let (count, leaf) = (index(&case["count"]), index(&case["leaf"]));
        let path = grown.path(leaf, count).unwrap();
        assert_eq!(path.to_bytes(), path_bytes(case), "leaf {leaf} of {count}");
        assert_eq!(path.root(Fr::from(leaf + 1)), grown.root_at(count).unwrap());
        assert_eq!(NotePath::from_bytes(&path.to_bytes()), Ok(path));
    }
    assert_eq!((roots.len(), paths.len()), (17, 17));
}

/// The tree rebuilt from its definition, over notes held in memory.
struct Plain {
    notes: Vec<Fr>,
    known: HashMap<(u32, u32, bool), Fr>,
}

impl Plain {
    /// The binary tree over `2^height` notes from `first`.
    fn binary(&mut self, first: u32, height: u32) -> Fr {
        if height == 0 {
            return self.notes[first as usize];
        }
        if let Some(root) = self.known.get(&(first, height, false)) {
            return *root;
        }
        let half = 1 << (height - 1);
        let children = [
            self.binary(first, height - 1),
            self.binary(first + half, height - 1),
        ];
        let root = poseidon_tagged(node_tags().node, &children);
        self.known.insert((first, height, false), root);
        root
    }

    /// The 4-ary tree over the roots of `4^level` blocks from `first`.
    fn quad(&mut self, first: u32, level: u32) -> Fr {
        if level == 0 {
            return self.binary(first * 64, 6);
        }
        if let Some(root) = self.known.get(&(first, level, true)) {
            return *root;
        }
        let child = 4_u32.pow(level - 1);
        let children = [0, 1, 2, 3].map(|k| self.quad(first + k * child, level - 1));
        let root = poseidon_tagged(node_tags().upper, &children);
        self.known.insert((first, level, true), root);
        root
    }

    fn root(&mut self, count: u32) -> Fr {
        // Trees cover the blocks from the oldest on, the largest first.
        let blocks = count / 64;
        let mut rows = Vec::new();
        let mut first = 0;
        for level in (0..12).rev() {
            let size = 4_u32.pow(level);
            let mut trees = Vec::new();
            while blocks - first >= size {
                trees.push(self.quad(first, level));
                first += size;
            }
            rows.push(trees);
        }
        let mut value = Fr::zero();
        for mut trees in rows.into_iter().rev().filter(|trees| !trees.is_empty()) {
            trees.push(value);
            trees.resize(4, Fr::zero());
            value = poseidon_tagged(node_tags().upper, &trees);
        }
        let mut first = blocks * 64;
        for height in (0..6).rev().filter(|height| count >> height & 1 == 1) {
            let peak = self.binary(first, height);
            value = poseidon_tagged(node_tags().chain, &[value, peak]);
            first += 1 << height;
        }
        value
    }
}

struct Xorshift(u64);

impl Xorshift {
    fn below(&mut self, bound: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as u32 % bound
    }
}

#[test]
fn random_appends_agree_with_a_plain_rebuild() {
    const NOTES: u32 = 100_000;
    let mut random = Xorshift(0x243f_6a88_85a3_08d3);
    let notes: Vec<Fr> = (0..NOTES)
        .map(|_| Fr::from(u64::from(random.below(u32::MAX)) + 1) * Fr::from(0xffff_fffb_u64))
        .collect();
    // Spends and deposits of 1 to 4 notes, and now and then a long page. After an
    // append, some roots and some paths are compared.
    struct Append {
        count: u32,
        path: Option<(u32, u32)>,
        root: bool,
    }
    let mut appends = Vec::new();
    let mut appended = 0;
    while appended < NOTES {
        let most = if random.below(50) == 0 { 700 } else { 4 };
        let count = (1 + random.below(most)).min(NOTES - appended);
        appended += count;
        let last = appended == NOTES;
        let at = 1 + random.below(appended);
        appends.push(Append {
            count,
            path: (random.below(60) == 0 || last).then(|| (random.below(at), at)),
            root: random.below(40) == 0 || last,
        });
    }

    let grown = || {
        let mut tree = NotesMmr::new();
        let mut appended = 0;
        let mut roots = Vec::new();
        for append in &appends {
            let range = appended as usize..(appended + append.count) as usize;
            assert_eq!(tree.append(&notes[range]), Ok(appended));
            appended += append.count;
            assert_eq!(tree.note_count(), appended);
            if append.root {
                roots.push(tree.root_at(appended).unwrap());
            }
            if let Some((leaf, count)) = append.path {
                let path = tree.path(leaf, count).unwrap();
                let steps = path.to_bytes();
                assert!(usize::from(steps[0].max(steps[2])) <= BLOCK_HEIGHT);
                assert!(usize::from(steps[1]) <= UPPER_LEVELS);
                roots.push(path.root(notes[leaf as usize]));
            }
        }
        roots
    };
    let rebuilt = || {
        let mut plain = Plain {
            notes: notes.clone(),
            known: HashMap::new(),
        };
        let mut appended = 0;
        let mut roots = Vec::new();
        for append in &appends {
            appended += append.count;
            if append.root {
                roots.push(plain.root(appended));
            }
            if let Some((_, count)) = append.path {
                roots.push(plain.root(count));
            }
        }
        roots
    };
    let (grown, rebuilt) = std::thread::scope(|scope| {
        let grown = scope.spawn(grown);
        (rebuilt(), grown.join().unwrap())
    });
    assert_eq!(grown, rebuilt);
    let paths = appends.iter().filter(|append| append.path.is_some());
    let paths = paths.count();
    assert!(paths > 100, "{paths} paths");
}

#[test]
fn a_tree_from_block_roots_needs_only_the_blocks_of_its_paths() {
    let full = tree(1389);
    let last = full.note_ids(21).unwrap().to_vec();
    assert_eq!(last.len(), 45);
    let mut restored = NotesMmr::from_blocks(full.block_roots(), &last).unwrap();
    assert_eq!(restored.note_count(), 1389);
    assert_eq!(restored.root_at(1389), full.root_at(1389));
    // A count that ends a block needs no note ids; one inside a block needs its.
    assert_eq!(restored.root_at(1024), full.root_at(1024));
    assert_eq!(restored.root_at(1000), Err(NotesMmrError::MissingBlock(15)));
    assert_eq!(
        restored.path(200, 1389),
        Err(NotesMmrError::MissingBlock(3))
    );
    assert_eq!(restored.note_ids(3), None);

    let block = leaves(192..256);
    assert_eq!(restored.add_block(3, &block), Ok(()));
    assert_eq!(restored.path(200, 1389), full.path(200, 1389));
    assert_eq!(restored.add_block(15, &leaves(960..1024)), Ok(()));
    assert_eq!(restored.path(200, 1000), full.path(200, 1000));
    assert_eq!(restored.path(990, 1000), full.path(990, 1000));

    let mut wrong = block.clone();
    wrong.swap(0, 1);
    for (index, notes) in [
        (3, &wrong[..]),
        (4, &block),
        (3, &block[..63]),
        (21, &block),
    ] {
        assert_eq!(
            restored.add_block(index, notes),
            Err(NotesMmrError::WrongBlock(index))
        );
    }
    assert_eq!(restored.held_blocks().collect::<Vec<_>>(), [3, 15]);
    assert!(restored.drop_block(15));
    assert!(!restored.drop_block(15));
    assert!(!restored.drop_block(21), "the unfinished block stays");
    assert_eq!(restored.note_ids(15), None);
    assert_eq!(restored.path(200, 1389), full.path(200, 1389));
    // Blocks that fill later stay held, and the trees stay equal.
    let more = leaves(1389..1500);
    let mut full = full;
    full.append(&more).unwrap();
    restored.append(&more).unwrap();
    assert_eq!(restored.note_ids(21), full.note_ids(21));
    assert_eq!(restored.path(1400, 1450), full.path(1400, 1450));
    assert_eq!(restored.block_roots(), full.block_roots());
}

#[test]
fn refused_calls_leave_the_tree_unchanged() {
    let mut tree = tree(100);
    let root = tree.root_at(100);
    let zero_last = [Fr::from(7_u8), Fr::zero()];
    assert_eq!(tree.append(&zero_last), Err(NotesMmrError::ZeroNoteId));
    assert_eq!((tree.note_count(), tree.root_at(100)), (100, root));
    assert_eq!(tree.root_at(101), Err(NotesMmrError::UnknownCount(101)));
    assert_eq!(tree.path(0, 101), Err(NotesMmrError::UnknownCount(101)));
    assert_eq!(tree.path(100, 100), Err(NotesMmrError::UnknownLeaf(100)));
    assert_eq!(tree.path(70, 70), Err(NotesMmrError::UnknownLeaf(70)));
    assert_eq!(tree.append(&[]), Ok(100));
    assert_eq!(NotesMmr::new().root_at(0), Ok(Fr::zero()));
    assert_eq!(
        NotesMmr::new().path(0, 0),
        Err(NotesMmrError::UnknownLeaf(0))
    );
    let block = [Fr::from(1_u8); BLOCK_NOTES as usize];
    assert_eq!(
        NotesMmr::from_blocks(&[], &block).unwrap_err(),
        NotesMmrError::UnfinishedBlock
    );
    let empty = [Fr::zero(); BLOCK_NOTES as usize];
    assert_eq!(tree.add_block(0, &empty), Err(NotesMmrError::ZeroNoteId));
}

#[test]
fn path_bytes_are_read_strictly() {
    let tree = tree(1389);
    let path = tree.path(1200, 1389).unwrap();
    let bytes = path.to_bytes();
    assert_eq!(bytes.len(), 3 + 6 * 33 + 3 * 97 + 4 * 33);
    let changed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = bytes.clone();
        change(&mut bytes);
        NotePath::from_bytes(&bytes)
    };
    let first_slot = 3 + 6 * 33;
    type Change<'a> = &'a dyn Fn(&mut Vec<u8>);
    let refused: [Change; 9] = [
        &|b| b.truncate(2),
        &|b| b.truncate(b.len() - 1),
        &|b| b.push(0),
        &|b| b[0] = 7,
        &|b| b[1] = 13,
        &|b| b[2] = 7,
        &|b| b[3] = 2,
        &|b| b[first_slot] = 4,
        &|b| b[4..36].fill(0xff),
    ];
    for (case, change) in refused.iter().enumerate() {
        assert_eq!(changed(*change), Err(InvalidNotePath), "case {case}");
    }
    // Another side, slot or sibling climbs to another root.
    let note_id = Fr::from(1201_u32);
    let root = path.root(note_id);
    for at in [3, first_slot, bytes.len() - 1] {
        let other = changed(&|b| b[at] ^= 1).unwrap();
        assert_ne!(other.root(note_id), root, "byte {at}");
    }
    assert_eq!(MAX_NOTES, (1 << 30) - 1);
}
