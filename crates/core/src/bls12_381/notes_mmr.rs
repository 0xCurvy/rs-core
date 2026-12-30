//! The v4 pool's notes tree: an append-only tree of note ids with the roots and
//! inclusion paths of every note count it has had.
//!
//! Notes fill blocks of 64, each a binary tree. Full blocks fold into 4-ary trees
//! and those into one value. The unfinished block's complete subtrees, its peaks,
//! are chained onto that value, largest first.
//!
//! | Node | Hash |
//! |---|---|
//! | inside a block or a peak | `P2[NODE](left, right)` |
//! | over blocks: four children, or a level's trees, the fold of the levels below, then zeros | `P4[UPPER](…)` |
//! | a peak chained on | `P2[CHAIN](value so far, peak)` |
//!
//! `P2[tag]` and `P4[tag]` are Poseidon with the tag, not 0, as the first element of its
//! initial state ([`poseidon_tagged`]). A tag is `SHA-256(label) mod r` of
//! `curvy.notes.node.v1`, `curvy.notes.upper.v1` or `curvy.notes.chain.v1`. A leaf is
//! the note id itself.
//!
//! [`NotesMmr`] holds the root of every full block and the note ids of the blocks
//! its paths need. A path needs the note ids of the block its note is in, and of the
//! block the root's note count ends in.
//!
//! ## Storing a tree
//!
//! Store [`NotesMmr::block_roots`], the note ids of the unfinished block
//! ([`NotesMmr::note_ids`] of block `note_count / 64`), and the note ids of every held
//! block ([`NotesMmr::held_blocks`]). To restore, call [`NotesMmr::from_blocks`] and
//! [`NotesMmr::add_block`] for each held block. A tree restored without them gives every
//! root, and [`NotesMmrError::MissingBlock`] for the path of a note in a full block.
//!
//! When a reorganisation removes notes, restore the tree from the block roots before the
//! removed notes and the note ids that remain in the block after them, and append the new
//! notes.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use ark_ff::Zero;

use super::field::{Fr, fr_from_be_32_checked, fr_to_be_32};
use super::hash_ownership::domain_tag;
use super::poseidon_tagged;

/// Notes in a full block.
pub const BLOCK_NOTES: u32 = 1 << BLOCK_HEIGHT;
/// The most notes the tree holds.
pub const MAX_NOTES: u32 = (1 << 30) - 1;
/// The most steps of a path inside a block, and on the chain.
pub const BLOCK_HEIGHT: usize = 6;
/// The most steps of a path over blocks.
pub const UPPER_LEVELS: usize = 12;

const ARITY: u32 = 4;

/// The tags of the three kinds of node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeTags {
    /// `curvy.notes.node.v1`.
    pub node: Fr,
    /// `curvy.notes.upper.v1`.
    pub upper: Fr,
    /// `curvy.notes.chain.v1`.
    pub chain: Fr,
}

static TAGS: LazyLock<NodeTags> = LazyLock::new(|| NodeTags {
    node: domain_tag("curvy.notes.node.v1"),
    upper: domain_tag("curvy.notes.upper.v1"),
    chain: domain_tag("curvy.notes.chain.v1"),
});

/// The tags of the three kinds of node.
pub fn node_tags() -> NodeTags {
    *TAGS
}

fn node(left: Fr, right: Fr) -> Fr {
    poseidon_tagged(TAGS.node, &[left, right])
}

fn upper(children: [Fr; 4]) -> Fr {
    poseidon_tagged(TAGS.upper, &children)
}

fn chain(value: Fr, peak: Fr) -> Fr {
    poseidon_tagged(TAGS.chain, &[value, peak])
}

/// Why a call on [`NotesMmr`] was refused. The tree is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotesMmrError {
    /// A note id is 0.
    ZeroNoteId,
    /// The notes would pass [`MAX_NOTES`].
    Full,
    /// The tree never had this note count.
    UnknownCount(u32),
    /// The note is not among the notes of the root's count.
    UnknownLeaf(u32),
    /// The note ids of this block are not held; [`NotesMmr::add_block`] adds them.
    MissingBlock(u32),
    /// The note ids do not give the root of this block, or it is not a full block.
    WrongBlock(u32),
    /// An unfinished block has 64 notes or more.
    UnfinishedBlock,
}

impl fmt::Display for NotesMmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroNoteId => f.write_str("a note id is 0"),
            Self::Full => f.write_str("the notes tree is full"),
            Self::UnknownCount(count) => write!(f, "the notes tree never had {count} notes"),
            Self::UnknownLeaf(leaf) => write!(f, "note {leaf} is not under this root"),
            Self::MissingBlock(block) => write!(f, "the note ids of block {block} are not held"),
            Self::WrongBlock(block) => write!(f, "the note ids are not those of block {block}"),
            Self::UnfinishedBlock => f.write_str("an unfinished block has at most 63 notes"),
        }
    }
}

impl std::error::Error for NotesMmrError {}

impl NotesMmrError {
    /// The stable name of the reason, which the JavaScript binding gives as `code`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ZeroNoteId => "zero-note-id",
            Self::Full => "full",
            Self::UnknownCount(_) => "unknown-count",
            Self::UnknownLeaf(_) => "unknown-leaf",
            Self::MissingBlock(_) => "missing-block",
            Self::WrongBlock(_) => "wrong-block",
            Self::UnfinishedBlock => "unfinished-block",
        }
    }
}

/// A step with one sibling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BinaryStep {
    /// Whether the path's node is the right input.
    pub(super) node_is_right: bool,
    /// The other input.
    pub(super) sibling: Fr,
}

/// A step with three siblings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct UpperStep {
    /// The input the path's node takes, 0 to 3.
    pub(super) slot: u8,
    /// The other inputs, in order.
    pub(super) siblings: [Fr; 3],
}

impl UpperStep {
    /// The step of the child in `slot` of `children`.
    fn new(slot: u32, children: [Fr; 4]) -> Self {
        let mut siblings = [Fr::zero(); 3];
        let others = (0..ARITY).filter(|k| *k != slot);
        for (sibling, k) in siblings.iter_mut().zip(others) {
            *sibling = children[k as usize];
        }
        Self {
            slot: slot as u8,
            siblings,
        }
    }

    /// The four inputs with `value` in the path's slot.
    pub(super) fn children(&self, value: Fr) -> [Fr; 4] {
        let [a, b, c] = self.siblings;
        match self.slot {
            0 => [value, a, b, c],
            1 => [a, value, b, c],
            2 => [a, b, value, c],
            _ => [a, b, c, value],
        }
    }
}

/// The steps from a note id to a root, each run from the note upwards. Made by
/// [`NotesMmr::path`] or [`NotePath::from_bytes`], so it always fits the circuits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotePath {
    /// Steps inside the note's block or peak, at most [`BLOCK_HEIGHT`].
    pub(super) node: Vec<BinaryStep>,
    /// Steps over blocks, at most [`UPPER_LEVELS`].
    pub(super) upper: Vec<UpperStep>,
    /// Steps on the chain of peaks, at most [`BLOCK_HEIGHT`].
    pub(super) chain: Vec<BinaryStep>,
}

/// Bytes that are not a [`NotePath`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidNotePath;

impl fmt::Display for InvalidNotePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bytes are not a note path")
    }
}

impl std::error::Error for InvalidNotePath {}

impl NotePath {
    /// The root this path climbs to from `note_id`. Trust a path only when it is a
    /// root the pool holds.
    pub fn root(&self, note_id: Fr) -> Fr {
        let binary = |hash: fn(Fr, Fr) -> Fr| {
            move |value: Fr, step: &BinaryStep| {
                if step.node_is_right {
                    hash(step.sibling, value)
                } else {
                    hash(value, step.sibling)
                }
            }
        };
        let block = self.node.iter().fold(note_id, binary(node));
        let above = |value, step: &UpperStep| upper(step.children(value));
        let high = self.upper.iter().fold(block, above);
        self.chain.iter().fold(high, binary(chain))
    }

    /// The path's bytes: the number of node, upper and chain steps, one byte each,
    /// then the steps in that order. A node or chain step is a side byte, 1 when
    /// the path's node is the right input, and the sibling; an upper step is a slot
    /// byte and its three siblings. A sibling is 32 big-endian bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![
            self.node.len() as u8,
            self.upper.len() as u8,
            self.chain.len() as u8,
        ];
        let binary = |out: &mut Vec<u8>, steps: &[BinaryStep]| {
            for step in steps {
                out.push(u8::from(step.node_is_right));
                out.extend_from_slice(&fr_to_be_32(&step.sibling));
            }
        };
        binary(&mut out, &self.node);
        for step in &self.upper {
            out.push(step.slot);
            for sibling in &step.siblings {
                out.extend_from_slice(&fr_to_be_32(sibling));
            }
        }
        binary(&mut out, &self.chain);
        out
    }

    /// Reads [`NotePath::to_bytes`]. Refuses a run that is too long, a side above
    /// 1, a slot above 3, a sibling that is not canonical and any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidNotePath> {
        let (&[node, upper, chain], mut rest) = bytes.split_first_chunk().ok_or(InvalidNotePath)?;
        let (node, upper, chain) = (usize::from(node), usize::from(upper), usize::from(chain));
        if node > BLOCK_HEIGHT || upper > UPPER_LEVELS || chain > BLOCK_HEIGHT {
            return Err(InvalidNotePath);
        }
        let path = Self {
            node: read_steps(&mut rest, node, read_binary)?,
            upper: read_steps(&mut rest, upper, read_upper)?,
            chain: read_steps(&mut rest, chain, read_binary)?,
        };
        if rest.is_empty() {
            Ok(path)
        } else {
            Err(InvalidNotePath)
        }
    }
}

fn read_steps<T>(
    rest: &mut &[u8],
    count: usize,
    read: fn(&mut &[u8]) -> Option<T>,
) -> Result<Vec<T>, InvalidNotePath> {
    (0..count)
        .map(|_| read(rest).ok_or(InvalidNotePath))
        .collect()
}

fn read_byte(rest: &mut &[u8], max: u8) -> Option<u8> {
    let (&byte, tail) = rest.split_first()?;
    *rest = tail;
    (byte <= max).then_some(byte)
}

fn read_field(rest: &mut &[u8]) -> Option<Fr> {
    let (value, tail) = rest.split_first_chunk::<32>()?;
    *rest = tail;
    fr_from_be_32_checked(value)
}

fn read_binary(rest: &mut &[u8]) -> Option<BinaryStep> {
    Some(BinaryStep {
        node_is_right: read_byte(rest, 1)? == 1,
        sibling: read_field(rest)?,
    })
}

fn read_upper(rest: &mut &[u8]) -> Option<UpperStep> {
    Some(UpperStep {
        slot: read_byte(rest, 3)?,
        siblings: [read_field(rest)?, read_field(rest)?, read_field(rest)?],
    })
}

/// The root of a complete binary tree over `leaves`, a power of two of them.
fn binary_root(leaves: &[Fr]) -> Fr {
    let mut row = leaves.to_vec();
    while row.len() > 1 {
        row = parents(&row);
    }
    row[0]
}

fn parents(row: &[Fr]) -> Vec<Fr> {
    let (pairs, _) = row.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[left, right]| node(left, right))
        .collect()
}

/// The steps from the leaf at `position` to the root of the complete binary tree
/// over `leaves`.
fn binary_steps(leaves: &[Fr], mut position: usize) -> Vec<BinaryStep> {
    let mut row = leaves.to_vec();
    let mut steps = Vec::new();
    while row.len() > 1 {
        steps.push(BinaryStep {
            node_is_right: position % 2 == 1,
            sibling: row[position ^ 1],
        });
        row = parents(&row);
        position /= 2;
    }
    steps
}

/// The peaks of an unfinished block, largest first, as ranges of its notes.
fn peak_ranges(notes: usize) -> impl Iterator<Item = std::ops::Range<usize>> {
    (0..BLOCK_HEIGHT)
        .rev()
        .filter(move |height| notes >> height & 1 == 1)
        .scan(0, |first, height| {
            let range = *first..*first + (1 << height);
            *first = range.end;
            Some(range)
        })
}

/// The pool's notes tree, as a wallet or a monitor keeps it.
#[derive(Clone, Debug, Default)]
pub struct NotesMmr {
    /// `levels[u][i]` is the root of the `i`-th complete tree of `4^u` blocks.
    /// Level 0 holds the root of every full block.
    levels: Vec<Vec<Fr>>,
    /// The note ids of the unfinished block.
    unfinished: Vec<Fr>,
    /// The note ids of full blocks, by block.
    held: BTreeMap<u32, Vec<Fr>>,
}

impl NotesMmr {
    /// An empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// The tree with these full blocks, by their roots in order, and the note ids
    /// of the unfinished block after them. It holds the note ids of no full block: add
    /// those of the account's own notes with [`NotesMmr::add_block`] before asking for
    /// their paths.
    /// The roots are the caller's to check: compare [`NotesMmr::root_at`] with a
    /// root the pool holds.
    pub fn from_blocks(block_roots: &[Fr], unfinished: &[Fr]) -> Result<Self, NotesMmrError> {
        if unfinished.len() >= BLOCK_NOTES as usize {
            return Err(NotesMmrError::UnfinishedBlock);
        }
        let notes = (block_roots.len() as u64) * u64::from(BLOCK_NOTES) + unfinished.len() as u64;
        if notes > u64::from(MAX_NOTES) {
            return Err(NotesMmrError::Full);
        }
        let mut tree = Self::new();
        for &root in block_roots {
            tree.push_block(root);
        }
        tree.append(unfinished)?;
        Ok(tree)
    }

    /// The number of notes.
    pub fn note_count(&self) -> u32 {
        self.full_blocks() * BLOCK_NOTES + self.unfinished.len() as u32
    }

    /// The root of every full block, in order.
    pub fn block_roots(&self) -> &[Fr] {
        self.levels.first().map_or(&[], Vec::as_slice)
    }

    fn full_blocks(&self) -> u32 {
        self.block_roots().len() as u32
    }

    /// Appends note ids in order and returns the leaf index of the first. The pool
    /// skips an empty note slot, so 0 is no note id. The note ids of a block that
    /// fills stay held until [`NotesMmr::drop_block`].
    pub fn append(&mut self, note_ids: &[Fr]) -> Result<u32, NotesMmrError> {
        let first = self.note_count();
        if note_ids.len() as u64 > u64::from(MAX_NOTES - first) {
            return Err(NotesMmrError::Full);
        }
        if note_ids.iter().any(Zero::is_zero) {
            return Err(NotesMmrError::ZeroNoteId);
        }
        for &note_id in note_ids {
            self.unfinished.push(note_id);
            if self.unfinished.len() == BLOCK_NOTES as usize {
                let notes = std::mem::take(&mut self.unfinished);
                let block = self.full_blocks();
                self.push_block(binary_root(&notes));
                self.held.insert(block, notes);
            }
        }
        Ok(first)
    }

    /// Adds a full block's root and every tree over blocks that it completes.
    fn push_block(&mut self, root: Fr) {
        let mut value = root;
        for level in 0.. {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            let row = &mut self.levels[level];
            row.push(value);
            let (groups, []) = row.as_chunks::<4>() else {
                break;
            };
            value = upper(*groups.last().expect("a complete group"));
        }
    }

    /// The note ids of `block` that the tree holds: up to 64, fewer in the
    /// unfinished block, `None` for a block it does not hold.
    pub fn note_ids(&self, block: u32) -> Option<&[Fr]> {
        if block == self.full_blocks() {
            Some(&self.unfinished)
        } else {
            self.held.get(&block).map(Vec::as_slice)
        }
    }

    /// Holds the 64 note ids of a full block, after checking them against its root.
    pub fn add_block(&mut self, block: u32, note_ids: &[Fr]) -> Result<(), NotesMmrError> {
        let root = self.block_roots().get(block as usize);
        let full = note_ids.len() == BLOCK_NOTES as usize;
        if note_ids.iter().any(Zero::is_zero) {
            return Err(NotesMmrError::ZeroNoteId);
        }
        if !full || root != Some(&binary_root(note_ids)) {
            return Err(NotesMmrError::WrongBlock(block));
        }
        self.held.insert(block, note_ids.to_vec());
        Ok(())
    }

    /// The full blocks whose note ids the tree holds, in order.
    pub fn held_blocks(&self) -> impl Iterator<Item = u32> + '_ {
        self.held.keys().copied()
    }

    /// Drops the note ids of a full block, and returns whether the tree held them.
    /// Keep the blocks of the account's own notes, and the blocks that the note
    /// counts of the roots it may name end in.
    pub fn drop_block(&mut self, block: u32) -> bool {
        self.held.remove(&block).is_some()
    }

    /// The root when the tree had `count` notes; 0 for an empty tree.
    pub fn root_at(&self, count: u32) -> Result<Fr, NotesMmrError> {
        let (blocks, last) = self.at(count)?;
        let high = self.fold(blocks, u32::MAX);
        Ok(peak_ranges(last.len())
            .fold(high, |value, range| chain(value, binary_root(&last[range]))))
    }

    /// The number of full blocks among the first `count` notes, and the notes after
    /// them.
    fn at(&self, count: u32) -> Result<(u32, &[Fr]), NotesMmrError> {
        if count > self.note_count() {
            return Err(NotesMmrError::UnknownCount(count));
        }
        let (block, notes) = (count / BLOCK_NOTES, (count % BLOCK_NOTES) as usize);
        if notes == 0 {
            return Ok((block, &[]));
        }
        let last = self
            .note_ids(block)
            .ok_or(NotesMmrError::MissingBlock(block))?;
        Ok((block, &last[..notes]))
    }

    /// The complete trees of `4^level` blocks among the first `blocks` blocks that
    /// no larger tree covers.
    fn trees(&self, blocks: u32, level: usize) -> &[Fr] {
        let end = blocks as usize >> (2 * level);
        self.levels
            .get(level)
            .map_or(&[], |row| &row[end - end % ARITY as usize..end])
    }

    /// The fold of the levels below `level`, over the first `blocks` blocks.
    fn fold(&self, blocks: u32, level: u32) -> Fr {
        let levels = self.levels.len().min(level as usize);
        (0..levels).fold(Fr::zero(), |below, level| match self.trees(blocks, level) {
            [] => below,
            trees => upper(row(trees, below)),
        })
    }

    /// The path of the note at `leaf` to [`NotesMmr::root_at`] of `count`. It needs
    /// the note ids of the note's block and of the block `count` ends in.
    pub fn path(&self, leaf: u32, count: u32) -> Result<NotePath, NotesMmrError> {
        let (blocks, last) = self.at(count)?;
        if leaf >= count {
            return Err(NotesMmrError::UnknownLeaf(leaf));
        }
        let (block, position) = (leaf / BLOCK_NOTES, (leaf % BLOCK_NOTES) as usize);
        let peak = |range| BinaryStep {
            node_is_right: false,
            sibling: binary_root(&last[range]),
        };
        if block < blocks {
            let notes = self
                .note_ids(block)
                .ok_or(NotesMmrError::MissingBlock(block))?;
            return Ok(NotePath {
                node: binary_steps(notes, position),
                upper: self.upper_steps(block, blocks),
                chain: peak_ranges(last.len()).map(peak).collect(),
            });
        }
        let mut path = NotePath::default();
        let mut value = self.fold(blocks, u32::MAX);
        for range in peak_ranges(last.len()) {
            if !path.chain.is_empty() {
                path.chain.push(peak(range));
            } else if range.contains(&position) {
                path.node = binary_steps(&last[range.clone()], position - range.start);
                path.chain.push(BinaryStep {
                    node_is_right: true,
                    sibling: value,
                });
            } else {
                value = chain(value, binary_root(&last[range]));
            }
        }
        Ok(path)
    }

    /// The steps from the root of `block` to the fold of the first `blocks` blocks.
    fn upper_steps(&self, block: u32, blocks: u32) -> Vec<UpperStep> {
        // The level of the largest complete tree that covers the block.
        let home = (0..)
            .find(|level| {
                let in_row = |blocks: u32| blocks >> (2 * level + 2);
                in_row(block) == in_row(blocks)
            })
            .expect("no block index is above 2^32");
        let mut steps = Vec::new();
        for level in 0..home {
            let position = block as usize >> (2 * level);
            let (groups, _) = self.levels[level].as_chunks::<4>();
            let slot = position % ARITY as usize;
            steps.push(UpperStep::new(
                slot as u32,
                groups[position / ARITY as usize],
            ));
        }
        let below = self.fold(blocks, home as u32);
        let slot = (block >> (2 * home)) % ARITY;
        steps.push(UpperStep::new(slot, row(self.trees(blocks, home), below)));
        for level in home + 1..self.levels.len() {
            let trees = self.trees(blocks, level);
            if !trees.is_empty() {
                steps.push(UpperStep::new(trees.len() as u32, row(trees, Fr::zero())));
            }
        }
        steps
    }
}

/// `trees`, at most three, then the fold of the levels below them, then zeros.
fn row(trees: &[Fr], below: Fr) -> [Fr; 4] {
    let mut row = [Fr::zero(); 4];
    row[..trees.len()].copy_from_slice(trees);
    row[trees.len()] = below;
    row
}
