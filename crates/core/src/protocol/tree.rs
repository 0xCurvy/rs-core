//! Incremental Merkle trees (arity 2, Poseidon node hash, empty leaf zero), over
//! any [`ProtocolField`].
//!
//! [`Imt`] is the incremental tree; [`IndexedMerkleTree`] and
//! [`OrderedMerkleTree`] wrap it with a reverse leaf index and a duplicate
//! policy; [`NotesFrontier`] keeps only the append frontier;
//! [`ShardedNotesTree`] keeps the live shard, the completed shard roots and the
//! paths of owned notes.
//!
//! The sharded tree cuts the depth-30 tree at `shard_height`: leaves below the
//! cut live in fixed `2^shard_height`-leaf shards, and the cap above is a small
//! tree over the completed shard roots. With zero padding its root and proofs
//! equal the flat tree's over the same leaves. The stateless [`sharded_root`]
//! and [`sharded_witness`] compute the same values from a leaf list.
//!
//! Persisted snapshots carry the field's [`ProtocolField::SNAPSHOT_FIELD_ID`]:
//! a snapshot of one field is refused by a reader of another.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

#[cfg(feature = "parallel")]
use rayon::prelude::*;

use super::field::{ProtocolField, from_be_32_checked, to_be_32};

/// Failure while mutating or restoring an incremental/sharded tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeError {
    InvalidGeometry { depth: usize, shard_height: usize },
    CapacityOverflow { depth: usize },
    TreeFull { depth: usize },
    DuplicateLeaf,
    LeafNotFound,
    LeafIndexOutOfRange { index: usize, leaf_count: usize },
    DuplicateOwnedLeaf { leaf_index: usize },
    OwnedLeafMismatch { leaf_index: usize },
    NoteNotMarked,
    NoteAlreadyCompleted { shard_index: usize },
    ShardNotCompleted { shard_index: usize },
    InvalidSiblingCount { expected: usize, actual: usize },
    WitnessRootMismatch { shard_index: usize },
    InvalidSnapshot(String),
    RewindBeforeCompleted { minimum: usize, requested: usize },
    NonCanonicalField,
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGeometry {
                depth,
                shard_height,
            } => {
                write!(
                    f,
                    "sharded tree: shard height must be in (0, {depth}); got {shard_height}"
                )
            }
            Self::CapacityOverflow { depth } => write!(
                f,
                "tree: depth {depth} does not fit this platform's index type"
            ),
            Self::TreeFull { depth } => write!(f, "tree: depth-{depth} tree is full"),
            Self::DuplicateLeaf => write!(f, "tree: leaf already exists"),
            Self::LeafNotFound => write!(f, "tree: leaf not found"),
            Self::LeafIndexOutOfRange { index, leaf_count } => {
                write!(
                    f,
                    "tree: leaf index {index} is out of range for {leaf_count} leaves"
                )
            }
            Self::DuplicateOwnedLeaf { leaf_index } => {
                write!(
                    f,
                    "sharded tree: more than one owned note is assigned to leaf {leaf_index}"
                )
            }
            Self::OwnedLeafMismatch { leaf_index } => {
                write!(
                    f,
                    "sharded tree: owned note does not match leaf {leaf_index}"
                )
            }
            Self::NoteNotMarked => write!(f, "sharded tree: note is not marked"),
            Self::NoteAlreadyCompleted { shard_index } => {
                write!(
                    f,
                    "sharded tree: note is in completed shard {shard_index}; adopt a frozen witness"
                )
            }
            Self::ShardNotCompleted { shard_index } => {
                write!(f, "sharded tree: shard {shard_index} is not completed")
            }
            Self::InvalidSiblingCount { expected, actual } => {
                write!(
                    f,
                    "sharded tree: expected {expected} within-shard siblings, got {actual}"
                )
            }
            Self::WitnessRootMismatch { shard_index } => {
                write!(
                    f,
                    "sharded tree: witness does not hash to shard {shard_index}'s root"
                )
            }
            Self::InvalidSnapshot(message) => {
                write!(f, "sharded tree: invalid snapshot: {message}")
            }
            Self::RewindBeforeCompleted { minimum, requested } => write!(
                f,
                "sharded tree: cannot rewind completed shards in place (minimum {minimum}, requested {requested}); restore a checkpoint",
            ),
            Self::NonCanonicalField => {
                write!(f, "tree: value is not a canonical 32-byte field element")
            }
        }
    }
}

impl std::error::Error for TreeError {}

/// A depth-`d` inclusion proof: `siblings[level]` is the single sibling at each
/// level (arity 2), `index` is the leaf's global position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof<F: ProtocolField> {
    pub leaf: F,
    pub index: usize,
    pub siblings: Vec<F>,
    pub root: F,
}

/// Depth of the production Curvy notes tree.
pub const NOTES_TREE_DEPTH: usize = 30;

/// Shard height of the production Curvy notes tree: a shard covers `2^14` leaves.
pub const NOTES_SHARD_HEIGHT: usize = 14;

/// Leaves per completed shard in the production notes tree (`1 << NOTES_SHARD_HEIGHT`).
pub const NOTES_SHARD_SIZE: usize = 1 << NOTES_SHARD_HEIGHT;

/// Schema version of the persisted notes-tree state. Bump only when the
/// persisted layout changes in a way that invalidates stored checkpoints.
pub const NOTES_TREE_VERSION: u32 = 1;

/// Largest depth served from the precomputed zero-root table. Every tree this
/// crate can construct is covered: `tree_capacity` rejects depths whose
/// `1 << depth` does not fit a `usize`.
pub(crate) const MAX_CACHED_ZERO_DEPTH: usize = 64;

/// `Z[h]` = root of an all-empty subtree of height `h` (`Z[0] = 0`), for `h` in
/// `0..=depth`. `Z[depth]` is the empty-tree root.
///
/// `zero_roots_from` is a pure recurrence in which `z[i]` depends only on
/// `z[i - 1]`, so the table for any depth is a prefix of the table for a larger
/// depth. Each field serves every depth from one table, computed once: the call
/// copies a prefix and hashes nothing.
pub fn zero_roots<F: ProtocolField>(depth: usize) -> Vec<F> {
    match F::zero_root_table().get(..=depth) {
        Some(prefix) => prefix.to_vec(),
        None => zero_roots_from(depth, F::ZERO),
    }
}

/// Zero roots starting from a caller-supplied leaf-level zero.
pub fn zero_roots_from<F: ProtocolField>(depth: usize, zero_leaf: F) -> Vec<F> {
    let mut z = Vec::with_capacity(depth + 1);
    z.push(zero_leaf);
    for _ in 0..depth {
        let last = *z.last().unwrap();
        z.push(F::poseidon(&[last, last]));
    }
    z
}

/// Incremental Merkle Tree, arity 2, Poseidon(left, right) node hash.
#[derive(Clone)]
pub struct Imt<F: ProtocolField> {
    pub(crate) depth: usize,
    pub(crate) zero_leaf: F,
    pub(crate) zeroes: Vec<F>,     // zeroes[level], len depth
    pub(crate) nodes: Vec<Vec<F>>, // nodes[level], len depth + 1
}

impl<F: ProtocolField> Imt<F> {
    /// An empty tree of the given depth. `root()` is the empty-tree root `Z[depth]`.
    /// Panics if the capacity `2^depth` cannot fit in `usize`.
    pub fn new(depth: usize) -> Self {
        Self::new_with_zero(depth, F::ZERO)
    }

    /// An empty tree whose leaf-level zero is `zero_leaf`.
    ///
    /// The sharded tree uses this for its cap: an empty cap leaf represents an
    /// entire empty shard, so its zero is `Z[shard_height]`, not field zero.
    /// Panics if the capacity `2^depth` cannot fit in `usize`.
    pub fn new_with_zero(depth: usize, zero_leaf: F) -> Self {
        tree_capacity(depth).expect("imt: capacity overflow");
        let z = zero_roots_from(depth, zero_leaf);
        let mut nodes = vec![Vec::new(); depth + 1];
        // At depth zero, the root and the leaf row coincide. Keep that row
        // empty until insertion; root() supplies the empty-tree value.
        if depth != 0 {
            nodes[depth] = vec![z[depth]];
        }
        Self {
            depth,
            zero_leaf,
            zeroes: z[..depth].to_vec(),
            nodes,
        }
    }

    /// Bulk-build from an ordered leaf log (O(n) hashes), like the `IMT` constructor.
    /// Panics if the depth overflows or the leaves exceed the tree's capacity.
    pub fn from_leaves(depth: usize, leaves: &[F]) -> Self {
        Self::from_leaves_with_zero(depth, F::ZERO, leaves)
    }

    /// Bulk-build with a caller-supplied leaf-level zero value.
    /// Panics if the depth overflows or the leaves exceed the tree's capacity.
    pub fn from_leaves_with_zero(depth: usize, zero_leaf: F, leaves: &[F]) -> Self {
        let capacity = tree_capacity(depth).expect("imt: capacity overflow");
        assert!(leaves.len() <= capacity, "imt: tree is full");
        let mut t = Self::new_with_zero(depth, zero_leaf);
        if leaves.is_empty() {
            return t;
        }
        t.nodes[0] = leaves.to_vec();
        for level in 0..depth {
            t.nodes[level + 1] = build_parent_level(&t.nodes[level], t.zeroes[level]);
        }
        t
    }

    /// Append one leaf (incremental, O(depth) hashes). Produces the same tree as
    /// [`Self::from_leaves`] over the same leaf sequence.
    /// Panics before changing the tree if it is already full.
    pub fn insert(&mut self, leaf: F) {
        assert!(
            self.leaf_count() < self.capacity().expect("imt: capacity overflow"),
            "imt: tree is full"
        );
        let mut node = leaf;
        let mut index = self.nodes[0].len();
        for level in 0..self.depth {
            let pos = index % 2;
            let start = index - pos;
            // place `node` at nodes[level][index] (index == current len for an append)
            if index < self.nodes[level].len() {
                self.nodes[level][index] = node;
            } else {
                self.nodes[level].resize(index, self.zeroes[level]);
                self.nodes[level].push(node);
            }
            let left = self.nodes[level]
                .get(start)
                .copied()
                .unwrap_or(self.zeroes[level]);
            let right = self.nodes[level]
                .get(start + 1)
                .copied()
                .unwrap_or(self.zeroes[level]);
            node = F::poseidon(&[left, right]);
            index /= 2;
        }
        if self.nodes[self.depth].is_empty() {
            self.nodes[self.depth].push(node);
        } else {
            self.nodes[self.depth][0] = node;
        }
    }

    /// Append `leaves` in order, all or none, hashing each changed node once
    /// instead of one full path per leaf.
    ///
    /// Produces exactly the tree [`Self::insert`] produces one leaf at a time.
    /// Fails before changing the tree if the leaves do not fit.
    pub fn insert_many(&mut self, leaves: &[F]) -> Result<(), TreeError> {
        if leaves.len() > self.capacity()?.saturating_sub(self.leaf_count()) {
            return Err(TreeError::TreeFull { depth: self.depth });
        }
        if leaves.is_empty() {
            return Ok(());
        }
        let mut first = self.leaf_count();
        self.nodes[0].extend_from_slice(leaves);
        for level in 0..self.depth {
            // The nodes the batch changes on the level above are one run, from
            // the parent of the first new node here to the last parent. The run
            // starts at an even child, so its children pair up exactly as
            // `from_leaves` pairs them, a missing right child reading as zero.
            first >>= 1;
            let parents = build_parent_level(&self.nodes[level][2 * first..], self.zeroes[level]);
            let row = &mut self.nodes[level + 1];
            row.truncate(first);
            row.extend(parents);
        }
        Ok(())
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn leaf_count(&self) -> usize {
        self.nodes[0].len()
    }

    pub fn capacity(&self) -> Result<usize, TreeError> {
        tree_capacity(self.depth)
    }

    pub fn leaf(&self, index: usize) -> Option<F> {
        self.nodes[0].get(index).copied()
    }

    /// Replace an existing leaf and re-hash only its path to the root.
    pub fn update(&mut self, index: usize, leaf: F) -> Result<(), TreeError> {
        let leaf_count = self.leaf_count();
        if index >= leaf_count {
            return Err(TreeError::LeafIndexOutOfRange { index, leaf_count });
        }

        self.nodes[0][index] = leaf;
        let mut node_index = index;
        for level in 0..self.depth {
            let pair_start = node_index & !1;
            let left = self.nodes[level]
                .get(pair_start)
                .copied()
                .unwrap_or(self.zeroes[level]);
            let right = self.nodes[level]
                .get(pair_start + 1)
                .copied()
                .unwrap_or(self.zeroes[level]);
            node_index >>= 1;
            self.nodes[level + 1][node_index] = F::poseidon(&[left, right]);
        }
        Ok(())
    }

    /// Drop a suffix of leaves and bulk-rebuild the remaining tree.
    pub fn truncate(&mut self, leaf_count: usize) -> Result<(), TreeError> {
        let current = self.leaf_count();
        if leaf_count > current {
            return Err(TreeError::LeafIndexOutOfRange {
                index: leaf_count,
                leaf_count: current,
            });
        }
        let leaves = self.nodes[0][..leaf_count].to_vec();
        *self = Self::from_leaves_with_zero(self.depth, self.zero_leaf, &leaves);
        Ok(())
    }

    pub fn root(&self) -> F {
        if self.depth == 0 && self.nodes[0].is_empty() {
            self.zero_leaf
        } else {
            self.nodes[self.depth][0]
        }
    }

    /// The left-hand node at each level where the next free leaf's path turns
    /// right, and zero where it turns left (`depth` values, bottom→top).
    ///
    /// These are that leaf's siblings at the levels where they are already
    /// fixed: everything to its left is complete, everything to its right is
    /// empty. Appending a run of leaves from there needs nothing else from the
    /// tree, which is what the calldata-bound pending-notes circuit takes as its
    /// `frontier` input.
    pub fn next_leaf_frontier(&self) -> Result<Vec<F>, TreeError> {
        let index = self.leaf_count();
        if index >= self.capacity()? {
            return Err(TreeError::TreeFull { depth: self.depth });
        }
        Ok((0..self.depth)
            .map(|level| {
                let position = index >> level;
                if position & 1 == 1 {
                    self.nodes[level][position - 1]
                } else {
                    F::ZERO
                }
            })
            .collect())
    }

    /// Inclusion proof for the leaf at `index` (`depth` siblings, bottom→top).
    pub fn create_proof(&self, index: usize) -> InclusionProof<F> {
        assert!(index < self.nodes[0].len(), "imt: leaf index out of range");
        let leaf = self.nodes[0][index];
        let mut siblings = Vec::with_capacity(self.depth);
        let mut idx = index;
        for level in 0..self.depth {
            let sib_i = if idx.is_multiple_of(2) {
                idx + 1
            } else {
                idx - 1
            };
            let sib = self.nodes[level]
                .get(sib_i)
                .copied()
                .unwrap_or(self.zeroes[level]);
            siblings.push(sib);
            idx /= 2;
        }
        InclusionProof {
            leaf,
            index,
            siblings,
            root: self.root(),
        }
    }
}

const FRONTIER_SNAPSHOT_MAGIC: &[u8; 8] = b"CVYFRONT";
const FRONTIER_SNAPSHOT_VERSION: u8 = 1;
const FRONTIER_SNAPSHOT_HEADER_LEN: usize = 24;

/// A completed fixed-height subtree emitted while appending to [`NotesFrontier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedShard<F: ProtocolField> {
    pub shard_index: usize,
    pub root: F,
}

/// Result of one append to [`NotesFrontier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontierAppend<F: ProtocolField> {
    pub leaf_index: usize,
    pub completed_shard: Option<CompletedShard<F>>,
}

/// Constant-space append frontier.
///
/// Unlike [`ShardedNotesTree`], this type retains no leaves, cap, reverse index,
/// or owned-note witnesses. `frontier[level]` is the completed subtree covering
/// the rightmost set bit of `leaf_count`; the optional slot at `depth` holds the
/// root only when the tree is completely full. A depth-30 snapshot is at most
/// 1,015 bytes and is therefore cheap to persist once per hot block for reorg
/// rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotesFrontier<F: ProtocolField> {
    depth: usize,
    shard_height: usize,
    shard_size: usize,
    leaf_count: usize,
    frontier: Vec<Option<F>>,
    zeroes: Vec<F>,
}

impl<F: ProtocolField> NotesFrontier<F> {
    pub fn new(depth: usize, shard_height: usize) -> Result<Self, TreeError> {
        if shard_height == 0 || shard_height >= depth {
            return Err(TreeError::InvalidGeometry {
                depth,
                shard_height,
            });
        }
        let shard_size = tree_capacity(shard_height)?;
        tree_capacity(depth)?;
        Ok(Self {
            depth,
            shard_height,
            shard_size,
            leaf_count: 0,
            frontier: vec![None; depth + 1],
            zeroes: zero_roots(depth),
        })
    }

    /// An empty frontier with the production notes-tree geometry
    /// ([`NOTES_TREE_DEPTH`] / [`NOTES_SHARD_HEIGHT`]).
    ///
    /// Infallible: the protocol geometry is a compile-time constant that
    /// [`NotesFrontier::new`] accepts, which `production_geometry_is_valid`
    /// asserts.
    pub fn production() -> Self {
        Self::new(NOTES_TREE_DEPTH, NOTES_SHARD_HEIGHT)
            .expect("production notes-tree geometry is valid")
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn shard_height(&self) -> usize {
        self.shard_height
    }

    pub fn shard_size(&self) -> usize {
        self.shard_size
    }

    pub fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    /// Number of *completed* shards: `leaf_count >> shard_height`.
    ///
    /// A partially filled trailing shard is not counted, so this is exactly the
    /// number of shard roots emitted by [`NotesFrontier::append`] so far.
    pub fn shard_count(&self) -> usize {
        self.leaf_count >> self.shard_height
    }

    /// The depth-`depth` root using the protocol's recursive zero padding.
    pub fn root(&self) -> F {
        let capacity = tree_capacity(self.depth).unwrap_or(usize::MAX);
        if self.leaf_count == capacity {
            return self.frontier[self.depth].unwrap_or(self.zeroes[self.depth]);
        }

        let mut node = self.zeroes[0];
        let mut occupied = self.leaf_count;
        for level in 0..self.depth {
            node = if occupied & 1 == 1 {
                let left = self.frontier[level].unwrap_or(self.zeroes[level]);
                F::poseidon(&[left, node])
            } else {
                F::poseidon(&[node, self.zeroes[level]])
            };
            occupied >>= 1;
        }
        node
    }

    /// Append one leaf in O(depth), returning an emitted shard root exactly when
    /// this leaf completes a `2^shard_height` subtree.
    pub fn append(&mut self, leaf: F) -> Result<FrontierAppend<F>, TreeError> {
        let capacity = tree_capacity(self.depth)?;
        if self.leaf_count >= capacity {
            return Err(TreeError::TreeFull { depth: self.depth });
        }

        let leaf_index = self.leaf_count;
        let mut cursor = leaf_index;
        let mut node = leaf;
        let mut completed_shard = None;

        for level in 0..=self.depth {
            if cursor & 1 == 0 {
                self.frontier[level] = Some(node);
                break;
            }

            let left = self.frontier[level].take().ok_or_else(|| {
                TreeError::InvalidSnapshot(format!(
                    "frontier level {level} is empty for occupied leaf-count bit",
                ))
            })?;
            node = F::poseidon(&[left, node]);
            cursor >>= 1;

            if level + 1 == self.shard_height {
                completed_shard = Some(CompletedShard {
                    shard_index: leaf_index >> self.shard_height,
                    root: node,
                });
            }
        }

        self.leaf_count += 1;
        Ok(FrontierAppend {
            leaf_index,
            completed_shard,
        })
    }

    /// Append a packed logical batch atomically with respect to capacity checks.
    /// Only completed shard descriptors are returned; leaf indices remain dense
    /// from the pre-append `leaf_count`.
    pub fn append_many(&mut self, leaves: &[F]) -> Result<Vec<CompletedShard<F>>, TreeError> {
        let capacity = tree_capacity(self.depth)?;
        if leaves.len() > capacity.saturating_sub(self.leaf_count) {
            return Err(TreeError::TreeFull { depth: self.depth });
        }

        let mut completed = Vec::new();
        for leaf in leaves {
            if let Some(shard) = self.append(*leaf)?.completed_shard {
                completed.push(shard);
            }
        }
        Ok(completed)
    }

    /// Append one leaf and return its inclusion siblings in the tree as it
    /// stands right after the append (`depth` values, bottom to top).
    ///
    /// A leaf that has just been appended has only completed subtrees to its
    /// left and only empty ones to its right, so its path is this frontier and
    /// the zero roots: no earlier leaf is needed. A prover that only ever
    /// appends can therefore hold the frontier instead of the tree. The
    /// siblings equal those of [`Imt::create_proof`] for the same leaf in the
    /// same tree.
    pub fn append_with_siblings(
        &mut self,
        leaf: F,
    ) -> Result<(FrontierAppend<F>, Vec<F>), TreeError> {
        let leaf_index = self.leaf_count;
        let siblings = (0..self.depth)
            .map(|level| {
                if (leaf_index >> level) & 1 == 0 {
                    return Ok(self.zeroes[level]);
                }
                self.frontier[level].ok_or_else(|| {
                    TreeError::InvalidSnapshot(format!(
                        "frontier level {level} is empty for occupied leaf-count bit",
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let appended = self.append(leaf)?;
        Ok((appended, siblings))
    }

    /// The left-hand node at each level where the next free leaf's path turns
    /// right, and zero where it turns left (`depth` values, bottom→top): the
    /// stored subtrees, read where `leaf_count` has a set bit. Equal to
    /// [`Imt::next_leaf_frontier`] for the same tree.
    pub fn next_leaf_frontier(&self) -> Result<Vec<F>, TreeError> {
        let capacity = tree_capacity(self.depth)?;
        if self.leaf_count >= capacity {
            return Err(TreeError::TreeFull { depth: self.depth });
        }
        (0..self.depth)
            .map(|level| {
                if (self.leaf_count >> level) & 1 == 0 {
                    return Ok(F::ZERO);
                }
                self.frontier[level].ok_or_else(|| {
                    TreeError::InvalidSnapshot(format!(
                        "frontier level {level} is empty for occupied leaf-count bit",
                    ))
                })
            })
            .collect()
    }

    /// [`NotesFrontier::append`] over a canonical big-endian 32-byte leaf.
    ///
    /// Every consumer reaching this type across a byte boundary - the wasm/TS
    /// boundary otherwise repeats the same `fr_from_be_32_checked` marshalling.
    /// Rejects a non-canonical encoding.
    pub fn append_be_32(&mut self, leaf: &[u8; 32]) -> Result<FrontierAppend<F>, TreeError> {
        let leaf = from_be_32_checked(leaf).ok_or(TreeError::NonCanonicalField)?;
        self.append(leaf)
    }

    /// [`NotesFrontier::root`] as canonical big-endian 32 bytes.
    pub fn root_be_32(&self) -> [u8; 32] {
        to_be_32(&self.root())
    }

    /// Canonical versioned snapshot suitable for a per-block database checkpoint.
    /// Header byte 11 is the field's [`ProtocolField::SNAPSHOT_FIELD_ID`].
    pub fn encode_snapshot(&self) -> Vec<u8> {
        let present = self.frontier.iter().filter(|slot| slot.is_some()).count();
        let mut bytes =
            Vec::with_capacity(FRONTIER_SNAPSHOT_HEADER_LEN + self.frontier.len() + present * 32);
        bytes.extend_from_slice(FRONTIER_SNAPSHOT_MAGIC);
        bytes.push(FRONTIER_SNAPSHOT_VERSION);
        bytes.push(self.depth as u8);
        bytes.push(self.shard_height as u8);
        bytes.push(F::SNAPSHOT_FIELD_ID);
        bytes.extend_from_slice(&(self.leaf_count as u64).to_be_bytes());
        bytes.extend_from_slice(&(self.frontier.len() as u32).to_be_bytes());
        for slot in &self.frontier {
            match slot {
                Some(field) => {
                    bytes.push(1);
                    bytes.extend_from_slice(&to_be_32(field));
                }
                None => bytes.push(0),
            }
        }
        bytes
    }

    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, TreeError> {
        if bytes.len() < FRONTIER_SNAPSHOT_HEADER_LEN {
            return Err(TreeError::InvalidSnapshot(
                "frontier snapshot header is truncated".to_owned(),
            ));
        }
        if bytes.get(..8) != Some(FRONTIER_SNAPSHOT_MAGIC.as_slice()) {
            return Err(TreeError::InvalidSnapshot(
                "invalid frontier snapshot magic".to_owned(),
            ));
        }
        if bytes[8] != FRONTIER_SNAPSHOT_VERSION {
            return Err(TreeError::InvalidSnapshot(format!(
                "unsupported frontier snapshot version {}",
                bytes[8],
            )));
        }
        if bytes[11] != F::SNAPSHOT_FIELD_ID {
            return Err(TreeError::InvalidSnapshot(format!(
                "frontier snapshot is not a {} snapshot",
                F::NAME,
            )));
        }

        let depth = bytes[9] as usize;
        let shard_height = bytes[10] as usize;
        let raw_leaf_count: [u8; 8] = bytes[12..20]
            .try_into()
            .map_err(|_| TreeError::InvalidSnapshot("invalid frontier leaf count".to_owned()))?;
        let leaf_count = usize::try_from(u64::from_be_bytes(raw_leaf_count)).map_err(|_| {
            TreeError::InvalidSnapshot("frontier leaf count exceeds this platform".to_owned())
        })?;
        let raw_slot_count: [u8; 4] = bytes[20..24]
            .try_into()
            .map_err(|_| TreeError::InvalidSnapshot("invalid frontier slot count".to_owned()))?;
        let slot_count = u32::from_be_bytes(raw_slot_count) as usize;

        let mut tree = Self::new(depth, shard_height)?;
        let capacity = tree_capacity(depth)?;
        if leaf_count > capacity {
            return Err(TreeError::InvalidSnapshot(format!(
                "frontier leaf count {leaf_count} exceeds capacity {capacity}",
            )));
        }
        if slot_count != depth + 1 {
            return Err(TreeError::InvalidSnapshot(format!(
                "frontier snapshot has {slot_count} slots; expected {}",
                depth + 1,
            )));
        }

        let mut cursor = FRONTIER_SNAPSHOT_HEADER_LEN;
        for level in 0..slot_count {
            let flag = *bytes.get(cursor).ok_or_else(|| {
                TreeError::InvalidSnapshot("truncated frontier slot flag".to_owned())
            })?;
            cursor += 1;
            tree.frontier[level] = match flag {
                0 => None,
                1 => Some(read_field(bytes, &mut cursor)?),
                _ => {
                    return Err(TreeError::InvalidSnapshot(format!(
                        "invalid frontier slot flag {flag}",
                    )));
                }
            };

            let should_be_present = (leaf_count >> level) & 1 == 1;
            if tree.frontier[level].is_some() != should_be_present {
                return Err(TreeError::InvalidSnapshot(format!(
                    "frontier slot {level} does not match leaf count {leaf_count}",
                )));
            }
        }
        if cursor != bytes.len() {
            return Err(TreeError::InvalidSnapshot(
                "trailing frontier snapshot bytes".to_owned(),
            ));
        }

        tree.leaf_count = leaf_count;
        Ok(tree)
    }
}

fn build_parent_level<F: ProtocolField>(level: &[F], zero: F) -> Vec<F> {
    #[cfg(feature = "parallel")]
    {
        level
            .par_chunks(2)
            .map(|pair| F::poseidon(&[pair[0], pair.get(1).copied().unwrap_or(zero)]))
            .collect()
    }
    #[cfg(not(feature = "parallel"))]
    {
        level
            .chunks(2)
            .map(|pair| F::poseidon(&[pair[0], pair.get(1).copied().unwrap_or(zero)]))
            .collect()
    }
}

/// Incremental Merkle tree with a reverse leaf index.
///
/// The sharded wallet path normally uses [`ShardedNotesTree`]; this indexed form
/// is for cold-shard recovery, pending-note witness generation and the full-tree
/// profile.
#[derive(Clone)]
pub struct IndexedMerkleTree<F: ProtocolField> {
    pub(crate) tree: Imt<F>,
    pub(crate) indices: HashMap<F, usize>,
}

/// Position-addressed Merkle tree that permits duplicate leaves.
///
/// Gas-fee trees are keyed by token index, so two tokens may have the same fee.
/// [`IndexedMerkleTree`] rejects duplicates, which note trees rely on.
#[derive(Clone)]
pub struct OrderedMerkleTree<F: ProtocolField> {
    pub(crate) tree: Imt<F>,
}

impl<F: ProtocolField> OrderedMerkleTree<F> {
    pub fn new(depth: usize) -> Result<Self, TreeError> {
        tree_capacity(depth)?;
        Ok(Self {
            tree: Imt::new(depth),
        })
    }

    pub fn from_leaves(depth: usize, leaves: &[F]) -> Result<Self, TreeError> {
        let capacity = tree_capacity(depth)?;
        if leaves.len() > capacity {
            return Err(TreeError::TreeFull { depth });
        }
        Ok(Self {
            tree: Imt::from_leaves(depth, leaves),
        })
    }

    pub fn depth(&self) -> usize {
        self.tree.depth
    }

    pub fn leaf_count(&self) -> usize {
        self.tree.leaf_count()
    }

    pub fn root(&self) -> F {
        self.tree.root()
    }

    pub fn insert(&mut self, leaf: F) -> Result<usize, TreeError> {
        if self.leaf_count() >= self.tree.capacity()? {
            return Err(TreeError::TreeFull {
                depth: self.depth(),
            });
        }
        let index = self.leaf_count();
        self.tree.insert(leaf);
        Ok(index)
    }

    /// Append `leaves` in order, all or none. See [`Imt::insert_many`].
    pub fn insert_many(&mut self, leaves: &[F]) -> Result<(), TreeError> {
        self.tree.insert_many(leaves)
    }

    pub fn create_proof_at(&self, index: usize) -> Result<InclusionProof<F>, TreeError> {
        if index >= self.leaf_count() {
            return Err(TreeError::LeafIndexOutOfRange {
                index,
                leaf_count: self.leaf_count(),
            });
        }
        Ok(self.tree.create_proof(index))
    }
}

impl<F: ProtocolField> IndexedMerkleTree<F> {
    pub fn new(depth: usize) -> Result<Self, TreeError> {
        tree_capacity(depth)?;
        Ok(Self {
            tree: Imt::new(depth),
            indices: HashMap::new(),
        })
    }

    pub fn from_leaves(depth: usize, leaves: &[F]) -> Result<Self, TreeError> {
        let capacity = tree_capacity(depth)?;
        if leaves.len() > capacity {
            return Err(TreeError::TreeFull { depth });
        }
        let mut indices = HashMap::with_capacity(leaves.len());
        for (index, leaf) in leaves.iter().copied().enumerate() {
            if indices.insert(leaf, index).is_some() {
                return Err(TreeError::DuplicateLeaf);
            }
        }
        Ok(Self {
            tree: Imt::from_leaves(depth, leaves),
            indices,
        })
    }

    pub fn depth(&self) -> usize {
        self.tree.depth
    }

    pub fn leaf_count(&self) -> usize {
        self.tree.leaf_count()
    }

    pub fn leaves(&self) -> &[F] {
        &self.tree.nodes[0]
    }

    pub fn root(&self) -> F {
        self.tree.root()
    }

    pub fn get_index(&self, leaf: F) -> Option<usize> {
        self.indices.get(&leaf).copied()
    }

    pub fn insert(&mut self, leaf: F) -> Result<usize, TreeError> {
        if self.indices.contains_key(&leaf) {
            return Err(TreeError::DuplicateLeaf);
        }
        if self.leaf_count() >= self.tree.capacity()? {
            return Err(TreeError::TreeFull {
                depth: self.depth(),
            });
        }
        let index = self.leaf_count();
        self.tree.insert(leaf);
        self.indices.insert(leaf, index);
        Ok(index)
    }

    /// Append `leaves` in order, all or none.
    ///
    /// Capacity, repeats within the batch and leaves already in the tree are
    /// checked before anything changes. The tree is then updated level by
    /// level, each changed node hashed once (see [`Imt::insert_many`]), and ends
    /// up exactly as inserting the leaves one at a time leaves it.
    pub fn insert_many(&mut self, leaves: &[F]) -> Result<(), TreeError> {
        self.check_insert_many(leaves)?;
        let first = self.leaf_count();
        self.tree.insert_many(leaves)?;
        self.indices
            .extend(leaves.iter().copied().zip(first..first + leaves.len()));
        Ok(())
    }

    pub(crate) fn check_insert_many(&self, leaves: &[F]) -> Result<(), TreeError> {
        if leaves.len() > self.tree.capacity()?.saturating_sub(self.leaf_count()) {
            return Err(TreeError::TreeFull {
                depth: self.depth(),
            });
        }
        let mut incoming = HashSet::with_capacity(leaves.len());
        for leaf in leaves {
            if self.indices.contains_key(leaf) || !incoming.insert(*leaf) {
                return Err(TreeError::DuplicateLeaf);
            }
        }
        Ok(())
    }

    /// See [`Imt::next_leaf_frontier`].
    pub fn next_leaf_frontier(&self) -> Result<Vec<F>, TreeError> {
        self.tree.next_leaf_frontier()
    }

    pub fn create_proof(&self, leaf: F) -> Result<InclusionProof<F>, TreeError> {
        let index = self.get_index(leaf).ok_or(TreeError::LeafNotFound)?;
        Ok(self.tree.create_proof(index))
    }

    pub fn create_proof_at(&self, index: usize) -> Result<InclusionProof<F>, TreeError> {
        if index >= self.leaf_count() {
            return Err(TreeError::LeafIndexOutOfRange {
                index,
                leaf_count: self.leaf_count(),
            });
        }
        Ok(self.tree.create_proof(index))
    }

    pub fn truncate(&mut self, leaf_count: usize) -> Result<(), TreeError> {
        if leaf_count > self.leaf_count() {
            return Err(TreeError::LeafIndexOutOfRange {
                index: leaf_count,
                leaf_count: self.leaf_count(),
            });
        }
        let removed: Vec<F> = self.leaves()[leaf_count..].to_vec();
        self.tree.truncate(leaf_count)?;
        for leaf in removed {
            self.indices.remove(&leaf);
        }
        Ok(())
    }
}

pub(crate) mod sealed {
    use super::{IndexedMerkleTree, NotesFrontier};
    use crate::protocol::field::ProtocolField;

    pub trait Sealed {}

    impl<F: ProtocolField> Sealed for IndexedMerkleTree<F> {}
    impl<F: ProtocolField> Sealed for NotesFrontier<F> {}
}

/// A notes tree a pending batch is appended to: [`IndexedMerkleTree`] or
/// [`NotesFrontier`]. Sealed, so only those two implement it.
pub trait AppendableNotesTree: sealed::Sealed {
    /// The field the tree hashes over.
    type Field: ProtocolField;

    fn depth(&self) -> usize;
    fn leaf_count(&self) -> usize;
    fn root(&self) -> Self::Field;
    /// The left-hand node at each level where the next free leaf's path turns
    /// right, and zero where it turns left.
    fn next_leaf_frontier(&self) -> Result<Vec<Self::Field>, TreeError>;
    /// Append `leaves` in order, all or none.
    fn append_all(&mut self, leaves: &[Self::Field]) -> Result<(), TreeError>;
}

impl<F: ProtocolField> AppendableNotesTree for IndexedMerkleTree<F> {
    type Field = F;

    fn depth(&self) -> usize {
        IndexedMerkleTree::depth(self)
    }

    fn leaf_count(&self) -> usize {
        IndexedMerkleTree::leaf_count(self)
    }

    fn root(&self) -> F {
        IndexedMerkleTree::root(self)
    }

    fn next_leaf_frontier(&self) -> Result<Vec<F>, TreeError> {
        IndexedMerkleTree::next_leaf_frontier(self)
    }

    /// Checks capacity and every duplicate, within the batch and against the
    /// tree, before it inserts anything.
    fn append_all(&mut self, leaves: &[F]) -> Result<(), TreeError> {
        self.insert_many(leaves)
    }
}

impl<F: ProtocolField> AppendableNotesTree for NotesFrontier<F> {
    type Field = F;

    fn depth(&self) -> usize {
        NotesFrontier::depth(self)
    }

    fn leaf_count(&self) -> usize {
        NotesFrontier::leaf_count(self)
    }

    fn root(&self) -> F {
        NotesFrontier::root(self)
    }

    fn next_leaf_frontier(&self) -> Result<Vec<F>, TreeError> {
        NotesFrontier::next_leaf_frontier(self)
    }

    /// A frontier holds at most one node per level, so appending to a copy and
    /// swapping it in costs nothing next to the hashing.
    fn append_all(&mut self, leaves: &[F]) -> Result<(), TreeError> {
        let mut work = self.clone();
        work.append_many(leaves)?;
        *self = work;
        Ok(())
    }
}

/// Hashes the proof path to the root without checking its length: a truncated
/// proof whose `leaf` is an internal node, or a zero-sibling proof with
/// `leaf == root`, passes. Untrusted proofs against a known tree use
/// [`verify_proof_at_depth`].
pub(crate) fn verify_path<F: ProtocolField>(proof: &InclusionProof<F>) -> bool {
    let mut node = proof.leaf;
    let mut idx = proof.index;
    for &sib in &proof.siblings {
        node = if idx.is_multiple_of(2) {
            F::poseidon(&[node, sib])
        } else {
            F::poseidon(&[sib, node])
        };
        idx >>= 1;
    }
    idx == 0 && node == proof.root
}

/// Verify an inclusion proof for a depth-`depth` tree: the proof must carry
/// exactly `depth` siblings (one per level), `depth` must be a constructible
/// tree depth, and the path must then hash to `root` with `index` fully
/// consumed. Pinning the depth rejects internal-node and zero-sibling
/// `leaf == root` proofs.
pub fn verify_proof_at_depth<F: ProtocolField>(proof: &InclusionProof<F>, depth: usize) -> bool {
    tree_capacity(depth).is_ok() && proof.siblings.len() == depth && verify_path(proof)
}

// ── stateful sharded tree (bounded live shard + mutable cap) ────────────────

/// Persisted witness state for one owned note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedNoteWitness<F: ProtocolField> {
    pub note_id: F,
    pub leaf_index: usize,
    /// Frozen once the note's shard completes; derived from the live tree before then.
    pub within_shard_siblings: Option<Vec<F>>,
}

/// Minimal state needed to restore a [`ShardedNotesTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardedTreeSnapshot<F: ProtocolField> {
    pub depth: usize,
    pub shard_height: usize,
    pub completed_roots: Vec<F>,
    pub live_leaves: Vec<F>,
    pub owned_notes: Vec<OwnedNoteWitness<F>>,
}

const SNAPSHOT_MAGIC: [u8; 4] = *b"CYST";
const SNAPSHOT_VERSION: u8 = 1;
const SNAPSHOT_HEADER_LEN: usize = 20;

impl<F: ProtocolField> ShardedTreeSnapshot<F> {
    /// Encode a deterministic, versioned binary snapshot.
    ///
    /// Field elements use canonical 32-byte big-endian encoding. Header byte 7 is
    /// the field's [`ProtocolField::SNAPSHOT_FIELD_ID`]. Chain identity, block hash
    /// and sync cursor are storage-layer metadata, so this blob can be embedded in
    /// any caller's checkpoint format.
    pub fn encode(&self) -> Result<Vec<u8>, TreeError> {
        if self.shard_height == 0 || self.shard_height >= self.depth {
            return Err(TreeError::InvalidGeometry {
                depth: self.depth,
                shard_height: self.shard_height,
            });
        }
        let shard_size = tree_capacity(self.shard_height)?;
        let max_shards = tree_capacity(self.depth - self.shard_height)?;
        if self.completed_roots.len() > max_shards {
            return Err(TreeError::InvalidSnapshot(
                "too many completed shard roots".to_owned(),
            ));
        }
        if self.live_leaves.len() >= shard_size {
            return Err(TreeError::InvalidSnapshot(
                "the live shard must contain fewer than one complete shard".to_owned(),
            ));
        }
        if self.completed_roots.len() == max_shards && !self.live_leaves.is_empty() {
            return Err(TreeError::InvalidSnapshot(
                "live leaves exceed the tree capacity".to_owned(),
            ));
        }
        let depth: u8 = self.depth.try_into().map_err(|_| {
            TreeError::InvalidSnapshot("depth does not fit the snapshot format".to_owned())
        })?;
        let shard_height: u8 = self.shard_height.try_into().map_err(|_| {
            TreeError::InvalidSnapshot("shard height does not fit the snapshot format".to_owned())
        })?;
        let completed_count: u32 = self
            .completed_roots
            .len()
            .try_into()
            .map_err(|_| TreeError::InvalidSnapshot("too many completed roots".to_owned()))?;
        let live_count: u32 = self
            .live_leaves
            .len()
            .try_into()
            .map_err(|_| TreeError::InvalidSnapshot("too many live leaves".to_owned()))?;
        let owned_count: u32 = self
            .owned_notes
            .len()
            .try_into()
            .map_err(|_| TreeError::InvalidSnapshot("too many owned notes".to_owned()))?;

        let siblings_count: usize = self
            .owned_notes
            .iter()
            .map(|owned| owned.within_shard_siblings.as_ref().map_or(0, Vec::len))
            .sum();
        let fields_count = self
            .completed_roots
            .len()
            .checked_add(self.live_leaves.len())
            .and_then(|count| count.checked_add(self.owned_notes.len()))
            .and_then(|count| count.checked_add(siblings_count))
            .ok_or_else(|| TreeError::InvalidSnapshot("snapshot size overflow".to_owned()))?;
        let owned_metadata_bytes = self
            .owned_notes
            .len()
            .checked_mul(8)
            .ok_or_else(|| TreeError::InvalidSnapshot("snapshot size overflow".to_owned()))?;
        let byte_capacity =
            SNAPSHOT_HEADER_LEN
                .checked_add(fields_count.checked_mul(32).ok_or_else(|| {
                    TreeError::InvalidSnapshot("snapshot size overflow".to_owned())
                })?)
                .and_then(|size| size.checked_add(owned_metadata_bytes))
                .ok_or_else(|| TreeError::InvalidSnapshot("snapshot size overflow".to_owned()))?;
        let mut bytes = Vec::with_capacity(byte_capacity);
        bytes.extend_from_slice(&SNAPSHOT_MAGIC);
        bytes.extend_from_slice(&[SNAPSHOT_VERSION, depth, shard_height, F::SNAPSHOT_FIELD_ID]);
        bytes.extend_from_slice(&completed_count.to_be_bytes());
        bytes.extend_from_slice(&live_count.to_be_bytes());
        bytes.extend_from_slice(&owned_count.to_be_bytes());
        append_fields(&mut bytes, &self.completed_roots);
        append_fields(&mut bytes, &self.live_leaves);

        for owned in &self.owned_notes {
            bytes.extend_from_slice(&to_be_32(&owned.note_id));
            let leaf_index: u32 = owned.leaf_index.try_into().map_err(|_| {
                TreeError::InvalidSnapshot("leaf index does not fit u32".to_owned())
            })?;
            bytes.extend_from_slice(&leaf_index.to_be_bytes());
            bytes.push(u8::from(owned.within_shard_siblings.is_some()));
            bytes.extend_from_slice(&[0; 3]);
            if let Some(siblings) = &owned.within_shard_siblings {
                if siblings.len() != self.shard_height {
                    return Err(TreeError::InvalidSiblingCount {
                        expected: self.shard_height,
                        actual: siblings.len(),
                    });
                }
                append_fields(&mut bytes, siblings);
            }
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TreeError> {
        if bytes.len() < SNAPSHOT_HEADER_LEN {
            return Err(TreeError::InvalidSnapshot("truncated header".to_owned()));
        }
        if bytes[..4] != SNAPSHOT_MAGIC {
            return Err(TreeError::InvalidSnapshot("bad magic".to_owned()));
        }
        if bytes[4] != SNAPSHOT_VERSION {
            return Err(TreeError::InvalidSnapshot(format!(
                "unsupported version {}",
                bytes[4],
            )));
        }
        if bytes[7] != F::SNAPSHOT_FIELD_ID {
            return Err(TreeError::InvalidSnapshot(format!(
                "snapshot is not a {} snapshot",
                F::NAME,
            )));
        }

        let depth = usize::from(bytes[5]);
        let shard_height = usize::from(bytes[6]);
        if shard_height == 0 || shard_height >= depth {
            return Err(TreeError::InvalidGeometry {
                depth,
                shard_height,
            });
        }
        let completed_count = read_u32(bytes, 8)? as usize;
        let live_count = read_u32(bytes, 12)? as usize;
        let owned_count = read_u32(bytes, 16)? as usize;
        let shard_size = tree_capacity(shard_height)?;
        let max_shards = tree_capacity(depth - shard_height)?;
        if completed_count > max_shards {
            return Err(TreeError::InvalidSnapshot(
                "too many completed shard roots".to_owned(),
            ));
        }
        if live_count >= shard_size {
            return Err(TreeError::InvalidSnapshot(
                "the live shard must contain fewer than one complete shard".to_owned(),
            ));
        }
        if completed_count == max_shards && live_count != 0 {
            return Err(TreeError::InvalidSnapshot(
                "live leaves exceed the tree capacity".to_owned(),
            ));
        }

        let fixed_field_count = completed_count
            .checked_add(live_count)
            .ok_or_else(|| TreeError::InvalidSnapshot("field count overflow".to_owned()))?;
        let fixed_bytes = fixed_field_count
            .checked_mul(32)
            .ok_or_else(|| TreeError::InvalidSnapshot("field byte count overflow".to_owned()))?;
        if fixed_bytes > bytes.len() - SNAPSHOT_HEADER_LEN {
            return Err(TreeError::InvalidSnapshot(
                "truncated root/leaf fields".to_owned(),
            ));
        }
        let minimum_owned_bytes = owned_count.checked_mul(40).ok_or_else(|| {
            TreeError::InvalidSnapshot("owned-note byte count overflow".to_owned())
        })?;
        if minimum_owned_bytes > bytes.len() - SNAPSHOT_HEADER_LEN - fixed_bytes {
            return Err(TreeError::InvalidSnapshot(
                "truncated owned-note records".to_owned(),
            ));
        }

        let mut cursor = SNAPSHOT_HEADER_LEN;
        let completed_roots = read_fields(bytes, &mut cursor, completed_count)?;
        let live_leaves = read_fields(bytes, &mut cursor, live_count)?;
        let mut owned_notes = Vec::with_capacity(owned_count);
        for _ in 0..owned_count {
            let note_id = read_field(bytes, &mut cursor)?;
            let leaf_index = read_u32_at_cursor(bytes, &mut cursor)? as usize;
            let flag = *bytes.get(cursor).ok_or_else(|| {
                TreeError::InvalidSnapshot("truncated owned-note flag".to_owned())
            })?;
            cursor += 1;
            let reserved = bytes.get(cursor..cursor + 3).ok_or_else(|| {
                TreeError::InvalidSnapshot("truncated owned-note padding".to_owned())
            })?;
            if reserved != [0, 0, 0] {
                return Err(TreeError::InvalidSnapshot(
                    "owned-note padding is non-zero".to_owned(),
                ));
            }
            cursor += 3;
            let within_shard_siblings = match flag {
                0 => None,
                1 => Some(read_fields(bytes, &mut cursor, shard_height)?),
                _ => {
                    return Err(TreeError::InvalidSnapshot(format!(
                        "invalid frozen-path flag {flag}"
                    )));
                }
            };
            owned_notes.push(OwnedNoteWitness {
                note_id,
                leaf_index,
                within_shard_siblings,
            });
        }
        if cursor != bytes.len() {
            return Err(TreeError::InvalidSnapshot("trailing bytes".to_owned()));
        }

        Ok(Self {
            depth,
            shard_height,
            completed_roots,
            live_leaves,
            owned_notes,
        })
    }
}

fn append_fields<F: ProtocolField>(bytes: &mut Vec<u8>, fields: &[F]) {
    for field in fields {
        bytes.extend_from_slice(&to_be_32(field));
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, TreeError> {
    let raw: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| TreeError::InvalidSnapshot("truncated u32".to_owned()))?
        .try_into()
        .map_err(|_| TreeError::InvalidSnapshot("invalid u32".to_owned()))?;
    Ok(u32::from_be_bytes(raw))
}

fn read_u32_at_cursor(bytes: &[u8], cursor: &mut usize) -> Result<u32, TreeError> {
    let value = read_u32(bytes, *cursor)?;
    *cursor += 4;
    Ok(value)
}

fn read_field<F: ProtocolField>(bytes: &[u8], cursor: &mut usize) -> Result<F, TreeError> {
    let raw = bytes
        .get(*cursor..*cursor + 32)
        .ok_or_else(|| TreeError::InvalidSnapshot("truncated field element".to_owned()))?;
    let field = from_be_32_checked(raw)
        .ok_or_else(|| TreeError::InvalidSnapshot("non-canonical field element".to_owned()))?;
    *cursor += 32;
    Ok(field)
}

fn read_fields<F: ProtocolField>(
    bytes: &[u8],
    cursor: &mut usize,
    count: usize,
) -> Result<Vec<F>, TreeError> {
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        fields.push(read_field(bytes, cursor)?);
    }
    Ok(fields)
}

/// Stateful depth-`depth` notes tree split into fixed-height shards.
///
/// Only the rightmost shard stores leaves and internal nodes. Completed shards
/// are represented by one root each in a mutable cap tree. Owned notes retain
/// their immutable within-shard path after rollover; the current cap path is
/// attached on demand, producing a normal depth-`depth` inclusion proof.
#[derive(Clone)]
pub struct ShardedNotesTree<F: ProtocolField> {
    depth: usize,
    shard_height: usize,
    shard_size: usize,
    cap_depth: usize,
    completed_roots: Vec<F>,
    live: Imt<F>,
    live_leaves: Vec<F>,
    cap: Imt<F>,
    pub(crate) owned_notes: HashMap<F, OwnedNoteWitness<F>>,
    // Reverse leaf index avoids scanning every owned witness on each import/mark.
    pub(crate) owned_leaves: BTreeMap<usize, F>,
    dirty_owned_notes: HashSet<F>,
}

impl<F: ProtocolField> ShardedNotesTree<F> {
    pub fn new(depth: usize, shard_height: usize) -> Result<Self, TreeError> {
        if shard_height == 0 || shard_height >= depth {
            return Err(TreeError::InvalidGeometry {
                depth,
                shard_height,
            });
        }
        let shard_size = tree_capacity(shard_height)?;
        let cap_depth = depth - shard_height;
        tree_capacity(depth)?;
        let global_zeroes = zero_roots(depth);

        Ok(Self {
            depth,
            shard_height,
            shard_size,
            cap_depth,
            completed_roots: Vec::new(),
            live: Imt::new(shard_height),
            live_leaves: Vec::new(),
            cap: Imt::new_with_zero(cap_depth, global_zeroes[shard_height]),
            owned_notes: HashMap::new(),
            owned_leaves: BTreeMap::new(),
            dirty_owned_notes: HashSet::new(),
        })
    }

    pub fn from_snapshot(snapshot: ShardedTreeSnapshot<F>) -> Result<Self, TreeError> {
        let mut tree = Self::new(snapshot.depth, snapshot.shard_height)?;
        let max_shards = tree_capacity(tree.cap_depth)?;
        if snapshot.completed_roots.len() > max_shards {
            return Err(TreeError::InvalidSnapshot(
                "too many completed shard roots".to_owned(),
            ));
        }
        if snapshot.live_leaves.len() >= tree.shard_size {
            return Err(TreeError::InvalidSnapshot(
                "the live shard must contain fewer than one complete shard".to_owned(),
            ));
        }
        if snapshot.completed_roots.len() == max_shards && !snapshot.live_leaves.is_empty() {
            return Err(TreeError::InvalidSnapshot(
                "live leaves exceed the tree capacity".to_owned(),
            ));
        }

        tree.completed_roots = snapshot.completed_roots;
        tree.live_leaves = snapshot.live_leaves;
        tree.live = Imt::from_leaves(tree.shard_height, &tree.live_leaves);
        tree.rebuild_cap();

        let capacity = tree_capacity(tree.depth)?;
        for owned in snapshot.owned_notes {
            if owned.leaf_index >= capacity {
                return Err(TreeError::InvalidSnapshot(format!(
                    "owned leaf {} exceeds capacity {capacity}",
                    owned.leaf_index,
                )));
            }
            if tree.owned_notes.contains_key(&owned.note_id)
                || tree.owned_leaves.contains_key(&owned.leaf_index)
            {
                return Err(TreeError::InvalidSnapshot(format!(
                    "duplicate owned note or leaf {}",
                    owned.leaf_index,
                )));
            }

            let shard_index = owned.leaf_index >> tree.shard_height;
            if shard_index < tree.completed_roots.len() {
                let siblings = owned.within_shard_siblings.as_ref().ok_or_else(|| {
                    TreeError::InvalidSnapshot(format!(
                        "owned leaf {} is completed but has no frozen path",
                        owned.leaf_index,
                    ))
                })?;
                tree.verify_frozen_path(owned.note_id, owned.leaf_index, siblings)?;
            } else {
                if owned.within_shard_siblings.is_some() {
                    return Err(TreeError::InvalidSnapshot(format!(
                        "owned leaf {} is not completed but has a frozen path",
                        owned.leaf_index,
                    )));
                }
                if owned.leaf_index < tree.leaf_count()
                    && tree.live.leaf(owned.leaf_index & (tree.shard_size - 1))
                        != Some(owned.note_id)
                {
                    return Err(TreeError::OwnedLeafMismatch {
                        leaf_index: owned.leaf_index,
                    });
                }
            }
            tree.owned_leaves.insert(owned.leaf_index, owned.note_id);
            tree.owned_notes.insert(owned.note_id, owned);
        }

        Ok(tree)
    }

    /// Restore the public tree state before owned witnesses are adopted. This is
    /// the bulk boundary used by storage adapters that persist shard roots, live
    /// leaves, and account-scoped witnesses in separate tables.
    pub fn from_parts(
        depth: usize,
        shard_height: usize,
        completed_roots: Vec<F>,
        live_leaves: Vec<F>,
    ) -> Result<Self, TreeError> {
        Self::from_snapshot(ShardedTreeSnapshot {
            depth,
            shard_height,
            completed_roots,
            live_leaves,
            owned_notes: Vec::new(),
        })
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn shard_height(&self) -> usize {
        self.shard_height
    }

    pub fn shard_size(&self) -> usize {
        self.shard_size
    }

    pub fn leaf_count(&self) -> usize {
        self.completed_roots.len() * self.shard_size + self.live_leaves.len()
    }

    pub fn completed_shard_count(&self) -> usize {
        self.completed_roots.len()
    }

    pub fn owned_note_count(&self) -> usize {
        self.owned_notes.len()
    }

    pub fn owned_notes(&self) -> Vec<OwnedNoteWitness<F>> {
        let mut owned_notes: Vec<OwnedNoteWitness<F>> =
            self.owned_notes.values().cloned().collect();
        owned_notes.sort_by_key(|owned| owned.leaf_index);
        owned_notes
    }

    pub fn completed_roots(&self) -> &[F] {
        &self.completed_roots
    }

    pub fn live_leaves(&self) -> &[F] {
        &self.live_leaves
    }

    pub fn completed_shard_root(&self, shard_index: usize) -> Result<F, TreeError> {
        self.completed_roots
            .get(shard_index)
            .copied()
            .ok_or(TreeError::ShardNotCompleted { shard_index })
    }

    /// Append one note commitment, updating the live shard and cap in O(depth).
    pub fn append(&mut self, note_id: F) -> Result<(), TreeError> {
        self.ensure_room(1)?;
        self.validate_incoming_owned_note(self.leaf_count(), note_id)?;
        self.live.insert(note_id);
        self.live_leaves.push(note_id);
        self.sync_live_root()?;
        if self.live_leaves.len() == self.shard_size {
            self.roll_over()?;
        }
        Ok(())
    }

    /// Append a batch, bulk-building when that is cheaper than one insertion per
    /// leaf. Cap updates are coalesced to once per affected shard.
    pub fn append_many(&mut self, note_ids: &[F]) -> Result<(), TreeError> {
        self.ensure_room(note_ids.len())?;
        let first_index = self.leaf_count();
        for (offset, note_id) in note_ids.iter().copied().enumerate() {
            self.validate_incoming_owned_note(first_index + offset, note_id)?;
        }

        let mut remaining = note_ids;
        while !remaining.is_empty() {
            let room = self.shard_size - self.live_leaves.len();
            let take = room.min(remaining.len());
            let segment = &remaining[..take];
            let final_live_len = self.live_leaves.len() + segment.len();
            let rebuild_cost = final_live_len.saturating_sub(1);
            let incremental_cost = segment.len().saturating_mul(self.shard_height);

            self.live_leaves.extend_from_slice(segment);
            if rebuild_cost < incremental_cost {
                self.live = Imt::from_leaves(self.shard_height, &self.live_leaves);
            } else {
                for note_id in segment {
                    self.live.insert(*note_id);
                }
            }
            self.sync_live_root()?;
            if self.live_leaves.len() == self.shard_size {
                self.roll_over()?;
            }
            remaining = &remaining[take..];
        }
        Ok(())
    }

    /// Track an owned note. The note may already be in the live shard or may be
    /// marked immediately before its commitment is appended.
    pub fn mark_owned(&mut self, note_id: F, leaf_index: usize) -> Result<(), TreeError> {
        let capacity = tree_capacity(self.depth)?;
        if leaf_index >= capacity {
            return Err(TreeError::LeafIndexOutOfRange {
                index: leaf_index,
                leaf_count: capacity,
            });
        }
        let shard_index = leaf_index >> self.shard_height;
        if shard_index < self.completed_roots.len() {
            return Err(TreeError::NoteAlreadyCompleted { shard_index });
        }
        if let Some(existing) = self.owned_notes.get(&note_id) {
            if existing.leaf_index == leaf_index {
                return Ok(());
            }
            return Err(TreeError::DuplicateOwnedLeaf {
                leaf_index: existing.leaf_index,
            });
        }
        if self
            .owned_leaves
            .get(&leaf_index)
            .is_some_and(|id| *id != note_id)
        {
            return Err(TreeError::DuplicateOwnedLeaf { leaf_index });
        }
        if leaf_index < self.leaf_count()
            && self.live.leaf(leaf_index & (self.shard_size - 1)) != Some(note_id)
        {
            return Err(TreeError::OwnedLeafMismatch { leaf_index });
        }

        self.owned_leaves.insert(leaf_index, note_id);
        self.owned_notes.insert(
            note_id,
            OwnedNoteWitness {
                note_id,
                leaf_index,
                within_shard_siblings: None,
            },
        );
        self.dirty_owned_notes.insert(note_id);
        Ok(())
    }

    pub fn unmark_owned(&mut self, note_id: F) -> bool {
        self.dirty_owned_notes.remove(&note_id);
        if let Some(owned) = self.owned_notes.remove(&note_id) {
            self.owned_leaves.remove(&owned.leaf_index);
            true
        } else {
            false
        }
    }

    /// Adopt a recovered local path for an owned note in a completed shard.
    pub fn adopt_frozen_witness(
        &mut self,
        note_id: F,
        leaf_index: usize,
        within_shard_siblings: Vec<F>,
    ) -> Result<(), TreeError> {
        let shard_index = leaf_index >> self.shard_height;
        if shard_index >= self.completed_roots.len() {
            return Err(TreeError::ShardNotCompleted { shard_index });
        }
        if let Some(existing) = self.owned_notes.get(&note_id)
            && existing.leaf_index != leaf_index
        {
            return Err(TreeError::DuplicateOwnedLeaf {
                leaf_index: existing.leaf_index,
            });
        }
        if self
            .owned_leaves
            .get(&leaf_index)
            .is_some_and(|id| *id != note_id)
        {
            return Err(TreeError::DuplicateOwnedLeaf { leaf_index });
        }
        self.verify_frozen_path(note_id, leaf_index, &within_shard_siblings)?;
        self.owned_leaves.insert(leaf_index, note_id);
        self.owned_notes.insert(
            note_id,
            OwnedNoteWitness {
                note_id,
                leaf_index,
                within_shard_siblings: Some(within_shard_siblings),
            },
        );
        self.dirty_owned_notes.insert(note_id);
        Ok(())
    }

    pub fn root(&self) -> F {
        self.cap.root()
    }

    /// Produce a conventional full-depth proof for a tracked owned note.
    pub fn witness(&self, note_id: F) -> Result<InclusionProof<F>, TreeError> {
        let owned = self
            .owned_notes
            .get(&note_id)
            .ok_or(TreeError::NoteNotMarked)?;
        let shard_index = owned.leaf_index >> self.shard_height;
        let within_index = owned.leaf_index & (self.shard_size - 1);

        let mut siblings = if let Some(frozen) = &owned.within_shard_siblings {
            frozen.clone()
        } else {
            if shard_index != self.completed_roots.len()
                || self.live.leaf(within_index) != Some(note_id)
            {
                return Err(TreeError::OwnedLeafMismatch {
                    leaf_index: owned.leaf_index,
                });
            }
            self.live.create_proof(within_index).siblings
        };

        let cap_proof = self.cap.create_proof(shard_index);
        siblings.extend(cap_proof.siblings);
        Ok(InclusionProof {
            leaf: note_id,
            index: owned.leaf_index,
            siblings,
            root: self.root(),
        })
    }

    /// Rewind within the mutable live shard. Crossing a completed-shard boundary
    /// requires restoring an earlier checkpoint because completed leaves have
    /// been discarded. Returns the unmarked owned note ids in
    /// ascending leaf-index order.
    pub fn rewind_live_to(&mut self, leaf_count: usize) -> Result<Vec<F>, TreeError> {
        let completed_leaf_count = self.completed_roots.len() * self.shard_size;
        if leaf_count < completed_leaf_count {
            return Err(TreeError::RewindBeforeCompleted {
                minimum: completed_leaf_count,
                requested: leaf_count,
            });
        }
        let current = self.leaf_count();
        if leaf_count > current {
            return Err(TreeError::LeafIndexOutOfRange {
                index: leaf_count,
                leaf_count: current,
            });
        }

        // `owned_leaves` mirrors `owned_notes` keyed by leaf index, so this
        // returns the removed ids in deterministic leaf order.
        let removed: Vec<F> = self
            .owned_leaves
            .range(leaf_count..)
            .map(|(_, note_id)| *note_id)
            .collect();
        for note_id in &removed {
            self.unmark_owned(*note_id);
        }

        self.live_leaves.truncate(leaf_count - completed_leaf_count);
        self.live = Imt::from_leaves(self.shard_height, &self.live_leaves);
        self.rebuild_cap();
        Ok(removed)
    }

    pub fn drain_dirty_owned_notes(&mut self) -> Vec<OwnedNoteWitness<F>> {
        let mut dirty: Vec<OwnedNoteWitness<F>> = self
            .dirty_owned_notes
            .drain()
            .filter_map(|note_id| self.owned_notes.get(&note_id).cloned())
            .collect();
        dirty.sort_by_key(|owned| owned.leaf_index);
        dirty
    }

    pub fn snapshot(&self) -> ShardedTreeSnapshot<F> {
        ShardedTreeSnapshot {
            depth: self.depth,
            shard_height: self.shard_height,
            completed_roots: self.completed_roots.clone(),
            live_leaves: self.live_leaves.clone(),
            owned_notes: self.owned_notes(),
        }
    }

    pub fn encode_snapshot(&self) -> Result<Vec<u8>, TreeError> {
        self.snapshot().encode()
    }

    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, TreeError> {
        Self::from_snapshot(ShardedTreeSnapshot::decode(bytes)?)
    }

    fn ensure_room(&self, additional: usize) -> Result<(), TreeError> {
        let capacity = tree_capacity(self.depth)?;
        if additional > capacity.saturating_sub(self.leaf_count()) {
            return Err(TreeError::TreeFull { depth: self.depth });
        }
        Ok(())
    }

    fn validate_incoming_owned_note(&self, leaf_index: usize, note_id: F) -> Result<(), TreeError> {
        if self
            .owned_leaves
            .get(&leaf_index)
            .is_some_and(|id| *id != note_id)
        {
            return Err(TreeError::OwnedLeafMismatch { leaf_index });
        }
        Ok(())
    }

    fn sync_live_root(&mut self) -> Result<(), TreeError> {
        if self.live_leaves.is_empty() {
            return Ok(());
        }
        let shard_index = self.completed_roots.len();
        if self.cap.leaf_count() == shard_index {
            self.cap.insert(self.live.root());
        } else if self.cap.leaf_count() == shard_index + 1 {
            self.cap.update(shard_index, self.live.root())?;
        } else {
            return Err(TreeError::InvalidSnapshot(
                "cap/live shard index mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    fn roll_over(&mut self) -> Result<(), TreeError> {
        let completed_index = self.completed_roots.len();
        for owned in self.owned_notes.values_mut() {
            if (owned.leaf_index >> self.shard_height) != completed_index
                || owned.within_shard_siblings.is_some()
            {
                continue;
            }
            let within_index = owned.leaf_index & (self.shard_size - 1);
            if self.live.leaf(within_index) != Some(owned.note_id) {
                return Err(TreeError::OwnedLeafMismatch {
                    leaf_index: owned.leaf_index,
                });
            }
            owned.within_shard_siblings = Some(self.live.create_proof(within_index).siblings);
            self.dirty_owned_notes.insert(owned.note_id);
        }

        self.completed_roots.push(self.live.root());
        self.live = Imt::new(self.shard_height);
        self.live_leaves.clear();
        Ok(())
    }

    fn verify_frozen_path(
        &self,
        note_id: F,
        leaf_index: usize,
        siblings: &[F],
    ) -> Result<(), TreeError> {
        if siblings.len() != self.shard_height {
            return Err(TreeError::InvalidSiblingCount {
                expected: self.shard_height,
                actual: siblings.len(),
            });
        }
        let shard_index = leaf_index >> self.shard_height;
        let root = self
            .completed_roots
            .get(shard_index)
            .copied()
            .ok_or(TreeError::ShardNotCompleted { shard_index })?;
        let mut node = note_id;
        let mut index = leaf_index & (self.shard_size - 1);
        for sibling in siblings {
            node = if index.is_multiple_of(2) {
                F::poseidon(&[node, *sibling])
            } else {
                F::poseidon(&[*sibling, node])
            };
            index >>= 1;
        }
        if node != root {
            return Err(TreeError::WitnessRootMismatch { shard_index });
        }
        Ok(())
    }

    fn rebuild_cap(&mut self) {
        let cap_zero = zero_roots(self.depth)[self.shard_height];
        let mut roots = self.completed_roots.clone();
        if !self.live_leaves.is_empty() {
            roots.push(self.live.root());
        }
        self.cap = Imt::from_leaves_with_zero(self.cap_depth, cap_zero, &roots);
    }
}

pub(crate) fn tree_capacity(depth: usize) -> Result<usize, TreeError> {
    u32::try_from(depth)
        .ok()
        .and_then(|shift| 1usize.checked_shl(shift))
        .ok_or(TreeError::CapacityOverflow { depth })
}

// ── sharded decomposition (stateless; equals the flat IMT over the same leaves) ──

/// The cap level 0: one root per `2^shard_height`-leaf shard (the last shard may be
/// partial / "live").
fn shard_roots<F: ProtocolField>(leaves: &[F], shard_height: usize) -> Vec<F> {
    let shard_size = 1usize << shard_height;
    leaves
        .chunks(shard_size)
        .map(|chunk| Imt::from_leaves(shard_height, chunk).root())
        .collect()
}

/// Fold the cap up `cap_depth` levels, padding with `Z[shard_height + k]`. Returns
/// every level (level 0 = shard roots, top = global root).
fn cap_levels<F: ProtocolField>(
    shard_roots: Vec<F>,
    z: &[F],
    shard_height: usize,
    cap_depth: usize,
) -> Vec<Vec<F>> {
    let mut levels = vec![shard_roots];
    for k in 0..cap_depth {
        let h = shard_height + k;
        let level = &levels[k];
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                z[h]
            };
            next.push(F::poseidon(&[left, right]));
            i += 2;
        }
        levels.push(next);
    }
    levels
}

/// The global root of the sharded tree - equals `Imt::from_leaves(depth, leaves).root()`.
pub fn sharded_root<F: ProtocolField>(leaves: &[F], depth: usize, shard_height: usize) -> F {
    let z = zero_roots(depth);
    let cap_depth = depth - shard_height;
    let levels = cap_levels(
        shard_roots(leaves, shard_height),
        &z,
        shard_height,
        cap_depth,
    );
    let top = &levels[cap_depth];
    if top.is_empty() { z[depth] } else { top[0] }
}

/// The full depth-`depth` inclusion proof for the leaf at `leaf_index`: the
/// within-shard siblings glued to the shared cap path - equals the flat IMT proof.
pub fn sharded_witness<F: ProtocolField>(
    leaves: &[F],
    leaf_index: usize,
    depth: usize,
    shard_height: usize,
) -> InclusionProof<F> {
    let z = zero_roots(depth);
    let shard_size = 1usize << shard_height;
    let cap_depth = depth - shard_height;
    let shard_index = leaf_index >> shard_height;
    let within_index = leaf_index & (shard_size - 1);

    let shard_start = shard_index * shard_size;
    let shard_end = (shard_start + shard_size).min(leaves.len());
    let shard_leaves = &leaves[shard_start..shard_end];
    let mut siblings = Imt::from_leaves(shard_height, shard_leaves)
        .create_proof(within_index)
        .siblings;

    let levels = cap_levels(
        shard_roots(leaves, shard_height),
        &z,
        shard_height,
        cap_depth,
    );
    let mut idx = shard_index;
    for k in 0..cap_depth {
        let row = &levels[k];
        let sib = idx ^ 1;
        siblings.push(if sib < row.len() {
            row[sib]
        } else {
            z[shard_height + k]
        });
        idx >>= 1;
    }

    let top = &levels[cap_depth];
    InclusionProof {
        leaf: leaves[leaf_index],
        index: leaf_index,
        siblings,
        root: if top.is_empty() { z[depth] } else { top[0] },
    }
}
