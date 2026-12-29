// Checks of the core WASM module (curvy_wasm) in a browser worker, written once
// for every build of it.
//
// `runCoreSuite(wasm, vectors, features, progress)` takes the module's exports,
// the committed vectors it compares with and what the build contains:
//
//   threaded    `initThreadPool` is exported and the pool is running
//   bls12381    the `bls12381*` functions and `Bls12381*` classes are exported
//
// A build without an option must not export what it enables. The suite checks:
//
// - bulk construction of the flat, ordered and sharded trees and the frontier over
//   hundreds of leaves, each root against a root folded from scalar Poseidon calls,
//   which take no bulk path; for BLS12-381 also the committed tree vectors;
// - `scan` and `viewerScan` over the committed announcements repeated many times,
//   each match against the committed keys;
// - with `bls12381`, wrong-typed arguments, each refused with an ordinary `Error`,
//   a successful call after the first, and the use and `free()` of a tree that was
//   refused a detached array. `progress('refused')` follows the first refusal and
//   `progress('recovered')` the successful call after it: a module that stalls
//   after a refusal never posts the second.
//
// `vectors` holds the parsed files of crates/core/testdata named in
// `vectorFiles`.
export const vectorFiles = {
  poseidonBls12381: 'poseidon_bls12_381_vectors.json',
  protocolBls12381: 'bls12_381_protocol_vectors.json',
  stealthBls12381: 'stealth_bls12_381_vectors.json',
  stealthBn254: 'stealth_vectors.json',
};

const LEAVES = 513;
const DEPTH = 11;
const SHARD_HEIGHT = 5;
const SCAN_REPEATS = 24;

const check = (condition, message) => {
  if (!condition) throw new Error(message);
};
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const be32 = (value) => {
  const out = new Uint8Array(32);
  let rest = BigInt(value);
  for (let i = 31; i >= 0; i--, rest >>= 8n) out[i] = Number(rest & 0xffn);
  return out;
};
const pack = (values) => {
  const out = new Uint8Array(values.length * 32);
  values.forEach((value, index) => out.set(be32(value), index * 32));
  return out;
};
const decimal = (bytes) => BigInt(`0x${hex(bytes)}`).toString();

// The root of a tree of `depth` over `leaves`, folded one `hash(left, right)` call
// at a time with empty subtrees hashing zeros.
export function serialRoot(hash, leaves, depth) {
  const empty = ['0'];
  for (let level = 0; level < depth; level++) empty.push(hash(empty[level], empty[level]));
  let nodes = leaves.map(String);
  for (let level = 0; level < depth; level++) {
    const parents = [];
    for (let i = 0; i < nodes.length; i += 2) {
      parents.push(hash(nodes[i], i + 1 < nodes.length ? nodes[i + 1] : empty[level]));
    }
    nodes = parents;
  }
  return nodes.length ? nodes[0] : empty[depth];
}

function curveOf(wasm, name) {
  if (name === 'bn254') {
    return {
      name,
      hash: (left, right) => wasm.poseidon([left, right]),
      scan: wasm.scan, viewerScan: wasm.viewerScan, verify: wasm.verifyMerkleProof,
      Merkle: wasm.MerkleTree, Ordered: wasm.OrderedMerkleTree,
      Sharded: wasm.ShardedNotesTree, Frontier: wasm.NotesFrontier,
    };
  }
  return {
    name,
    hash: (left, right) => wasm.bls12381Poseidon([left, right]),
    scan: wasm.bls12381Scan, viewerScan: wasm.bls12381ViewerScan, verify: wasm.bls12381VerifyMerkleProof,
    Merkle: wasm.Bls12381MerkleTree, Ordered: wasm.Bls12381OrderedMerkleTree,
    Sharded: wasm.Bls12381ShardedNotesTree, Frontier: wasm.Bls12381NotesFrontier,
  };
}

// Bulk trees over `LEAVES` leaves against the scalar fold, and their proofs.
function checkTrees(curve) {
  const leaves = Array.from({ length: LEAVES }, (_, index) => String(index + 1));
  const packed = pack(leaves);
  const expected = serialRoot(curve.hash, leaves, DEPTH);
  const roots = {};
  for (const [kind, Tree] of [['flat', curve.Merkle], ['ordered', curve.Ordered]]) {
    const tree = Tree.fromLeaves(DEPTH, packed);
    roots[kind] = decimal(tree.root());
    check(tree.leafCount === LEAVES, `${curve.name} ${kind} tree holds ${tree.leafCount} leaves`);
    for (const index of [0, 255, LEAVES - 1]) {
      const proof = tree.proofAt(index);
      check(curve.verify(DEPTH, proof.leaf, proof.index, proof.siblings, proof.root), `${curve.name} ${kind} proof at ${index}`);
      proof.free();
    }
    const grown = new Tree(DEPTH);
    grown.insertMany(packed);
    check(decimal(grown.root()) === expected, `${curve.name} ${kind} insertMany root`);
    grown.free();
    tree.free();
  }
  const sharded = new curve.Sharded(DEPTH, SHARD_HEIGHT);
  sharded.markOwned(be32(leaves[300]), 300);
  sharded.appendMany(packed);
  roots.sharded = decimal(sharded.root());
  check(sharded.completedShardCount === Math.floor(LEAVES / 2 ** SHARD_HEIGHT), `${curve.name} completed shards`);
  const witness = sharded.witness(be32(leaves[300]));
  check(curve.verify(DEPTH, witness.leaf, witness.index, witness.siblings, witness.root), `${curve.name} sharded witness`);
  witness.free();
  sharded.free();
  const frontier = new curve.Frontier(DEPTH, SHARD_HEIGHT);
  const completed = frontier.appendMany(packed);
  roots.frontier = decimal(frontier.root());
  check(completed.length === Math.floor(LEAVES / 2 ** SHARD_HEIGHT), `${curve.name} frontier completed shards`);
  completed.forEach((shard) => shard.free());
  frontier.free();
  for (const [kind, root] of Object.entries(roots)) check(root === expected, `${curve.name} bulk ${kind} root ${root} is not ${expected}`);
  return { leaves: LEAVES, depth: DEPTH, shardHeight: SHARD_HEIGHT, root: expected, kinds: Object.keys(roots) };
}

// The committed BLS12-381 tree vectors through the bulk constructors.
function checkTreeVectors(curve, protocol) {
  for (const vector of protocol.trees) {
    const packed = pack(vector.leaves);
    for (const Tree of [curve.Merkle, curve.Ordered]) {
      const tree = Tree.fromLeaves(vector.depth, packed);
      check(decimal(tree.root()) === vector.root, `${Tree.name} root of ${vector.leaves.length} leaves at depth ${vector.depth}`);
      tree.free();
    }
  }
  const { depth, shardHeight, cases } = protocol.sharded;
  for (const vector of cases) {
    const tree = new curve.Sharded(depth, shardHeight);
    tree.appendMany(pack(vector.leaves));
    check(decimal(tree.root()) === vector.root, `sharded root of ${vector.leaves.length} leaves`);
    tree.free();
  }
  return { trees: protocol.trees.length, sharded: cases.length };
}

// `scan` and `viewerScan` over each committed scan vector repeated `SCAN_REPEATS`
// times; the matches are sparse and keyed by index.
function checkScan(curve, stealth) {
  let announcements = 0;
  let matches = 0;
  for (const vector of stealth.scan) {
    const key = stealth.keys.find((entry) => entry.k === vector.k);
    check(key, 'a scan vector names a committed key');
    const rs = Array.from({ length: SCAN_REPEATS }, () => vector.Rs).flat();
    const tags = Array.from({ length: SCAN_REPEATS }, () => vector.viewTags).flat();
    const pubs = Array.from({ length: SCAN_REPEATS }, () => vector.spendingPubKeys).flat();
    const privs = Array.from({ length: SCAN_REPEATS }, () => vector.spendingPrivKeys).flat();
    const found = curve.scan(vector.k, vector.v, rs, tags);
    const foundPubs = rs.map(() => '');
    const foundPrivs = rs.map(() => '');
    for (const match of found) {
      foundPubs[match.index] = match.spendingPubKey;
      foundPrivs[match.index] = match.spendingPrivKey;
      match.free();
    }
    check(JSON.stringify(foundPubs) === JSON.stringify(pubs), `${curve.name} scan spending public keys`);
    check(JSON.stringify(foundPrivs) === JSON.stringify(privs), `${curve.name} scan spending private keys`);
    const viewed = curve.viewerScan(vector.v, key.K, rs, tags);
    const viewedPubs = rs.map(() => '');
    for (const match of viewed) {
      viewedPubs[match.index] = match.spendingPubKey;
      match.free();
    }
    check(JSON.stringify(viewedPubs) === JSON.stringify(pubs), `${curve.name} viewer scan spending public keys`);
    announcements += rs.length;
    matches += found.length;
  }
  check(matches > 0, `${curve.name} scan found nothing`);
  return { announcements, matches };
}

// Wrong-typed arguments are refused with an `Error`, never a `RuntimeError`.
// The first refusal is followed by a successful call, bracketed by the
// `refused` and `recovered` stages; the refusals after it, and the tree that was
// handed a detached array, prove the module and the object are intact.
function checkRefusals(wasm, vectors, progress) {
  const refusals = [];
  const refuse = (label, invoke) => {
    try {
      invoke();
      refusals.push({ label, accepted: true });
    } catch (error) {
      refusals.push({
        label,
        accepted: false,
        name: error?.constructor?.name ?? typeof error,
        error: error instanceof Error,
        runtime: error instanceof WebAssembly.RuntimeError,
      });
    }
  };
  const poseidon = vectors.poseidonBls12381.find((vector) => vector.inputs.length === 1);
  const hashes = () => check(wasm.bls12381Poseidon(poseidon.inputs) === poseidon.output, 'a call after a refusal returns the committed hash');
  refuse('bls12381OwnerHash(1, 2, 3)', () => wasm.bls12381OwnerHash(1, 2, 3));
  progress('refused');
  hashes();
  progress('recovered');

  const tree = wasm.Bls12381MerkleTree.fromLeaves(8, pack([1, 2, 3]));
  const root = hex(tree.root());
  const detached = new Uint8Array(32);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  const proof = tree.proofAt(1);
  refuse('bls12381Poseidon("12")', () => wasm.bls12381Poseidon('12'));
  refuse('bls12381Scan(k, v, "12", [])', () => wasm.bls12381Scan('1'.padStart(64, '0'), '1'.padStart(64, '0'), '12', []));
  refuse('bls12381VerifyMerkleProof(2 ** 32 + 8, ...)', () =>
    wasm.bls12381VerifyMerkleProof(2 ** 32 + 8, proof.leaf, proof.index, proof.siblings, proof.root));
  refuse('new Bls12381MerkleTree("8")', () => new wasm.Bls12381MerkleTree('8'));
  refuse('Bls12381MerkleTree.insertMany(detached)', () => tree.insertMany(detached));
  refuse('Bls12381MerkleTree.insert(detached)', () => tree.insert(detached));
  hashes();
  check(hex(tree.root()) === root && tree.leafCount === 3, 'a refused tree call leaves the tree unchanged');
  check(tree.insert(be32(4)) === 3, 'the tree takes a leaf after the refusals');
  proof.free();
  tree.free();
  const failed = refusals.filter((entry) => entry.accepted || !entry.error || entry.runtime || entry.name !== 'Error');
  check(failed.length === 0, `wrong-typed arguments were not all refused with an Error: ${JSON.stringify(failed)}`);
  return refusals;
}

export async function runCoreSuite(wasm, vectors, features, progress = () => {}) {
  const started = performance.now();
  const names = Object.keys(wasm).filter((name) => /^bls12381/i.test(name));
  check((typeof wasm.initThreadPool === 'function') === features.threaded, `initThreadPool is ${features.threaded ? 'missing' : 'exported'} in a ${features.threaded ? 'threaded' : 'portable'} build`);
  check((names.length > 0) === features.bls12381, `${names.length} BLS12-381 functions are exported by a build ${features.bls12381 ? 'with' : 'without'} them`);
  check(features.bls12381 === (typeof wasm.Bls12381MerkleTree === 'function'), 'the BLS12-381 classes are exported with the functions');
  progress('exports');
  const report = { threaded: features.threaded, bls12381: features.bls12381, exports: names.length, curves: {} };
  report.curves.bn254 = { trees: checkTrees(curveOf(wasm, 'bn254')), scan: checkScan(curveOf(wasm, 'bn254'), vectors.stealthBn254) };
  progress('bn254');
  if (features.bls12381) {
    const curve = curveOf(wasm, 'bls12381');
    report.curves.bls12381 = {
      trees: checkTrees(curve),
      treeVectors: checkTreeVectors(curve, vectors.protocolBls12381),
      scan: checkScan(curve, vectors.stealthBls12381),
    };
    progress('bls12381');
    report.refusals = checkRefusals(wasm, vectors, progress);
  }
  report.ms = Math.round(performance.now() - started);
  return report;
}
