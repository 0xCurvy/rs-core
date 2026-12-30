// Proves the Rust core, compiled to wasm and called from the JS runtime, produces
// byte-identical results to the TS oracle (the committed golden vectors).
// Run: node crates/wasm/smoke-test.cjs [path/to/curvy_wasm.js] [--bls12-381]
// (default: crates/wasm/pkg-node, from scripts/build.sh wasm-nodejs)
//
// --bls12-381 says the module was built with the BLS12-381 exports
// (scripts/build.sh wasm-nodejs --bls12-381): every one of them is exercised
// against the committed vectors. Without it the module must export none.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const blsBuild = args.includes("--bls12-381");
const modulePath = args.find((arg) => !arg.startsWith("--"));
const moduleFile = require.resolve(modulePath ? path.resolve(modulePath) : "./pkg-node/curvy_wasm.js");
// The module's linear memory, taken as the module is instantiated.
let memory;
const { Instance } = WebAssembly;
WebAssembly.Instance = class extends Instance {
  constructor(...args) {
    super(...args);
    memory = this.exports.memory;
  }
};
const wasm = require(moduleFile);
WebAssembly.Instance = Instance;

/** The places in the module's memory that hold `secret`. */
function copiesInMemory(secret) {
  const bytes = Buffer.from(memory.buffer);
  const places = [];
  for (let at = bytes.indexOf(secret); at >= 0; at = bytes.indexOf(secret, at + 1)) places.push(at);
  return places;
}

const TD = path.join(__dirname, "../core/testdata");
const poseidonVectors = require(path.join(TD, "poseidon_vectors.json"));
const p2 = require(path.join(TD, "phase2_vectors.json"));
const scalarSignatures = require(path.join(TD, "scalar_signature_vectors.json"));

let checks = 0;
const eq = (a, b, msg) => {
  assert.strictEqual(a, b, msg);
  checks++;
};

// Poseidon
for (const v of poseidonVectors) eq(wasm.poseidon(v.inputs), v.output, `poseidon arity ${v.arity}`);

// Note commitments
for (const n of p2.noteCommitments) {
  const oh = wasm.ownerHash(n.pubX, n.pubY, n.sharedSecret);
  eq(oh, n.ownerHash, "ownerHash");
  eq(wasm.noteId(oh, n.amount, n.token), n.id, "noteId");
  eq(wasm.nullifier(n.sharedSecret, n.pubX, n.pubY), n.nullifier, "nullifier");
}

// pubFromPrivateKey
// Reject malformed corpus keys instead of reproducing lossy Buffer decoding.
const isStrictKey = (hex) => /^[0-9a-fA-F]{64}$/.test(hex);
for (const p of p2.pubFromPrivateKey) {
  if (!isStrictKey(p.privateKeyHex)) {
    assert.throws(
      () => wasm.pubFromPrivateKey(p.privateKeyHex),
      /invalid EdDSA private key/,
      `pubFromPrivateKey must reject ${JSON.stringify(p.privateKeyHex)}`,
    );
    checks++;
    continue;
  }
  const [x, y] = wasm.pubFromPrivateKey(p.privateKeyHex);
  eq(x, p.x, "pubFromPrivateKey.x");
  eq(y, p.y, "pubFromPrivateKey.y");
}

// ephemeralPubKey
for (const e of p2.ephemeralPubKey) {
  const [x, y] = wasm.ephemeralPubKey(e.scalar);
  eq(x, e.x, "ephemeralPubKey.x");
  eq(y, e.y, "ephemeralPubKey.y");
}

// sign
for (const s of p2.sign) {
  const [r8x, r8y, S] = wasm.sign(s.message, s.privateKeyHex);
  eq(r8x, s.R8x, "sign.R8x");
  eq(r8y, s.R8y, "sign.R8y");
  eq(S, s.S, "sign.S");
}

// Direct-scalar public key, signature, and verification.
for (const v of scalarSignatures.vectors) {
  const [x, y] = wasm.pubFromScalar(v.scalar);
  eq(x, v.publicKey.x, "pubFromScalar.x");
  eq(y, v.publicKey.y, "pubFromScalar.y");
  const [r8x, r8y, S] = wasm.signWithScalar(v.message, v.scalar);
  eq(r8x, v.R8.x, "signWithScalar.R8x");
  eq(r8y, v.R8.y, "signWithScalar.R8y");
  eq(S, v.S, "signWithScalar.S");
  eq(wasm.verifyScalarSignature(v.message, x, y, r8x, r8y, S), true, "verifyScalarSignature");
}

// cipher (encrypt + decrypt round-trip)
for (const c of p2.cipher) {
  const [ea, et] = wasm.encryptAmountToken(c.amount, c.token, c.sharedSecret, c.ephemeralKey[0], c.ephemeralKey[1]);
  eq(ea, c.encryptedAmount, "encryptAmountToken.amount");
  eq(et, c.encryptedToken, "encryptAmountToken.token");
  const [a, t] = wasm.decryptAmountToken(c.encryptedAmount, c.encryptedToken, c.sharedSecret, c.ephemeralKey[0], c.ephemeralKey[1]);
  eq(a, c.amount, "decryptAmountToken.amount");
  eq(t, c.token, "decryptAmountToken.token");
}

// sha256BigInt
for (const s of p2.sha256BigInt) eq(wasm.sha256BigInt(s.inputs), s.output, "sha256BigInt");

// Stateful sharded tree: packed boundary, rollover, proof, snapshot and rewind.
const be32 = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");
const packed = (values) => Buffer.concat(values.map(be32));
const field = (bytes) => BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
const leaves = Array.from({ length: 21 }, (_, i) => BigInt(i + 1));
const generic = wasm.MerkleTree.fromLeaves(8, packed(leaves));
eq(generic.leafCount, leaves.length, "generic Merkle leaf count");
eq(generic.getIndex(be32(leaves[9])), 9, "generic Merkle reverse index");
const genericProof = generic.proof(be32(leaves[9]));
assert.equal(
  wasm.verifyMerkleProof(generic.depth, genericProof.leaf, genericProof.index, genericProof.siblings, genericProof.root),
  true,
);
checks++;
eq(
  wasm.verifyMerkleProof(generic.depth, genericProof.leaf, genericProof.index + 2 ** generic.depth, genericProof.siblings, genericProof.root),
  false,
  "Merkle proof rejects index above its capacity",
);
// The expected depth, not the sibling count, fixes the tree height.
for (const depth of [generic.depth - 1, generic.depth + 1]) {
  eq(
    wasm.verifyMerkleProof(depth, genericProof.leaf, genericProof.index, genericProof.siblings, genericProof.root),
    false,
    `Merkle proof rejects expected depth ${depth}`,
  );
}
const firstPair = [field(genericProof.leaf), field(genericProof.siblings.slice(0, 32))].map(String);
if (genericProof.index % 2 === 1) firstPair.reverse();
const internalNode = be32(BigInt(wasm.poseidon(firstPair)));
const truncated = [internalNode, genericProof.index >> 1, genericProof.siblings.slice(32), genericProof.root];
eq(wasm.verifyMerkleProof(generic.depth - 1, ...truncated), true, "truncated proof is a valid shallower proof");
eq(wasm.verifyMerkleProof(generic.depth, ...truncated), false, "Merkle proof rejects an internal node posing as a leaf");
eq(
  wasm.verifyMerkleProof(generic.depth, genericProof.root, 0, new Uint8Array(0), genericProof.root),
  false,
  "Merkle proof rejects the root posing as a zero-sibling leaf",
);
// Positional misuse of the old four-argument form throws instead of passing.
assert.throws(() => wasm.verifyMerkleProof(genericProof.leaf, genericProof.index, genericProof.siblings, genericProof.root));
checks++;
genericProof.free();
generic.free();

const singleton = new wasm.MerkleTree(0);
eq(singleton.leafCount, 0, "depth-zero tree starts empty");
eq(field(singleton.root()), 0n, "empty depth-zero root");
eq(singleton.insert(be32(7n)), 0, "depth-zero first insertion");
const singletonProof = singleton.proofAt(0);
eq(singletonProof.siblings.length, 0, "depth-zero proof has no siblings");
eq(wasm.verifyMerkleProof(0, singletonProof.leaf, 0, singletonProof.siblings, singletonProof.root), true, "depth-zero proof verifies");
eq(wasm.verifyMerkleProof(0, singletonProof.leaf, 1, singletonProof.siblings, singletonProof.root), false, "depth-zero proof rejects nonzero index");
assert.throws(() => singleton.insert(be32(8n)), /full/);
checks++;
singleton.truncate(0);
eq(singleton.leafCount, 0, "depth-zero truncate empties the tree");
eq(singleton.insert(be32(8n)), 0, "depth-zero insertion after truncate");
singletonProof.free();
singleton.free();

const tree = new wasm.ShardedNotesTree(8, 3);
for (const i of [2, 9, 19]) tree.markOwned(be32(leaves[i]), i);
tree.appendMany(packed(leaves));
eq(tree.leafCount, 21, "sharded leaf count");
eq(tree.completedShardCount, 2, "sharded completed count");

const frontier = new wasm.NotesFrontier(8, 3);
const completed = frontier.appendMany(packed(leaves));
eq(frontier.leafCount, 21, "frontier leaf count");
eq(completed.length, 2, "frontier completed shard count");
eq(completed[0].shardIndex, 0, "frontier first shard index");
eq(completed[1].shardIndex, 1, "frontier second shard index");
assert.deepEqual(Buffer.from(frontier.root()), Buffer.from(tree.root()));
checks++;
completed.forEach((shard) => shard.free());

const frontierSnapshot = frontier.snapshot();
const restoredFrontier = wasm.NotesFrontier.restore(frontierSnapshot);
assert.deepEqual(Buffer.from(restoredFrontier.snapshot()), Buffer.from(frontierSnapshot));
checks++;
const frontierAppend = restoredFrontier.append(be32(22n));
eq(frontierAppend.leafIndex, 21, "restored frontier next leaf index");
eq(frontierAppend.hasCompletedShard, false, "restored frontier does not emit an early shard");
frontierAppend.free();

const proof = tree.witness(be32(leaves[2]));
let proofNode = field(proof.leaf);
let proofIndex = proof.index;
for (let level = 0; level < tree.depth; level++) {
  const sibling = field(proof.siblings.slice(level * 32, (level + 1) * 32));
  proofNode = BigInt(
    proofIndex % 2 === 0
      ? wasm.poseidon([proofNode.toString(), sibling.toString()])
      : wasm.poseidon([sibling.toString(), proofNode.toString()]),
  );
  proofIndex >>= 1;
}
eq(proofNode.toString(), field(tree.root()).toString(), "sharded proof verifies");

const dirty = tree.drainDirtyOwnedNotes();
assert.deepEqual(
  dirty.map((w) => [w.leafIndex, w.frozen]),
  [
    [2, true],
    [9, true],
    [19, false],
  ],
);
checks++;
dirty.forEach((w) => w.free());

const snapshot = tree.snapshot();
const restored = wasm.ShardedNotesTree.restore(snapshot);
assert.deepEqual(Buffer.from(restored.snapshot()), Buffer.from(snapshot));
checks++;
const restoredParts = wasm.ShardedNotesTree.restoreParts(8, 3, tree.completedShardRoots(), tree.liveLeaves());
const owned = tree.ownedNotes();
for (const witness of owned) {
  if (witness.frozen) {
    restoredParts.adoptFrozenWitness(witness.noteId, witness.leafIndex, witness.withinShardSiblings);
  } else {
    restoredParts.markOwned(witness.noteId, witness.leafIndex);
  }
  witness.free();
}
assert.deepEqual(Buffer.from(restoredParts.snapshot()), Buffer.from(snapshot));
checks++;
assert.deepEqual(Buffer.from(restored.rewindLiveTo(19)), be32(leaves[19]));
checks++;
assert.throws(
  () => restored.append(be32(21888242871839275222246405745257275088548364400416034343698204186575808495617n)),
  /canonical 32-byte/,
);
checks++;

proof.free();
restoredFrontier.free();
frontier.free();
restoredParts.free();
restored.free();
tree.free();

console.log(`WASM parity smoke test: ${checks} checks passed (Rust→wasm→JS == TS oracle)`);

// Malformed boundary inputs throw JS Errors, preserve the module, and redact values.
const healthyPoseidon = wasm.poseidon(["1"]);
const secretSentinel = "PRIVATE_SENTINEL_1e+21";
for (const invoke of [
  () => wasm.ownerHash("1", "2", "1e+21"),
  () => wasm.ownerHash("1", "2", secretSentinel),
  () => wasm.poseidon([]), () => wasm.poseidon(Array(17).fill("1")),
  () => wasm.poseidon([secretSentinel]), () => wasm.noteId(secretSentinel, "1", "1"),
  () => wasm.nullifier(secretSentinel,"1","1"), () => wasm.ephemeralPubKey(secretSentinel),
  () => wasm.ephemeralPubKey((1n << 256n).toString()),
  () => wasm.sign(secretSentinel,"ab".repeat(32)), () => wasm.sign("9".repeat(79),"ab".repeat(32)),
  () => wasm.sha256BigInt([secretSentinel]), () => wasm.sha256BigInt(["9".repeat(79)]),
  () => wasm.encryptAmountToken("1","1",secretSentinel,"1","1"),
  () => wasm.decryptAmountToken("1","1",secretSentinel,"1","1"),
]) {
  assert.throws(invoke, error => error instanceof Error && !(error instanceof WebAssembly.RuntimeError) && !error.message.includes(secretSentinel));
  assert.equal(wasm.poseidon(["1"]), healthyPoseidon);
  checks++;
}
console.log(`Boundary and parity checks: ${checks}`);

// Raw ephemeral scalars include zero and values above the subgroup order.
assert.deepEqual(wasm.ephemeralPubKey("0"), ["0", "1"]);
assert.deepEqual(wasm.ephemeralPubKey("1"), wasm.pubFromScalar("1"));
const babyjubVectors = require("../core/testdata/babyjubjub_vectors.json");
for (const vector of babyjubVectors.mulPointEscalar) {
  assert.deepEqual(wasm.ephemeralPubKey(vector.scalar), [vector.x, vector.y]);
}
console.log(`Ephemeral scalar regressions: ${babyjubVectors.mulPointEscalar.length + 2} checks passed`);

const assertBoundaryError = invoke => assert.throws(invoke, error =>
  error instanceof Error && !(error instanceof WebAssembly.RuntimeError));
const importedSeed = new Uint8Array(32).fill(1);
const importedScalar = new Uint8Array(32);
importedScalar[0] = 7;
const seedSigner = new wasm.SeedSigner(importedSeed);
const scalarSigner = new wasm.ScalarSigner(importedScalar);
importedSeed.fill(0);
importedScalar.fill(0);
try {
  assert.deepEqual(seedSigner.publicKey(), wasm.pubFromPrivateKey("01".repeat(32)));
  assert.deepEqual(scalarSigner.publicKey(), wasm.pubFromScalar("7"));
  for (const message of ["0", "42", "123456789"]) {
    assert.deepEqual(seedSigner.sign(message), wasm.sign(message, "01".repeat(32)));
    assert.deepEqual(scalarSigner.sign(message), wasm.signWithScalar(message, "7"));
  }
  assertBoundaryError(() => seedSigner.sign((1n << 256n).toString()));
  assertBoundaryError(() => scalarSigner.sign("invalid"));
} finally {
  seedSigner.free();
  scalarSigner.free();
}
assertBoundaryError(() => seedSigner.sign("42"));
assertBoundaryError(() => scalarSigner.publicKey());
for (const size of [0, 1, 31, 33, 100000]) {
  assertBoundaryError(() => new wasm.SeedSigner(new Uint8Array(size)));
  assertBoundaryError(() => new wasm.ScalarSigner(new Uint8Array(size)));
  assertBoundaryError(() => wasm.ephemeralPubKeyBytes(new Uint8Array(size)));
}
assertBoundaryError(() => new wasm.ScalarSigner(new Uint8Array(32)));
assertBoundaryError(() => new wasm.ScalarSigner(new Uint8Array(32).fill(255)));
for (const invalid of [null, undefined, "1".repeat(32), Array(32).fill(1)]) {
  assertBoundaryError(() => new wasm.SeedSigner(invalid));
  assertBoundaryError(() => new wasm.ScalarSigner(invalid));
  assertBoundaryError(() => wasm.ephemeralPubKeyBytes(invalid));
}
assert.deepEqual(wasm.ephemeralPubKeyBytes(new Uint8Array(32)), ["0", "1"]);
assert.deepEqual(wasm.ephemeralPubKeyBytes(new Uint8Array(32).fill(255)), wasm.ephemeralPubKey(((1n << 256n) - 1n).toString()));
assert.equal(wasm.poseidon(["1"]), healthyPoseidon);
// Field and snapshot bytes are Uint8Arrays (a Buffer is one), never another
// array-like or typed array converted element by element.
const byteTree = wasm.MerkleTree.fromLeaves(8, new Uint8Array(packed(leaves)));
const byteShards = new wasm.ShardedNotesTree(8, 3);
eq(byteTree.getIndex(new Uint8Array(be32(leaves[9]))), 9, "a plain Uint8Array field input");
for (const bytes of [
  Array.from(be32(leaves[9])),
  "1".repeat(32),
  new Uint16Array(16),
  new Uint8ClampedArray(32),
  new DataView(new ArrayBuffer(32)),
  { length: 32 },
  null,
  undefined,
]) {
  assertBoundaryError(() => byteTree.getIndex(bytes));
  assertBoundaryError(() => byteTree.insertMany(bytes));
  assertBoundaryError(() => wasm.MerkleTree.fromLeaves(8, bytes));
  assertBoundaryError(() => wasm.verifyMerkleProof(8, bytes, 0, bytes, bytes));
  assertBoundaryError(() => wasm.NotesFrontier.restore(bytes));
  assertBoundaryError(() => wasm.ShardedNotesTree.restore(bytes));
  assertBoundaryError(() => byteShards.append(bytes));
  assertBoundaryError(() => byteTree.buildBoundPendingCommitment(4, bytes));
}
eq(byteTree.leafCount, leaves.length, "refused byte inputs leave the tree unchanged");
eq(byteShards.leafCount, 0, "refused byte inputs leave the sharded tree unchanged");
byteTree.free();
byteShards.free();
console.log("Byte-input and signer lifecycle regressions passed");

// The point at infinity ("0.0") is never a key or announcement: scans skip it,
// sends throw an ordinary Error, and the validators refuse it.
const [metaK, metaV, metaBigK, metaBigV] = wasm.get_meta(
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
);
assert.equal(wasm.dbg_isValidBN254Point("0.0"), false);
assert.equal(wasm.dbg_isValidSECP256k1Point("0.0"), false);
assert.equal(wasm.dbg_isValidSECP256k1Point(metaBigK), true);
assert.equal(wasm.dbg_isValidSECP256k1Point(metaBigV), false);
assert.equal(wasm.dbg_isValidBN254Point(metaBigV), true);
assert.deepEqual(wasm.scan(metaK, metaV, ["0.0"], ["00"]), []);
assert.deepEqual(wasm.viewerScan(metaV, metaBigK, ["0.0"], ["00"]), []);
assertBoundaryError(() => wasm.send("0.0", metaBigV));
assertBoundaryError(() => wasm.send(metaBigK, "0.0"));
assertBoundaryError(() => wasm.viewerScan(metaV, "0.0", [], []));
assert.equal(wasm.poseidon(["1"]), healthyPoseidon);
console.log("Identity-point regressions passed");

// Calldata binding and the calldata-bound pending-notes commitment, against real
// proofs of the bound circuits (words and the [commitment, y, x] each verified with)
// and an independent implementation for word counts and tree states no proof covers.
const calldataVectors = require(path.join(TD, "calldata_binding_vectors.json"));
const packFields = (values) =>
  Uint8Array.from(Buffer.concat(values.map((value) => Buffer.from(BigInt(value).toString(16).padStart(64, "0"), "hex"))));
const unpackFields = (bytes) =>
  Array.from({ length: bytes.length / 32 }, (_, i) => BigInt(`0x${Buffer.from(bytes.slice(32 * i, 32 * i + 32)).toString("hex")}`).toString());
const unpackField = (bytes) => {
  assert.equal(bytes.length, 32);
  return unpackFields(bytes)[0];
};
for (const vector of [...calldataVectors.spend, ...calldataVectors.binding]) {
  const name = vector.circuit ?? vector.name;
  const binding = wasm.bindCalldata(vector.words);
  eq(binding.commitment, vector.commitment, `${name} commitment`);
  eq(binding.y, vector.y, `${name} y`);
  eq(binding.x, vector.x, `${name} x`);
}
assertBoundaryError(() => wasm.bindCalldata([]));
assertBoundaryError(() =>
  wasm.bindCalldata(["21888242871839275222246405745257275088548364400416034343698204186575808495617"]),
);
assertBoundaryError(() => wasm.bindCalldata(Array.from({ length: 8193 }, () => "1")));
// Only an array of strings: not a string's characters, any other array-like or
// iterable, or values that would convert to strings.
for (const words of ["123", new Set(["1"]), { length: 1, 0: "1" }, [1], ["1", 2], [, "1"]]) {
  assertBoundaryError(() => wasm.bindCalldata(words));
}
// The packed bound commitment against the decimal vectors: every field it
// returns is packed, the circuit input is JSON.
const checkBound = (bound, expected, label) => {
  eq(unpackField(bound.newNotesRoot), expected.newNotesRoot, `${label} newNotesRoot`);
  eq(String(bound.newNoteIndex), expected.newNoteIndex, `${label} newNoteIndex`);
  eq(unpackField(bound.commitment), expected.commitment, `${label} commitment`);
  eq(unpackField(bound.y), expected.y, `${label} y`);
  eq(unpackField(bound.x), expected.x, `${label} x`);
  assert.deepEqual(unpackFields(bound.noteIds), expected.noteIds);
  eq(JSON.parse(bound.circuitInputJson).x, expected.x, `${label} circuit input x`);
};
{
  const { batchSize, treeDepth, commits } = calldataVectors.pendingNotesCommitment;
  const frontier = wasm.NotesFrontier.production();
  const tree = new wasm.MerkleTree(treeDepth);
  for (const commit of commits) {
    eq(Buffer.from(frontier.nextLeafFrontier()).toString("hex"), Buffer.from(tree.nextLeafFrontier()).toString("hex"), "frontier");
    const fromFrontier = frontier.buildBoundPendingCommitment(batchSize, packFields(commit.noteIds));
    const fromTree = tree.buildBoundPendingCommitment(batchSize, packFields(commit.noteIds));
    checkBound(fromFrontier, commit, "bound from the frontier");
    checkBound(fromTree, commit, "bound from the tree");
  }
  const root = Buffer.from(tree.root()).toString("hex");
  const leafCount = tree.leafCount;
  assertBoundaryError(() => tree.buildBoundPendingCommitment(4, packFields(["7", "0"])));
  assertBoundaryError(() => tree.buildBoundPendingCommitment(4, packFields([commits[0].noteIds[0]])));
  // Batch sizes are integers in range, never wrapped or truncated into one, and
  // numbers, never converted from another type.
  for (const batchSize of [2 ** 32 + 4, 4.9, -1, Number.NaN, 0, 4097, "4", true, [4], 4n, null, undefined]) {
    assertBoundaryError(() => tree.buildBoundPendingCommitment(batchSize, packFields(["7"])));
    assertBoundaryError(() => frontier.buildBoundPendingCommitment(batchSize, packFields(["7"])));
  }
  eq(Buffer.from(tree.root()).toString("hex"), root, "a refused batch leaves the tree unchanged");
  eq(tree.leafCount, leafCount, "a refused batch leaves the leaf count unchanged");
}
{
  const { batchSize, cases } = calldataVectors.pendingNotesCommitmentFromState;
  for (const vector of cases) {
    const frontier = wasm.NotesFrontier.restore(Buffer.from(vector.snapshot, "hex"));
    eq(unpackField(frontier.root()), vector.currentNotesRoot, `${vector.name} root`);
    assert.deepEqual(unpackFields(frontier.nextLeafFrontier()), vector.frontier);
    checkBound(frontier.buildBoundPendingCommitment(batchSize, packFields(vector.noteIds)), vector, vector.name);
    frontier.free();
  }
}
console.log("Calldata binding and bound pending-commitment vectors passed");

// Account secret: committed vectors, round trips and error codes.
{
  const vectors = require("../core/testdata/account_secret_vectors.json");
  const hex = (bytes) => Buffer.from(bytes).toString("hex");
  const bytes = (text) => new Uint8Array(Buffer.from(text, "hex"));
  const secretHex = (secret) => hex(secret.exportForDeviceCopy());
  let secretChecks = 0;
  const same = (a, b, msg) => {
    assert.strictEqual(a, b, msg);
    secretChecks++;
  };
  const throwsCode = (invoke, code, fields, msg) => {
    assert.throws(invoke, (error) => {
      assert.ok(error instanceof Error, `${msg}: not an Error`);
      assert.strictEqual(error.code, code, `${msg}: code`);
      for (const [key, value] of Object.entries(fields)) assert.strictEqual(error[key], value, `${msg}: ${key}`);
      return true;
    });
    secretChecks++;
  };

  same(Buffer.from(wasm.prfInputDerive()).toString("utf8"), vectors.labels.prfInputDerive, "prfInputDerive");
  same(Buffer.from(wasm.prfInputWrap()).toString("utf8"), vectors.labels.prfInputWrap, "prfInputWrap");

  for (const { entropy, mnemonic } of vectors.bip39) {
    if (/^0+$/.test(entropy)) {
      throwsCode(() => wasm.AccountSecret.fromPhrase(mnemonic), "zero-secret", {}, "phrase of zeros");
      assert.throws(() => wasm.AccountSecret.fromDeviceCopy(bytes(entropy)), /all zero/);
      continue;
    }
    const secret = wasm.AccountSecret.fromPhrase(mnemonic);
    same(secretHex(secret), entropy, "fromPhrase");
    secret.free();
    const copy = wasm.AccountSecret.fromDeviceCopy(bytes(entropy));
    same(copy.phrase(), mnemonic, "phrase");
    copy.free();
  }

  for (const v of vectors.passkey) {
    const derived = wasm.AccountSecret.fromPasskeyPrf(bytes(v.prfOutput));
    same(secretHex(derived), v.secret, "fromPasskeyPrf");
    derived.free();
    const wrapped = wasm.AccountSecret.fromDeviceCopy(bytes(v.wrappedSecret));
    same(hex(wrapped.wrapForPasskey(bytes(v.prfOutput))), v.blob, "wrapForPasskey");
    wrapped.free();
    const opened = wasm.AccountSecret.unwrapWithPasskey(bytes(v.prfOutput), bytes(v.blob));
    same(secretHex(opened), v.wrappedSecret, "unwrapWithPasskey");
    opened.free();
  }

  for (const v of vectors.accountCheck) {
    const secret = wasm.AccountSecret.fromDeviceCopy(bytes(v.secret));
    same(hex(secret.accountCheckId()), v.accountCheckId, "accountCheckId");
    secret.free();
  }

  // Generation, passkey wrap and device copy round trips.
  const { secret, origin } = wasm.AccountSecret.generate();
  assert.deepStrictEqual(origin, { kind: "generated", source: "webcrypto.getRandomValues" });
  secretChecks++;
  const other = wasm.AccountSecret.generate();
  assert.notStrictEqual(secretHex(other.secret), secretHex(secret));
  secretChecks++;
  other.secret.free();

  const prf = new Uint8Array(32).fill(0x42);
  const blob = secret.wrapForPasskey(prf);
  same(blob.length, 73, "blob length");
  const opened = wasm.AccountSecret.unwrapWithPasskey(prf, blob);
  same(secretHex(opened), secretHex(secret), "passkey round trip");
  opened.free();
  const otherPrf = prf.slice();
  otherPrf[0] ^= 1;
  throwsCode(() => wasm.AccountSecret.unwrapWithPasskey(otherPrf, blob), "unwrap-failed", {}, "other passkey");
  const altered = blob.slice();
  altered[72] ^= 0x80;
  throwsCode(() => wasm.AccountSecret.unwrapWithPasskey(prf, altered), "unwrap-failed", {}, "altered blob");

  // The published accounts, and the blobs and phrases to refuse.
  const published = require("../core/testdata/v4_account.json");
  const wrapPrf = bytes(published.wrapPrfOutput);
  const fromPrf = wasm.AccountSecret.fromPasskeyPrf(bytes(published.derivePrfOutput));
  same(secretHex(fromPrf), published.accounts[0].accountSecret, "published derived account");
  fromPrf.free();
  for (const account of published.accounts) {
    const opened = wasm.AccountSecret.unwrapWithPasskey(wrapPrf, bytes(account.passkeyBlob));
    same(secretHex(opened), account.accountSecret, `${account.name}: blob`);
    opened.free();
    const restored = wasm.AccountSecret.fromPhrase(account.phrase);
    same(secretHex(restored), account.accountSecret, `${account.name}: phrase`);
    same(restored.phrase(), account.phrase, `${account.name}: words`);
    same(hex(restored.accountCheckId()), account.checkId, `${account.name}: check id`);
    same(hex(restored.wrapForPasskey(wrapPrf)), account.passkeyBlob, `${account.name}: wrap`);
    for (const { version, seed } of account.viewKeys) {
      same(hex(restored.mlkem1024ViewKeySeed(version)), seed, `${account.name}: view key ${version}`);
    }
    restored.free();
  }
  const blobCodes = ["unknown-version", "unwrap-failed", "unwrap-failed", "invalid-argument", "unwrap-failed"];
  assert.strictEqual(published.refusedBlobs.length, blobCodes.length);
  published.refusedBlobs.forEach((refused, i) => {
    const open = () => wasm.AccountSecret.unwrapWithPasskey(wrapPrf, bytes(refused.blob));
    throwsCode(open, blobCodes[i], {}, refused.case);
  });
  const phraseCodes = [
    ["word-count", { wordCount: 23 }],
    ["unknown-word", { position: 7 }],
    ["checksum", {}],
    ["zero-secret", {}],
  ];
  assert.strictEqual(published.refusedPhrases.length, phraseCodes.length);
  published.refusedPhrases.forEach((refused, i) => {
    throwsCode(() => wasm.AccountSecret.fromPhrase(refused.phrase), ...phraseCodes[i], refused.case);
  });
  const newer = new Uint8Array(90);
  newer[0] = 2;
  throwsCode(() => wasm.AccountSecret.unwrapWithPasskey(wrapPrf, newer), "unknown-version", {}, "a longer blob of a newer version");
  throwsCode(() => wasm.AccountSecret.unwrapWithPasskey(wrapPrf, new Uint8Array(0)), "invalid-argument", { argument: "blob" }, "an empty blob");
  const zeros = new Uint8Array(32);
  assert.throws(() => wasm.AccountSecret.fromPasskeyPrf(zeros), /all zero/);
  assert.throws(() => secret.wrapForPasskey(zeros), /all zero/);
  throwsCode(() => wasm.AccountSecret.fromHostRandom(zeros, "host"), "zero-secret", {}, "host bytes of zeros");
  throwsCode(() => wasm.AccountSecret.fromDeviceCopy(zeros), "zero-secret", {}, "a device copy of zeros");

  // A passkey of another account is refused when the caller knows whose it wants.
  {
    const derive = bytes(published.derivePrfOutput);
    const checkId = bytes(published.accounts[0].checkId);
    const same0 = wasm.AccountSecret.fromPasskeyPrf(derive, checkId);
    same(secretHex(same0), published.accounts[0].accountSecret, "the expected account");
    same0.free();
    wasm.AccountSecret.fromPasskeyPrf(derive, undefined).free();
    throwsCode(() => wasm.AccountSecret.fromPasskeyPrf(prf, checkId), "other-account", {}, "another passkey");
    throwsCode(() => wasm.AccountSecret.fromPasskeyPrf(derive, checkId.slice(1)), "invalid-argument", { argument: "expectedCheckId" }, "a short check id");
    // WebAuthn gives the PRF output as an ArrayBuffer.
    const fromBuffer = wasm.AccountSecret.fromPasskeyPrf(derive.slice().buffer, checkId);
    same(secretHex(fromBuffer), published.accounts[0].accountSecret, "an ArrayBuffer");
    same(hex(fromBuffer.wrapForPasskey(wrapPrf.slice().buffer)), published.accounts[0].passkeyBlob, "wraps with an ArrayBuffer");
    fromBuffer.free();
    throwsCode(() => wasm.AccountSecret.fromPasskeyPrf(new ArrayBuffer(31)), "invalid-argument", { argument: "prf" }, "a short ArrayBuffer");
    throwsCode(() => wasm.AccountSecret.fromPasskeyPrf(new DataView(new ArrayBuffer(32))), "invalid-argument", { argument: "prf" }, "a DataView");
  }

  // A generator that fails gives an error and no account.
  const { getRandomValues } = globalThis.crypto;
  globalThis.crypto.getRandomValues = () => {
    throw new Error("no entropy");
  };
  try {
    throwsCode(() => wasm.AccountSecret.generate(), "randomness", {}, "no randomness");
  } finally {
    globalThis.crypto.getRandomValues = getRandomValues;
  }

  const copy = secret.exportForDeviceCopy();
  const restored = wasm.AccountSecret.fromDeviceCopy(copy);
  copy.fill(0);
  same(hex(restored.accountCheckId()), hex(secret.accountCheckId()), "device copy round trip");
  same(wasm.AccountSecret.fromPhrase(secret.phrase()).phrase(), secret.phrase(), "phrase round trip");
  restored.free();
  secret.free();

  const host = new Uint8Array(32).map((_, i) => i * 7);
  const fromHost = wasm.AccountSecret.fromHostRandom(host, "SecRandomCopyBytes");
  assert.deepStrictEqual(fromHost.origin, { kind: "host-supplied", source: "SecRandomCopyBytes" });
  secretChecks++;
  same(secretHex(fromHost.secret), hex(host), "fromHostRandom keeps the bytes");
  fromHost.secret.free();

  // Phrase errors carry a code and, for unknown words, the 1-based position.
  const words = vectors.bip39[1].mnemonic.split(" ");
  same(secretHex(wasm.AccountSecret.fromPhrase(`  ${words.join("\t ").toUpperCase()} \n`)), vectors.bip39[1].entropy, "normalized");
  for (const count of [12, 23, 25]) {
    const phrase = Array.from({ length: count }, (_, i) => words[i % words.length]).join(" ");
    throwsCode(() => wasm.AccountSecret.fromPhrase(phrase), "word-count", { wordCount: count }, `${count} words`);
  }
  for (const [position, word] of [[1, "abandonn"], [7, "bitcoin"], [24, "abandön"]]) {
    const changed = words.slice();
    changed[position - 1] = word;
    throwsCode(() => wasm.AccountSecret.fromPhrase(changed.join(" ")), "unknown-word", { position }, `unknown word ${position}`);
  }
  const badChecksum = words.slice();
  badChecksum[23] = "abandon";
  throwsCode(() => wasm.AccountSecret.fromPhrase(badChecksum.join(" ")), "checksum", {}, "checksum");

  // Byte inputs are exact-length Uint8Arrays.
  for (const bad of [new Uint8Array(31), new Uint8Array(33), Array.from(prf), "00".repeat(32)]) {
    assert.throws(() => wasm.AccountSecret.fromPasskeyPrf(bad));
    assert.throws(() => wasm.AccountSecret.fromDeviceCopy(bad));
    secretChecks += 2;
  }
  assert.throws(() => wasm.AccountSecret.unwrapWithPasskey(prf, new Uint8Array(39)));
  secretChecks++;

  const list = wasm.englishWordlist();
  same(list.length, 2048, "word list length");
  same(list[0], "abandon", "first word");
  assert.deepStrictEqual(wasm.englishWordsByPrefix("zo"), ["zone", "zoo"]);
  secretChecks++;
  assert.deepStrictEqual(wasm.englishWordsByPrefix("qz"), []);
  secretChecks++;
  for (const bad of [123, null, undefined, words, new String("zo")]) {
    assert.throws(() => wasm.englishWordsByPrefix(bad), /prefix must be a string/);
    assert.throws(() => wasm.AccountSecret.fromPhrase(bad), /phrase must be a string/);
    assert.throws(() => wasm.AccountSecret.fromHostRandom(prf, bad), /source must be a string/);
    secretChecks += 3;
  }

  // Once an account is freed, no copy of its secret or of a passkey output is left.
  const kept = require("node:crypto").createHash("sha256").update("a secret to search for").digest();
  const donor = wasm.AccountSecret.fromDeviceCopy(new Uint8Array(kept));
  assert.ok(copiesInMemory(kept).length > 0, "a live account is found");
  const donorPhrase = donor.phrase();
  const donorBlob = donor.wrapForPasskey(prf);
  donor.free();
  const makers = {
    fromDeviceCopy: () => wasm.AccountSecret.fromDeviceCopy(new Uint8Array(kept)),
    fromHostRandom: () => wasm.AccountSecret.fromHostRandom(new Uint8Array(kept), "host").secret,
    fromPhrase: () => wasm.AccountSecret.fromPhrase(donorPhrase),
    unwrapWithPasskey: () => wasm.AccountSecret.unwrapWithPasskey(prf, donorBlob),
    fromPasskeyPrf: () => wasm.AccountSecret.fromPasskeyPrf(prf),
  };
  for (const [name, make] of Object.entries(makers)) {
    const made = make();
    const secretOf = Buffer.from(made.exportForDeviceCopy());
    const viewKey = wasm.MlKem1024ViewKey.fromAccountSecret(made, 0);
    const seed = Buffer.from(made.mlkem1024ViewKeySeed(0));
    viewKey.free();
    made.free();
    for (const [what, value] of [["secret", secretOf], ["prf output", Buffer.from(prf)], ["view key seed", seed]]) {
      assert.deepStrictEqual(copiesInMemory(value), [], `${name}: ${what} left in memory`);
      secretChecks++;
    }
  }

  console.log(`Account secret checks passed: ${secretChecks}`);
}

// ML-KEM-1024 delivery: committed vectors, round trips and error codes.
{
  const v = require("../core/testdata/mlkem1024_delivery_vectors.json");
  const hex = (bytes) => Buffer.from(bytes).toString("hex");
  const bytes = (text) => new Uint8Array(Buffer.from(text, "hex"));
  let deliveryChecks = 0;
  const same = (a, b, msg) => {
    assert.deepStrictEqual(a, b, msg);
    deliveryChecks++;
  };
  const throwsCode = (invoke, code, fields, msg) => {
    assert.throws(invoke, (error) => {
      assert.ok(error instanceof Error, `${msg}: not an Error`);
      assert.strictEqual(error.code, code, `${msg}: code`);
      for (const [key, value] of Object.entries(fields)) assert.strictEqual(error[key], value, `${msg}: ${key}`);
      return true;
    });
    deliveryChecks++;
  };
  const opened = ({ output, paymentSecret }) => ({ ...output, noteSecret: hex(output.noteSecret), paymentSecret: hex(paymentSecret) });

  const keys = v.viewKeys.map((key) => wasm.MlKem1024ViewKey.fromViewKeySeed(bytes(key.viewKeySeed)));
  for (const [i, key] of v.viewKeys.entries()) {
    same(hex(keys[i].viewPublicKey()), key.viewPublicKey, `view public key ${i}`);
    same(hex(keys[i].viewPublicKeyHash()), key.viewPublicKeyHash, `view public key hash ${i}`);
    same(hex(wasm.mlkem1024ViewPublicKeyHash(bytes(key.viewPublicKey))), key.viewPublicKeyHash, `hash ${i}`);
  }
  for (const mode of ["conformant", "fast"]) {
  for (const key of keys) key.setScanMode(mode);
  same(keys.map((key) => key.scanMode()), keys.map(() => mode), `scan mode ${mode}`);
  for (const payment of v.payments) {
    for (const [scanner, key] of keys.entries()) {
      const scanned = key.scanAnnouncement(bytes(payment.announcement));
      if (scanner === payment.recipient) {
        const { amount, tokenId, noteSecret } = payment.output;
        same(opened(scanned), { amount, tokenId, noteSecret, paymentSecret: payment.paymentSecret }, "payment opens");
      }
      else same(scanned, undefined, "payment to another view key");
    }
  }
  for (const record of v.portalRecords) {
    for (const [scanner, key] of keys.entries()) {
      const blinding = key.scanPortalRecord(bytes(record.portalRecord));
      same(blinding === undefined ? undefined : hex(blinding), scanner === record.recipient ? record.portalOwnerBlinding : undefined, "portal record");
    }
  }
  for (const c of v.rejectedAnnouncements) same(keys[c.scanner].scanAnnouncement(bytes(c.announcement)), undefined, c.case);
  for (const c of v.rejectedPortalRecords) same(keys[c.scanner].scanPortalRecord(bytes(c.portalRecord)), undefined, c.case);
  for (const c of v.alteredOutputs) {
    const { amount, tokenId } = keys[c.scanner].scanAnnouncement(bytes(c.announcement)).output;
    same({ amount, tokenId }, c.output, c.case);
  }
  }
  throwsCode(() => keys[0].setScanMode("quick"), "invalid-argument", { argument: "mode" }, "an unknown mode");

  const page = [...v.payments.map((p) => bytes(p.announcement)), new Uint8Array(10)];
  same(keys[0].scanAnnouncements(page).map((m) => m.index), v.payments.flatMap((p, i) => (p.recipient === 0 ? [i] : [])), "page scan");
  same(keys[1].scanPortalRecords([new Uint8Array(3), ...v.portalRecords.map((r) => bytes(r.portalRecord))]).map((m) => m.index), [3], "portal page scan");

  // Round trips through the account secret and both payer functions.
  const secret = wasm.AccountSecret.fromDeviceCopy(new Uint8Array(32).fill(3));
  const recipient = wasm.MlKem1024ViewKey.fromAccountSecret(secret, 5);
  const other = wasm.MlKem1024ViewKey.fromAccountSecret(secret, 6);
  const output = { amount: "79228162514264337593543950335", tokenId: 4294967295 };
  const sent = wasm.mlkem1024SendPayment(recipient.viewPublicKey(), output);
  same(sent.announcement.length, 1592, "announcement length");
  const received = recipient.scanAnnouncement(sent.announcement);
  same(opened(received), { ...output, noteSecret: hex(sent.noteSecret), paymentSecret: hex(sent.paymentSecret) }, "payment round trip");
  same(sent.noteSecret[0] & 0xc0, 0, "a 254-bit note secret");
  same(other.scanAnnouncement(sent.announcement), undefined, "other key version");
  const portal = wasm.mlkem1024SendPortalRecord(recipient.viewPublicKey());
  same(hex(recipient.scanPortalRecord(portal.portalRecord)), hex(portal.portalOwnerBlinding), "portal round trip");

  const text = (value) => new TextEncoder().encode(value);
  const context = { service: "curvy.box", action: "login", id: "c-1", expiresAt: 1_800_000_000, parameters: [text("alice"), new Uint8Array(0)] };
  const asked = wasm.mlkem1024AccountChallenge(recipient.viewPublicKey(), context);
  same([asked.challenge.length, asked.answer.length].join(), "1568,32", "account challenge lengths");
  const answer = recipient.answerAccountChallenge(asked.challenge, { ...context });
  same(hex(answer), hex(asked.answer), "account challenge round trip");
  same(wasm.mlkem1024VerifyAccountAnswer(asked.answer, answer), true, "the right answer");
  const answered = (key, changes) => wasm.mlkem1024VerifyAccountAnswer(asked.answer, key.answerAccountChallenge(asked.challenge, { ...context, ...changes }));
  same(answered(other, {}), false, "another key");
  for (const changes of [
    { service: "curvy.bo" }, { action: "register" }, { id: "c-2" }, { expiresAt: 1_800_000_001 }, { parameters: [] },
    { parameters: [text("alice")] }, { parameters: [new Uint8Array(0), text("alice")] }, { parameters: [text("alic"), text("e")] },
    { service: "curvy.boxl", action: "ogin" },
  ]) same(answered(recipient, changes), false, `context ${JSON.stringify(changes)}`);
  for (const wrong of [answer.slice(1), new Uint8Array(0), new Uint8Array([...answer, 0])]) {
    same(wasm.mlkem1024VerifyAccountAnswer(asked.answer, wrong), false, "an answer of another length");
  }
  throwsCode(() => wasm.mlkem1024VerifyAccountAnswer(asked.answer.slice(1), answer), "invalid-argument", { argument: "expected" }, "a short expected answer");
  for (const key of ["service", "action", "id"]) {
    throwsCode(() => wasm.mlkem1024AccountChallenge(recipient.viewPublicKey(), { ...context, [key]: "" }), "invalid-context", {}, `an empty ${key}`);
    throwsCode(() => recipient.answerAccountChallenge(asked.challenge, { ...context, [key]: "" }), "invalid-context", {}, `an empty ${key}`);
    for (const bad of [undefined, 1, null, new String("a")]) {
      throwsCode(() => recipient.answerAccountChallenge(asked.challenge, { ...context, [key]: bad }), "invalid-argument", { argument: `context.${key}` }, `${key} ${String(bad)}`);
    }
  }
  for (const expiresAt of [undefined, -1, 1.5, "1", 1n, 2 ** 53, Number.NaN, new Date()]) {
    throwsCode(() => recipient.answerAccountChallenge(asked.challenge, { ...context, expiresAt }), "invalid-argument", { argument: "context.expiresAt" }, `expiresAt ${String(expiresAt)}`);
  }
  for (const parameters of [undefined, "alice", ["alice"], new Uint8Array(1), [1]]) {
    throwsCode(() => recipient.answerAccountChallenge(asked.challenge, { ...context, parameters }), "invalid-argument", { argument: "context.parameters" }, `parameters ${String(parameters)}`);
  }
  for (const bad of [undefined, null, "login", text("service|login"), Object.defineProperty({}, "service", { get() { throw new Error("read"); } })]) {
    throwsCode(() => recipient.answerAccountChallenge(asked.challenge, bad), "invalid-argument", { argument: "context.service" }, `context ${typeof bad}`);
  }
  for (const length of [0, 1567, 1569]) {
    throwsCode(() => recipient.answerAccountChallenge(new Uint8Array(length), context), "invalid-argument", { argument: "challenge" }, `a challenge of ${length} bytes`);
  }

  // Error codes and exact-length inputs.
  const badKey = recipient.viewPublicKey();
  badKey[0] = 0xff;
  badKey[1] |= 0x0f;
  throwsCode(() => wasm.mlkem1024SendPayment(badKey, output), "invalid-view-public-key", {}, "invalid key");
  for (const amount of ["0", "01", "+1", "-1", "1.5", "", " 1", "0x10", "79228162514264337593543950336", 5, 5n, undefined]) {
    throwsCode(() => wasm.mlkem1024SendPayment(recipient.viewPublicKey(), { amount, tokenId: 1 }), "invalid-amount", {}, `amount ${String(amount)}`);
  }
  for (const tokenId of [-1, 2 ** 32, 1.5, "1", undefined]) {
    throwsCode(() => wasm.mlkem1024SendPayment(recipient.viewPublicKey(), { amount: "1", tokenId }), "invalid-token-id", {}, `tokenId ${String(tokenId)}`);
  }
  // A generator that fails gives an error and no record.
  {
    const { getRandomValues } = globalThis.crypto;
    globalThis.crypto.getRandomValues = () => {
      throw new Error("no entropy");
    };
    try {
      throwsCode(() => wasm.mlkem1024SendPayment(recipient.viewPublicKey(), output), "randomness", {}, "payment without randomness");
      throwsCode(() => wasm.mlkem1024SendPortalRecord(recipient.viewPublicKey()), "randomness", {}, "portal record without randomness");
    } finally {
      globalThis.crypto.getRandomValues = getRandomValues;
    }
  }
  for (const length of [0, 23, 1575, 1576, 1591, 1593]) {
    same(recipient.scanAnnouncement(new Uint8Array(length)), undefined, `length ${length}`);
  }
  for (const length of [0, 1575, 1577, 1592]) same(recipient.scanPortalRecord(new Uint8Array(length)), undefined, `length ${length}`);
  for (const bad of [new Uint8Array(63), new Uint8Array(65), "00".repeat(64)]) {
    assert.throws(() => wasm.MlKem1024ViewKey.fromViewKeySeed(bad));
    deliveryChecks++;
  }
  assert.throws(() => recipient.scanAnnouncement("00".repeat(1592)), /announcement must be a Uint8Array/);
  assert.throws(() => recipient.scanAnnouncements([sent.announcement, "00"]), /announcements must be an array of Uint8Array/);
  assert.throws(() => wasm.MlKem1024ViewKey.fromAccountSecret(secret, -1), /keyVersion/);
  deliveryChecks += 3;

  for (const key of [...keys, recipient, other]) key.free();
  secret.free();
  console.log(`ML-KEM-1024 delivery checks passed: ${deliveryChecks}`);
}

// ML-KEM-1024 short records: every one of the published v4 records and the error
// codes. Field elements are 32-byte arrays here.
{
  const v = require("../core/testdata/v4_delivery.json");
  const hex = (bytes) => Buffer.from(bytes).toString("hex");
  const bytes = (text) => new Uint8Array(Buffer.from(text, "hex"));
  const be32 = (decimal) => bytes(BigInt(decimal).toString(16).padStart(64, "0"));
  let recordChecks = 0;
  const same = (a, b, msg) => {
    assert.deepStrictEqual(a, b, msg);
    recordChecks++;
  };
  const throwsCode = (invoke, code, msg) => {
    assert.throws(invoke, (error) => {
      assert.ok(error instanceof Error, `${msg}: not an Error`);
      assert.strictEqual(error.code, code, `${msg}: code`);
      return true;
    });
    recordChecks++;
  };
  const viewKey = (name, version) => {
    const secret = wasm.AccountSecret.fromDeviceCopy(bytes(v.accounts[name].accountSecret));
    const key = wasm.MlKem1024ViewKey.fromAccountSecret(secret, version);
    secret.free();
    return key;
  };
  const opened = (output) => ({ ...output, noteSecret: hex(output.noteSecret) });
  const expected = (note) => ({ amount: note.amount, tokenId: note.token, noteSecret: note.noteSecret });
  const checkShort = (records, note) => {
    const { slot, amount, token: tokenId } = note;
    const noteId = be32(note.noteId);
    same(hex(records.noteSecret(slot)), note.noteSecret, "note secret");
    same(hex(records.seal(slot, { amount, tokenId }, noteId)), note.record, `${note.form} record`);
    same(opened(records.open(slot, bytes(note.record), noteId)), expected(note), `${note.form} record opens`);
    same(records.open((slot + 1) % 4, bytes(note.record), noteId), undefined, "another slot");
    same(hex(records.tags().slice(8 * slot, 8 * slot + 8)), note.record.slice(0, 16), "tag");
    records.free();
  };

  const pool = bytes(v.pool.slice(2));
  const nullifier = be32(v.firstNullifier);
  for (const { selfVersion, notes } of v.spends) {
    for (const note of notes) {
      if (note.form === "announcement") {
        const key = viewKey(note.owner === "payee" ? "payee" : "curvy", 0);
        same(opened(key.scanAnnouncement(bytes(note.record)).output), expected(note), "announcement opens");
        key.free();
      } else if (note.form === "self") {
        const key = viewKey("payer", selfVersion);
        const tags = key.selfRecordTags(v.chainId, pool, new Uint8Array([...nullifier, ...new Uint8Array(32)]));
        same(tags.length, 64, "tags of two spends");
        same(hex(tags.slice(8 * note.slot, 8 * note.slot + 8)), note.record.slice(0, 16), "self record tag");
        checkShort(key.selfRecords(v.chainId, pool, nullifier), note);
        key.free();
      } else if (note.form === "linked") {
        const key = viewKey("curvy", 0);
        checkShort(wasm.MlKem1024ShortRecords.linked(key.scanAnnouncement(bytes(notes[3].record)).paymentSecret), note);
        key.free();
      }
    }
  }
  for (const portal of [v.portal, v.exit]) {
    const key = viewKey(portal.owner, 0);
    same(hex(key.scanPortalRecord(bytes(portal.record))), portal.blinding, "portal record");
    key.free();
  }
  const payee = viewKey("payee", 1);
  const sessionKey = wasm.mlkem1024SessionKey(payee.scanAnnouncement(bytes(v.channel.firstRecord)).paymentSecret);
  same(hex(sessionKey), v.channel.channelKey, "session key");
  for (const note of v.channel.later) checkShort(wasm.MlKem1024ShortRecords.session(sessionKey, note.cycle), note);

  for (const chainId of [0, -1, 1.5, 2 ** 53, "100", 100n, undefined]) {
    throwsCode(() => payee.selfRecords(chainId, pool, nullifier), "invalid-chain-id", `chainId ${String(chainId)}`);
    throwsCode(() => payee.selfRecordTags(chainId, pool, nullifier), "invalid-chain-id", `chainId ${String(chainId)}`);
  }
  assert.throws(() => payee.selfRecords(1, new Uint8Array(19), nullifier), /pool must be a Uint8Array containing exactly 20 bytes/);
  assert.throws(() => payee.selfRecords(1, pool, new Uint8Array(31)), /firstNullifier must be/);
  assert.throws(() => payee.selfRecordTags(1, pool, new Uint8Array(33)), /32 bytes for each spend/);
  assert.throws(() => wasm.MlKem1024ShortRecords.linked(new Uint8Array(31)), /paymentSecret must be/);
  assert.throws(() => wasm.mlkem1024SessionKey(new Uint8Array(33)), /paymentSecret must be/);
  recordChecks += 5;
  same(payee.selfRecordTags(1, pool, new Uint8Array(0)).length, 0, "no spends");
  for (const cycle of [0, 1, 2 ** 32, 2.5, "2", undefined]) {
    throwsCode(() => wasm.MlKem1024ShortRecords.session(sessionKey, cycle), "invalid-cycle", `cycle ${String(cycle)}`);
  }
  const records = wasm.MlKem1024ShortRecords.session(sessionKey, 2);
  const output = { amount: "1", tokenId: 1 };
  for (const slot of [-1, 4, 0.5, "0", null, undefined]) {
    throwsCode(() => records.noteSecret(slot), "invalid-slot", `slot ${String(slot)}`);
    throwsCode(() => records.seal(slot, output, nullifier), "invalid-slot", `slot ${String(slot)}`);
    throwsCode(() => records.open(slot, new Uint8Array(24), nullifier), "invalid-slot", `slot ${String(slot)}`);
  }
  throwsCode(() => records.seal(0, { amount: "0", tokenId: 1 }, nullifier), "invalid-amount", "amount 0");
  throwsCode(() => records.seal(0, { amount: "1", tokenId: 2 ** 32 }, nullifier), "invalid-token-id", "token 2^32");
  assert.throws(() => records.seal(0, output, new Uint8Array(31)), /noteId must be/);
  recordChecks++;
  for (const length of [0, 23, 25, 1592]) same(records.open(0, new Uint8Array(length), nullifier), undefined, `length ${length}`);
  records.free();
  // A scan leaves no secret of the payments and deposits it found.
  {
    const reader = wasm.MlKem1024ViewKey.fromViewKeySeed(new Uint8Array(64).fill(0x51));
    const paid = [1, 2, 3, 4, 5, 6].map((amount) => wasm.mlkem1024SendPayment(reader.viewPublicKey(), { amount: String(amount), tokenId: 1 }));
    const deposited = [1, 2, 3, 4, 5, 6].map(() => wasm.mlkem1024SendPortalRecord(reader.viewPublicKey()));
    const payments = reader.scanAnnouncements(paid.map((payment) => payment.announcement));
    const portals = reader.scanPortalRecords(deposited.map((deposit) => deposit.portalRecord));
    same([payments.length, portals.length].join(), "6,6", "a page of six");
    const secrets = payments.flatMap((found) => [found.output.noteSecret, found.paymentSecret]);
    for (const value of [...secrets, ...portals.map((found) => found.portalOwnerBlinding)]) {
      assert.deepStrictEqual(copiesInMemory(Buffer.from(value)), [], "a scan left a secret in memory");
      recordChecks++;
    }
    reader.free();
  }
  // A page is an array: an array-like, a hole and an element that throws are refused, and
  // the key stays free to use and to erase.
  const thrower = Object.defineProperty([new Uint8Array(1592)], 0, { get() { throw new Error("read"); } });
  for (const page of [new Set([new Uint8Array(1592)]), {}, null, undefined, new Uint8Array(0), "", [,], [1], thrower, new Proxy([1], { get() { throw new Error("read"); } }),
    new Proxy([], { get: (target, key) => (key === "length" ? NaN : target[key]) })]) {
    assert.throws(() => payee.scanAnnouncements(page), /announcements must be an array of Uint8Array/);
    assert.throws(() => payee.scanPortalRecords(page), /portalRecords must be an array of Uint8Array/);
    recordChecks += 2;
  }
  same(payee.scanAnnouncements([]).length, 0, "an empty page");
  for (const mode of [1, null, undefined, ["fast"], new String("fast")]) {
    assert.throws(() => payee.setScanMode(mode), /mode must be a string/);
    recordChecks++;
  }
  // A proxy is no Uint8Array, and the length of one that redefines it is its real length.
  assert.throws(() => payee.selfRecords(1, new Proxy(new Uint8Array(20), {}), nullifier), /pool must be a Uint8Array/);
  for (const [real, shown] of [[19, 20], [20, 5]]) {
    const array = Object.defineProperty(new Uint8Array(real), "length", { get() { payee.free(); return shown; } });
    const records = () => payee.selfRecords(1, array, nullifier).free();
    if (real === 20) records();
    else assert.throws(records, /pool must be a Uint8Array containing exactly 20 bytes/);
    recordChecks++;
  }
  recordChecks++;
  payee.free();
  console.log(`ML-KEM-1024 short record checks passed: ${recordChecks}`);
}

// ML-KEM-1024 view key seeds: committed vectors, keyVersion checks, and the
// derived seed as a WebCrypto ML-KEM-1024 key (Node.js 24.7 or later).
(async () => {
  const vectors = require("../core/testdata/account_secret_vectors.json");
  const hex = (bytes) => Buffer.from(bytes).toString("hex");
  const { subtle } = globalThis.crypto;
  let seedChecks = 0;
  for (const v of vectors.mlkem1024ViewKey) {
    const secret = wasm.AccountSecret.fromDeviceCopy(Buffer.from(v.secret, "hex"));
    const seed = secret.mlkem1024ViewKeySeed(v.keyVersion);
    assert.strictEqual(hex(seed), v.seed, `seed for version ${v.keyVersion}`);
    const decapsulation = await subtle.importKey("raw-seed", seed, { name: "ML-KEM-1024" }, true, [
      "decapsulateBits",
    ]);
    const encapsulation = await subtle.getPublicKey(decapsulation, ["encapsulateBits"]);
    const raw = new Uint8Array(await subtle.exportKey("raw-public", encapsulation));
    assert.strictEqual(hex(await subtle.digest("SHA-256", raw)), v.encapsulationKeySha256, "encapsulation key");
    seed.fill(0);
    for (const bad of [-1, 2 ** 32, 1.5, Number.NaN, "0", 0n, null, undefined, true]) {
      assert.throws(() => secret.mlkem1024ViewKeySeed(bad), /keyVersion/, `keyVersion ${String(bad)}`);
    }
    secret.free();
    seedChecks += 11;
  }
  console.log(`ML-KEM-1024 view key seed checks passed: ${seedChecks}`);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
// ── BLS12-381 ────────────────────────────────────────────────────────────────
// The BLS12-381 exports are exactly those of crates/wasm/v4-exports.json,
// present when the module is built with --bls12-381.
const blsExports = require("./v4-exports.json").filter((name) => /^bls12381/i.test(name));
const blsNames = Object.keys(wasm).filter((name) => /^bls12381/i.test(name)).sort();
if (!blsBuild) {
  assert.deepEqual(blsNames, [], "a module built without --bls12-381 exports no BLS12-381 name");
  console.log("BLS12-381 exports absent (module built without --bls12-381)");
} else {
  checkBls12381();
}

function checkBls12381() {
  let blsChecks = 0;
  const beq = (actual, expected, message) => {
    assert.strictEqual(actual, expected, message);
    blsChecks++;
  };
  const bdeep = (actual, expected, message) => {
    assert.deepStrictEqual(actual, expected, message);
    blsChecks++;
  };
  const refused = (invoke, message) => {
    assert.throws(
      invoke,
      (error) => error instanceof Error && !(error instanceof WebAssembly.RuntimeError),
      message,
    );
    blsChecks++;
  };
  // A refusal whose message names the reason and never repeats the input.
  const refusedWith = (invoke, reason, input) => {
    assert.throws(invoke, (error) => {
      assert.ok(error instanceof Error && !(error instanceof WebAssembly.RuntimeError), String(error));
      assert.match(error.message, reason);
      if (typeof input === "string" && input.length > 8) assert.ok(!error.message.includes(input));
      return true;
    });
    blsChecks++;
  };
  const be = (n) => Buffer.from(BigInt(n).toString(16).padStart(64, "0"), "hex");
  const pack = (values) => Buffer.concat(values.map(be));

  bdeep(blsNames, [...blsExports].sort(), "the BLS12-381 export set");

  const poseidonBls = require(path.join(TD, "poseidon_bls12_381_vectors.json"));
  const { calldata } = require(path.join(TD, "bls12_381_calldata_vectors.json"));

  const R = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
  const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const healthy = wasm.bls12381Poseidon(["1"]);

  // ── Strict field inputs ────────────────────────────────────────────────────
  const secretSentinel = "PRIVATE_SENTINEL_1e+21";
  const notFieldElements = [
    "", " 1", "1 ", "\n1", "1\n", "+1", "-1", "-0", "00", "01", "007", "0x1", "1e3", "1.0", "1_0", "١٢٣",
    R.toString(), (R + 1n).toString(), (R + 5n).toString(), (1n << 256n).toString(),
    "9".repeat(78), "9".repeat(79), "9".repeat(5000), "9".repeat(1_000_000), secretSentinel,
  ];
  const strictFieldCalls = [
    (v) => wasm.bls12381Poseidon([v]),
    (v) => wasm.bls12381Poseidon(["1", "2", v]),
    (v) => wasm.bls12381BindCalldata(["1", v]),
  ];
  for (const value of notFieldElements) {
    for (const invoke of strictFieldCalls) refusedWith(() => invoke(value), /./, value);
  }
  // The reducing BN254 export of the same input is unchanged.
  beq(wasm.poseidon([(BN254_R + 5n).toString()]), wasm.poseidon(["5"]), "BN254 poseidon still reduces");
  refused(() => wasm.bls12381Poseidon([]));
  refused(() => wasm.bls12381Poseidon(Array(17).fill("1")));
  beq(wasm.bls12381Poseidon(["1"]), healthy, "a refused call leaves the module usable");

  // ── Poseidon ───────────────────────────────────────────────────────────────
  for (const vector of poseidonBls) beq(wasm.bls12381Poseidon(vector.inputs), vector.output, `poseidon arity ${vector.arity}`);
  assert.notEqual(wasm.bls12381Poseidon(["1", "2"]), wasm.poseidon(["1", "2"]), "the fields hash differently");
  // BN254 refuses a value that is a BLS12-381 field element only, and a
  // coordinate of 2^256.
  refused(() => wasm.MerkleTree.fromLeaves(8, pack([BN254_R + 1n])), "BN254 refuses it");
  refused(() => wasm.encryptAmountToken("1", "1", "1", (1n << 256n).toString(), "1"), "a coordinate of 2^256");

  // ── The calldata binding ───────────────────────────────────────────────────
  for (const vector of calldata) {
    const binding = wasm.bls12381BindCalldata(vector.words);
    beq(binding.commitment, vector.commitment, `${vector.name} commitment`);
    beq(binding.y, vector.y, `${vector.name} y`);
    beq(binding.x, vector.x, `${vector.name} x`);
    assert.ok(binding instanceof wasm.Bls12381CalldataBinding);
    binding.free();
  }
  refused(() => wasm.bls12381BindCalldata([]));
  refused(() => wasm.bls12381BindCalldata([R.toString()]), "a word at the modulus");
  refused(() => wasm.bls12381BindCalldata(["1", (R + 7n).toString()]), "a word above the modulus");
  refused(() => wasm.bls12381BindCalldata(Array.from({ length: 8193 }, () => "1")), "too many words");
  wasm.bls12381BindCalldata(Array.from({ length: 8192 }, () => "1")).free();
  for (const words of ["123", new Set(["1"]), { length: 1, 0: "1" }, [1], ["1", 2], [, "1"], null, undefined]) {
    refused(() => wasm.bls12381BindCalldata(words), "only an array of strings");
  }
  // A word between the two moduli is a BLS12-381 word and no BN254 one.
  const betweenModuli = (BN254_R + 1n).toString();
  wasm.bls12381BindCalldata([betweenModuli]).free();
  refused(() => wasm.bindCalldata([betweenModuli]));
  // ── Argument types ─────────────────────────────────────────────────────────
  // Every parameter of every export takes only the type its TypeScript signature
  // names, and anything else is an ordinary Error: a number or an object where a
  // string belongs would otherwise reach the glue's string copy and trap in
  // linear memory. The signatures are read from the module's own declarations,
  // so an export without an entry below fails the test.
  {
    const declarations = fs.readFileSync(path.join(path.dirname(moduleFile), "curvy_wasm.d.ts"), "utf8");
    const signatures = new Map();
    {
      let owner = null;
      const parameters = (list) =>
        list === "" ? [] : list.split(", ").map((entry) => {
          const [name, type] = entry.split(": ");
          const optional = name.endsWith("?");
          const known = ["string", "string[]", "number", "Uint8Array", "AccountSecret", "Bls12381SpendKey", "MlKem1024ViewKey"];
          const parameter = { name: name.replace("?", ""), type: optional ? type.replace(" | null", "") : type, optional };
          assert.ok(known.includes(parameter.type), `${name}: ${type} has no wrong-type values`);
          return parameter;
        });
      for (const line of declarations.split("\n")) {
        const declared = /^export class (Bls12381\w+) \{/.exec(line);
        if (declared) owner = declared[1];
        else if (line === "}") owner = null;
        else if (owner === null) {
          const found = /^export function (bls12381\w+)\((.*)\): .*;$/.exec(line);
          if (found) signatures.set(found[1], parameters(found[2]));
        } else {
          const found = /^ {4}(?:static )?(constructor|\w+)\((.*?)\)(?:: .*)?;$/.exec(line);
          if (found && found[1] !== "free") signatures.set(`${owner}.${found[1]}`, parameters(found[2]));
        }
      }
    }

    const camel = (name) => name.replace(/_(\w)/g, (_, letter) => letter.toUpperCase());
    const detach = (array) => {
      structuredClone(array.buffer, { transfer: [array.buffer] });
      return array;
    };
    const outOfBounds = () => {
      const buffer = new ArrayBuffer(64, { maxByteLength: 128 });
      const view = new Uint8Array(buffer, 32, 32);
      buffer.resize(40);
      return view;
    };
    const coerces = { toString() { throw new Error("coerced"); }, valueOf() { throw new Error("coerced"); } };
    const wrongValues = {
      string: () => [
        ["a number", 1], ["zero", 0], ["NaN", Number.NaN], ["Infinity", Infinity], ["a fraction", 1.5], ["a negative", -1],
        ["true", true], ["false", false], ["a bigint", 1n], ["null", null], ["undefined", undefined],
        ["an object", {}], ["an object that cannot convert", coerces], ["an empty array", []], ["an array of the string", ["1"]],
        ["an array of the sentinel", [secretSentinel]], ["a String object", new String("1")],
        ["a String object of the sentinel", new String(secretSentinel)], ["a symbol", Symbol("1")], ["a function", () => "1"],
        ["a Uint8Array", new Uint8Array([49])], ["a Date", new Date(0)],
      ],
      "string[]": () => [
        ["a string", "12"], ["the sentinel", secretSentinel], ["a String object", new String("12")],
        ["an array-like", { length: 2, 0: "1", 1: "2" }], ["a proxy of an array-like", new Proxy({ length: 1, 0: "1" }, {})],
        ["a Set", new Set(["1"])], ["a Map", new Map()], ["a generator", (function* () { yield "1"; })()],
        ["an arguments object", (function () { return arguments; })("1")], ["a Uint8Array", new Uint8Array(2)],
        ["a number", 1], ["true", true], ["null", null], ["undefined", undefined], ["an object", {}], ["an object that cannot convert", coerces],
        ["an array of numbers", [1]], ["a number among strings", ["1", 2]], ["a bigint element", [1n]], ["a boolean element", [true]],
        ["a null element", [null]], ["an undefined element", [undefined]], ["a hole", [, "1"]], ["a nested array", [["1"]]],
        ["a String object element", [new String("1")]], ["an element that converts to a string", [{ toString: () => "1" }]],
        ["an element holding the sentinel", [{ toString: () => secretSentinel }]],
        ["an array whose element getter throws", Object.defineProperty(["1"], 0, { get() { throw new Error("read"); } })],
        ["a proxy of an array that gives no length", new Proxy(["1"], { get: (target, key) => (key === "length" ? NaN : target[key]) })],
        ["a proxy of an array whose get trap throws", new Proxy(["1"], { get() { throw new Error("read"); } })],
        ["a revoked proxy", (() => { const revoked = Proxy.revocable([], {}); revoked.revoke(); return revoked.proxy; })()],
      ],
      number: (valid) => [
        ["a string", String(valid)], ["an empty string", ""], ["true", true], ["false", false], ["a bigint", BigInt(valid)],
        ["null", null], ["undefined", undefined], ["an object", {}], ["an empty array", []], ["an array of the number", [valid]],
        ["NaN", Number.NaN], ["Infinity", Infinity], ["-Infinity", -Infinity], ["a fraction", valid + 0.5],
        ["a tiny fraction", valid + 1e-9], ["a negative", -valid - 1], ["2 ** 32", 2 ** 32], [`2 ** 32 + ${valid}`, 2 ** 32 + valid],
        [`2 ** 33 + ${valid}`, 2 ** 33 + valid], ["2 ** 53", 2 ** 53], ["a Number object", new Number(valid)],
        ["an object that cannot convert", coerces], ["a symbol", Symbol("1")],
      ],
      Uint8Array: () => [
        ["an array", Array.from(be(2))], ["a string", "1".repeat(32)], ["a Uint16Array", new Uint16Array(16)],
        ["a Uint8ClampedArray", new Uint8ClampedArray(32)], ["a DataView", new DataView(new ArrayBuffer(32))],
        ["an ArrayBuffer", new ArrayBuffer(32)], ["an array-like", { length: 32 }], ["a number", 32], ["null", null],
        ["undefined", undefined], ["an object that cannot convert", coerces],
        ["a proxy of a Uint8Array", new Proxy(new Uint8Array(32), {})],
        ["a detached Uint8Array", detach(new Uint8Array(32))], ["a detached empty Uint8Array", detach(new Uint8Array(0))],
        ["a detached view of a larger buffer", detach(new Uint8Array(new ArrayBuffer(64), 8, 32))],
        ["a detached Buffer", detach(Buffer.from(new ArrayBuffer(32)))],
        ["a view outside its resizable buffer", outOfBounds()],
      ],
      // A class parameter: anything but a live instance of the class.
      AccountSecret: () => [
        ["a number", 1], ["a string", "1"], ["null", null], ["undefined", undefined], ["an object", {}],
        ["an object that cannot convert", coerces], ["a Uint8Array", new Uint8Array(32)],
        ["an object on its prototype", Object.create(wasm.AccountSecret.prototype)],
        ["an instance of another class", wasm.Bls12381SpendKey.fromAccountSecret(ownershipAccount)],
        ["a freed instance", (() => { const freed = wasm.AccountSecret.fromDeviceCopy(new Uint8Array(32).fill(1)); freed.free(); return freed; })()],
      ],
      Bls12381SpendKey: () => [
        ["a number", 1], ["a string", "1"], ["null", null], ["undefined", undefined], ["an object", {}],
        ["an object that cannot convert", coerces], ["a Uint8Array", new Uint8Array(32)],
        ["an object on its prototype", Object.create(wasm.Bls12381SpendKey.prototype)],
        ["an instance of another class", wasm.AccountSecret.fromDeviceCopy(new Uint8Array(32).fill(1))],
        ["a freed instance", (() => { const freed = spendOwner(); freed.free(); return freed; })()],
      ],
      MlKem1024ViewKey: () => [
        ["a number", 1], ["a string", "1"], ["null", null], ["undefined", undefined], ["an object", {}],
        ["an object that cannot convert", coerces], ["a Uint8Array", new Uint8Array(64)],
        ["an object on its prototype", Object.create(wasm.MlKem1024ViewKey.prototype)],
        ["an instance of another class", spendOwner()],
        ["a freed instance", (() => { const freed = ownershipViewKey(); freed.free(); return freed; })()],
      ],
    };

    // A valid call of each export, and for a class the object to call it on
    // and what must not change when the call is refused.
    const bytes = (...values) => new Uint8Array(pack(values));
    const notesMmrLeaves = (count) => bytes(...Array.from({ length: count }, (_, i) => i + 1));
    const notesMmr = (count = 5) => {
      const tree = new wasm.Bls12381NotesMmr();
      tree.append(notesMmrLeaves(count));
      return tree;
    };
    const notesMmrSummary = (tree) => [tree.noteCount, tree.rootAt(tree.noteCount), tree.heldBlocks()];
    const ownershipAccount = wasm.AccountSecret.fromDeviceCopy(new Uint8Array(32).fill(9));
    const spendOwner = () => wasm.Bls12381SpendKey.fromAccountSecret(ownershipAccount);
    const ownershipViewKey = () => wasm.MlKem1024ViewKey.fromAccountSecret(ownershipAccount, 0);
    const spendPkHash = spendOwner().pkHash();
    const spendTree = new wasm.Bls12381NotesMmr();
    spendTree.append(bytes(BigInt(wasm.bls12381HashOwnershipDeliveredNote(spendPkHash, new Uint8Array(32), "5", 7).noteId)));
    const spendBuilder = () => new wasm.Bls12381SpendBuilder(spendOwner(), 1, new Uint8Array(20), 1, 2, 7, spendTree.rootAt(1));
    const spendOfOne = () => {
      const spend = spendBuilder();
      spend.addInput(new Uint8Array(32), "5", spendTree.path(0, 1));
      return spend;
    };
    const spendToSelf = () => {
      const spend = spendOfOne();
      spend.setOutput(0, spendPkHash, new Uint8Array(32), "5");
      spend.setRecord(0, new Uint8Array(24));
      return spend;
    };
    const spendSummary = (spend) => [spend.total, spend.firstNullifier, spend.protocolFee(1000)];
    const spendProof = JSON.stringify({
      pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bls12381",
    });
    const addressRecord = new Uint8Array(Buffer.from(require(path.join(TD, "v4_delivery.json")).accounts.payee.addressRecord, "hex"));
    const receivedNotes = () => new wasm.Bls12381ReceivedNotes(spendPkHash);
    const ownNote = (secret, amount, token) => new Uint8Array(be(wasm.bls12381HashOwnershipDeliveredNote(spendPkHash, secret, amount, token).noteId));
    const receivedSummary = (notes) => notes.noteIds();
    const cases = {
      bls12381FieldToBytes: { valid: () => ["1"] },
      bls12381FieldFromBytes: { valid: () => [bytes(1)] },
      bls12381DecodeEffects: { valid: () => [spendOfOne().withdrawal(new Uint8Array(20).fill(1), "0", 5).effects()] },
      bls12381DecodeRecords: { valid: () => [new Uint8Array(8)] },
      bls12381AccountAddressRecord: { valid: () => [ownershipAccount, 0] },
      "Bls12381ReceivedNotes.constructor": { valid: () => [spendPkHash, bytes(1)] },
      "Bls12381ReceivedNotes.receive": {
        make: receivedNotes, summary: receivedSummary, valid: () => [new Uint8Array(32), "5", 7, ownNote(new Uint8Array(32), "5", 7)],
      },
      "Bls12381ReceivedNotes.forget": { make: receivedNotes, summary: receivedSummary, valid: () => [bytes(1)] },
      "Bls12381SpendBuilder.pay": { make: () => spendOfOne(), summary: spendSummary, valid: () => [0, addressRecord.slice(), "5"] },
      "Bls12381SpendBuilder.keep": { make: () => spendOfOne(), summary: spendSummary, valid: () => [0, ownershipViewKey(), "5"] },
      "Bls12381SpendBuilder.payFee": { make: () => spendToSelf(), summary: spendSummary, valid: () => [2, addressRecord.slice()] },
      "Bls12381SpendBuilder.clearOutput": { make: () => spendToSelf(), summary: spendSummary, valid: () => [0] },
      bls12381Poseidon: { valid: () => [["1", "2"]] },
      bls12381BindCalldata: { valid: () => [["1", "2"]] },
      "Bls12381SpendBuilder.constructor": { valid: () => [spendOwner(), 1, new Uint8Array(20), 1, 2, 7, bytes(3)] },
      "Bls12381SpendBuilder.addInput": { make: () => spendBuilder(), summary: spendSummary, valid: () => [new Uint8Array(32), "5", spendTree.path(0, 1)] },
      "Bls12381SpendBuilder.setOutput": { make: () => spendBuilder(), summary: spendSummary, valid: () => [0, "1", new Uint8Array(32), "5"] },
      "Bls12381SpendBuilder.setFeeNote": { make: () => spendBuilder(), summary: spendSummary, valid: () => [new Uint8Array(32), "5"] },
      "Bls12381SpendBuilder.setRecord": { make: () => spendBuilder(), summary: spendSummary, valid: () => [0, new Uint8Array(24)] },
      "Bls12381SpendBuilder.protocolFee": { make: () => spendBuilder(), summary: spendSummary, valid: () => [2] },
      "Bls12381SpendBuilder.aggregation": { make: () => spendToSelf(), summary: spendSummary, valid: () => [2, "1"] },
      "Bls12381SpendBuilder.withdrawal": { make: () => spendOfOne(), summary: spendSummary, valid: () => [new Uint8Array(20).fill(1), "0", 5] },
      "Bls12381Spend.proofBytes": { make: () => spendOfOne().withdrawal(new Uint8Array(20).fill(1), "0", 5), summary: (spend) => spend.effects(), valid: () => [spendProof, 1, 5] },
      "Bls12381PortalRecovery.constructor": { valid: () => [spendOwner(), new Uint8Array(32), 1, new Uint8Array(20), new Uint8Array(20), new Uint8Array(20)] },
      bls12381ProofPoints: { valid: () => [spendProof] },
      bls12381NotePathRoot: { valid: () => [notesMmr().path(0, 5), bytes(1)] },
      "Bls12381NotesMmr.fromBlocks": { valid: () => [bytes(3), bytes(4, 5)] },
      "Bls12381NotesMmr.append": { make: () => notesMmr(), summary: notesMmrSummary, valid: () => [bytes(9)] },
      "Bls12381NotesMmr.rootAt": { make: () => notesMmr(), summary: notesMmrSummary, valid: () => [3] },
      "Bls12381NotesMmr.path": { make: () => notesMmr(), summary: notesMmrSummary, valid: () => [2, 5] },
      "Bls12381NotesMmr.noteIds": { make: () => notesMmr(), summary: notesMmrSummary, valid: () => [0] },
      "Bls12381NotesMmr.addBlock": { make: () => notesMmr(70), summary: notesMmrSummary, valid: () => [0, notesMmrLeaves(64)] },
      "Bls12381NotesMmr.dropBlock": { make: () => notesMmr(), summary: notesMmrSummary, valid: () => [0] },
      bls12381DeliveryWord: { valid: () => [bytes(7)] },
      bls12381EncodeAddressRecord: { valid: () => [1, "2", addressRecord.slice(38)] },
      bls12381DecodeAddressRecord: { valid: () => [addressRecord.slice()] },
      bls12381HashOwnershipOwnerHash: { valid: () => ["1", new Uint8Array(32)] },
      bls12381HashOwnershipNoteId: { valid: () => ["1", "2", 3] },
      bls12381HashOwnershipDeliveredNote: { valid: () => ["1", new Uint8Array(32), "1", 1] },
      "Bls12381SpendKey.fromAccountSecret": { valid: () => [ownershipAccount] },
      "Bls12381NullifierKey.nullifier": {
        make: () => wasm.Bls12381SpendKey.fromAccountSecret(ownershipAccount).nullifierKey(),
        summary: (key) => key.nullifier("1"),
        valid: () => ["1"],
      },
    };
    const covered = [...signatures].filter(([, params]) => params.length > 0).map(([key]) => key).sort();
    bdeep(Object.keys(cases).sort(), covered, "every parameter of every BLS12-381 export has wrong-type cases, and every case names an export");

    const refusal = (key, name, type, label, invoke) => {
      assert.throws(invoke, (error) => {
        assert.ok(error instanceof Error && !(error instanceof WebAssembly.RuntimeError), `${key}: ${name} as ${label}: ${error}`);
        assert.ok(!error.message.includes("PRIVATE_SENTINEL") && !error.message.includes("coerced"), `${key}: ${name} as ${label} leaked: ${error.message}`);
        // The refusal names the parameter: in the signature's spelling, its camelCase one, or
        // for `words` the element it reports (`word 0 is not a string`). The glue refuses a
        // class parameter by the class's name.
        if (!["Uint8Array", "AccountSecret", "Bls12381SpendKey", "MlKem1024ViewKey"].includes(type)) {
          const spellings = [name, camel(name), name.replace(/s$/, "")];
          assert.ok(spellings.some((spelling) => error.message.includes(spelling)), `${key}: ${name} as ${label}: ${error.message}`);
        }
        return true;
      });
      blsChecks++;
    };
    for (const [key, entry] of Object.entries(cases)) {
      const params = signatures.get(key);
      const [className, member] = key.includes(".") ? key.split(".") : [null, key];
      const target = className === null ? wasm : wasm[className];
      // The valid call is accepted, on its own object where the export is a method.
      const run = (object, args) => {
        if (className === null) return wasm[member](...args);
        if (member === "constructor") return new target(...args);
        return (object ?? target)[member](...args);
      };
      const first = run(entry.make?.(), entry.valid());
      if (first && typeof first.free === "function") first.free();
      blsChecks++;
      const object = entry.make?.() ?? null;
      const summary = object && entry.summary(object);
      params.forEach(({ name, type, optional }, index) => {
        for (const [label, value] of wrongValues[type](entry.valid()[index])) {
          if (optional && (value === undefined || value === null)) continue;
          // A chain id goes up to 2 ** 53 - 1.
          if (name === "chainId" && /^2 \*\* 3[23]/.test(label)) continue;
          const args = entry.valid();
          args[index] = value;
          refusal(key, name, type, label, () => run(object, args));
          // The module and the same object still work, and nothing changed.
          beq(wasm.bls12381Poseidon(["1"]), healthy, `${key}: the module works after ${name} as ${label}`);
          if (object) bdeep(entry.summary(object), summary, `${key}: ${name} as ${label} left the object changed`);
        }
      });
      if (object) object.free();
    }
    ownershipAccount.free();

    // A buffer another thread may write, and one that grows or shrinks, are valid inputs.
    {
      const root = notesMmr(2).rootAt(2);
      const appended = (input) => {
        const tree = new wasm.Bls12381NotesMmr();
        tree.append(input);
        return tree.rootAt(tree.noteCount);
      };
      const shared = new Uint8Array(new SharedArrayBuffer(64));
      shared.set(bytes(1, 2));
      const resizable = new ArrayBuffer(96, { maxByteLength: 128 });
      new Uint8Array(resizable).set(bytes(1, 2, 3));
      const tracking = new Uint8Array(resizable, 0, 64);
      for (const input of [shared, new Uint8Array(resizable).subarray(0, 64), tracking]) {
        bdeep(appended(input), root, "a shared or resizable buffer is read as it is");
      }
      const lengthTracking = new Uint8Array(resizable);
      resizable.resize(64);
      bdeep(appended(lengthTracking), root, "a length-tracking view reads its current length");
    }
    // A detached buffer is refused by every byte input, never read as an empty one, and
    // leaves the tree callable and freeable.
    {
      const tree = notesMmr();
      const root = tree.rootAt(5);
      for (const call of [
        (detached) => tree.append(detached), (detached) => tree.addBlock(0, detached),
        (detached) => wasm.Bls12381NotesMmr.fromBlocks(detached, bytes(1)), (detached) => wasm.bls12381NotePathRoot(detached, bytes(1)),
        (detached) => wasm.bls12381DeliveryWord(detached), (detached) => wasm.bls12381DecodeAddressRecord(detached),
        (detached) => wasm.bls12381HashOwnershipOwnerHash("1", detached),
      ]) {
        for (const size of [0, 32, 64]) refusedWith(() => call(detach(new Uint8Array(size))), /detached|exactly 32 bytes/);
      }
      bdeep(tree.rootAt(5), root);
      beq(tree.noteCount, 5, "a refused detached input leaves the tree unchanged");
      tree.append(bytes(8));
      tree.free();
    }
    // An engine without `ArrayBuffer.prototype.detached` still refuses a detached
    // buffer, an empty one included: the copy reports it.
    {
      const descriptor = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "detached");
      Object.defineProperty(ArrayBuffer.prototype, "detached", { configurable: true, value: undefined });
      try {
        const tree = notesMmr();
        for (const size of [0, 32, 64]) {
          refusedWith(() => tree.append(detach(new Uint8Array(size))), /detached or out of bounds/);
        }
        refusedWith(() => tree.append(outOfBounds()), /detached or out of bounds/);
        beq(tree.noteCount, 5, "a refused buffer leaves the tree unchanged without the detached property");
        tree.append(bytes(8));
        tree.free();
      } finally {
        if (descriptor) Object.defineProperty(ArrayBuffer.prototype, "detached", descriptor);
        else delete ArrayBuffer.prototype.detached;
      }
    }
  }

  // The notes tree: the published roots and paths, a tree restored from block roots, and
  // refused calls.
  {
    const v = require(path.join(TD, "v4_notes_mmr.json"));
    const leaves = (from, to) => {
      const out = new Uint8Array(32 * (to - from));
      for (let i = from; i < to; i++) new DataView(out.buffer).setUint32(32 * (i - from) + 28, i + 1);
      return out;
    };
    const big = (field) => BigInt(`0x${Buffer.from(field).toString("hex")}`).toString();
    const tree = new wasm.Bls12381NotesMmr();
    beq(tree.append(leaves(0, 4000)), 0, "first leaf");
    beq(tree.append(leaves(4000, 4097)), 4000, "first leaf of a later append");
    beq(tree.noteCount, 4097, "note count");
    for (const { count, root } of v.roots) beq(big(tree.rootAt(count)), root, `root at ${count}`);
    for (const { count, leaf, node, upper, chain } of v.paths) {
      const bytes = tree.path(leaf, count);
      let at = 3;
      const field = () => big(bytes.slice(at, (at += 32)));
      const binary = () => [bytes[at++], field()];
      bdeep([...bytes.slice(0, 3)], [node.length, upper.length, chain.length], "path run lengths");
      bdeep(node.map(binary), node, "node steps");
      bdeep(upper.map(() => [bytes[at++], [field(), field(), field()]]), upper, "upper steps");
      bdeep(chain.map(binary), chain, "chain steps");
      beq(at, bytes.length, "path length");
      beq(big(wasm.bls12381NotePathRoot(bytes, leaves(leaf, leaf + 1))), big(tree.rootAt(count)), "the path climbs to the root");
    }
    const restored = wasm.Bls12381NotesMmr.fromBlocks(tree.blockRoots(), tree.noteIds(64));
    bdeep(restored.rootAt(4097), tree.rootAt(4097), "restored root");
    beq(restored.noteIds(3), undefined, "a block that is not held");
    const treeError = (invoke, code, block) => {
      assert.throws(invoke, (error) => {
        assert.ok(error instanceof Error && !(error instanceof WebAssembly.RuntimeError), String(error));
        assert.deepStrictEqual([error.code, error.block], [code, block]);
        return true;
      });
      blsChecks++;
    };
    treeError(() => restored.path(200, 4097), "missing-block", 3);
    treeError(() => restored.addBlock(3, leaves(193, 257)), "wrong-block", 3);
    restored.addBlock(3, leaves(192, 256));
    bdeep(restored.path(200, 4097), tree.path(200, 4097), "a path once its block is held");
    bdeep([...restored.heldBlocks()], [3], "held blocks");
    beq(restored.dropBlock(3), true, "a dropped block");
    beq(restored.dropBlock(3), false, "a block dropped twice");
    treeError(() => tree.append(new Uint8Array(32)), "zero-note-id");
    treeError(() => tree.append(new Uint8Array(33)), "invalid-argument");
    treeError(() => tree.rootAt(4098), "unknown-count");
    treeError(() => tree.path(4097, 4097), "unknown-leaf");
    treeError(() => wasm.Bls12381NotesMmr.fromBlocks(tree.blockRoots(), leaves(0, 64)), "unfinished-block");
    treeError(() => wasm.bls12381NotePathRoot(new Uint8Array(2), leaves(0, 1)), "invalid-argument");
    beq(tree.noteCount, 4097, "refused calls change nothing");
    restored.free();
    tree.free();
  }

  // Spends and portal recoveries: what the pool is sent, and refused calls.
  {
    const fill = (value, length = 32) => new Uint8Array(length).fill(value);
    const be32 = (decimal) => new Uint8Array(Buffer.from(BigInt(decimal).toString(16).padStart(64, "0"), "hex"));
    const keyOf = (value) => wasm.Bls12381SpendKey.fromAccountSecret(wasm.AccountSecret.fromDeviceCopy(fill(value)));
    const [key, payee, feeKey] = [9, 8, 7].map(keyOf);
    const id = (pkHash, secret, amount) => be32(wasm.bls12381HashOwnershipDeliveredNote(pkHash, secret, amount, 7).noteId);
    const tree = new wasm.Bls12381NotesMmr();
    tree.append(new Uint8Array(Buffer.concat([id(key.pkHash(), fill(1), "400"), be32(5), id(key.pkHash(), fill(2), "600")])));
    const root = tree.rootAt(3);
    const start = (size = 2) => new wasm.Bls12381SpendBuilder(key, 1, fill(0x44, 20), 1, size, 7, root);
    const both = (size) => {
      const spend = start(size);
      spend.addInput(fill(1), "400", tree.path(0, 3));
      spend.addInput(fill(2), "600", tree.path(2, 3));
      return spend;
    };
    const code = (invoke, expected, slot) => {
      assert.throws(invoke, (error) => {
        assert.ok(error instanceof Error && !(error instanceof WebAssembly.RuntimeError), String(error));
        assert.strictEqual(error.code, expected);
        assert.strictEqual(error.slot, slot);
        return true;
      });
      blsChecks++;
    };
    const proofJson = JSON.stringify({
      pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bls12381",
    });

    const empty = start();
    beq(empty.firstNullifier, undefined, "no input yet");
    code(() => empty.withdrawal(fill(1, 20), "0", 0), "no-inputs");
    code(() => empty.addInput(fill(1), "401", tree.path(0, 3)), "note-not-under-root");
    code(() => empty.addInput(fill(1), "0", tree.path(0, 3)), "invalid-amount");
    code(() => empty.addInput(fill(0xff), "400", tree.path(0, 3)), "invalid-note-secret");
    empty.addInput(fill(1), "400", tree.path(0, 3));
    code(() => empty.addInput(fill(1), "400", tree.path(0, 3)), "repeated-input");
    empty.addInput(fill(2), "600", tree.path(2, 3));
    code(() => empty.addInput(fill(2), "600", tree.path(2, 3)), "too-many-inputs");

    const payment = both(5);
    beq(payment.total, "1000", "total");
    const paid = payment.setOutput(0, payee.pkHash(), fill(3), "500");
    bdeep(paid, id(payee.pkHash(), fill(3), "500"), "the payee's note id");
    beq(payment.protocolFee(2), "1", "protocol fee");
    code(() => payment.aggregation(2, feeKey.pkHash()), "unbalanced");
    code(() => payment.setOutput(3, key.pkHash(), fill(4), "499"), "fee-slot");
    payment.setOutput(2, key.pkHash(), fill(4), "499");
    code(() => payment.aggregation(2, feeKey.pkHash()), "fee-note-mismatch");
    code(() => payment.setFeeNote(fill(5), "0"), "invalid-amount");
    payment.setFeeNote(fill(5), "2");
    code(() => payment.aggregation(2, feeKey.pkHash()), "fee-note-mismatch");
    payment.setFeeNote(fill(5), "1");
    code(() => payment.aggregation(2, feeKey.pkHash()), "record-mismatch", 0);
    for (const [slot, length] of [[0, 1592], [2, 24], [3, 1592]]) payment.setRecord(slot, fill(slot + 1, length));
    code(() => payment.aggregation(2, "0"), "no-owner");
    code(() => payment.aggregation(1001, feeKey.pkHash()), "out-of-range");
    code(() => payment.aggregation(2, "01"), "invalid-field-element");
    code(() => payment.withdrawal(fill(1, 20), "0", 0), "withdrawal-has-outputs");
    const spend = payment.aggregation(2, feeKey.pkHash());
    beq(spend.nullifiers().length, 160, "a nullifier for every slot");
    bdeep(spend.nullifiers().slice(0, 32), payment.firstNullifier, "slot 0's nullifier");
    beq(spend.effects().length, 326, "aggregation effects");
    const proof = spend.proofBytes(proofJson, 2, 9);
    bdeep(proof.slice(0, 512), wasm.bls12381ProofPoints(proofJson), "points");
    bdeep(proof.slice(512, 544), spend.publicSignals().slice(0, 32), "commitment");
    const records = [Buffer.from([2, 0, 0, 0, 9, 6, 56]), fill(1, 1592), [0, 0, 0, 24], fill(3, 24), [6, 56], fill(4, 1592)];
    bdeep(proof.slice(544), new Uint8Array(Buffer.concat(records.map((part) => Buffer.from(part)))), "root name and records");
    const input = JSON.parse(Buffer.from(spend.circuitInput()).toString("utf8"));
    bdeep(be32(input.x), spend.publicSignals().slice(64), "x");
    beq(input.inputAmounts.length, 5, "input slots");

    const withdrawal = both().withdrawal(fill(0xc0, 20), "5", 50000);
    beq(withdrawal.effects().length, 108, "withdrawal effects");
    beq(withdrawal.spendId().length, 32, "spend id");
    beq(withdrawal.proofBytes(proofJson, 0, 0).length, 549, "a withdrawal has no records");
    refusedWith(() => withdrawal.proofBytes(proofJson, 0, 1), /rootIndex/);
    refusedWith(() => withdrawal.proofBytes("{}", 0, 0), /proofJson/);
    code(() => both().withdrawal(fill(1, 20), "01", 0), "out-of-range");
    code(() => both().withdrawal(fill(1, 20), "0", 2 ** 32), "out-of-range");
    code(() => both().protocolFee(65536), "out-of-range");
    const replaced = both();
    replaced.setOutput(0, payee.pkHash(), fill(3), "1000");
    replaced.setRecord(0, fill(1, 24));
    replaced.setOutput(0, key.pkHash(), fill(4), "1000");
    code(() => replaced.aggregation(0, "1"), "record-mismatch", 0);
    for (const length of [0, 23, 1576, 1593]) code(() => replaced.setRecord(0, fill(1, length)), "record-mismatch", 0);
    code(() => replaced.setRecord(3, fill(1, 24)), "record-mismatch", 3);
    code(() => replaced.setFeeNote(fill(0x40), "1"), "invalid-note-secret");
    code(() => replaced.setOutput(0, "0", fill(4), "1000"), "no-owner");
    refusedWith(() => both(3), /size/);
    refusedWith(() => new wasm.Bls12381SpendBuilder(key, 1, fill(0x44, 20), 0, 2, 7, root), /version/);
    code(() => both().withdrawal(fill(0, 20), "0", 0), "out-of-range");
    code(() => both().withdrawal(fill(0x44, 20), "0", 0), "out-of-range");
    code(() => both().withdrawal(fill(1, 20), "1001", 0), "out-of-range");

    const recover = (blinding) => new wasm.Bls12381PortalRecovery(key, blinding, 31337, fill(0x12, 20), fill(0xee, 20), fill(0xbe, 20));
    const recovery = recover(fill(3));
    beq(recovery.ownerHash(), wasm.bls12381HashOwnershipOwnerHash(key.pkHash(), fill(3)), "the portal's owner hash");
    bdeep(be32(JSON.parse(Buffer.from(recovery.circuitInput()).toString("utf8")).x), recovery.publicSignals().slice(64), "the recovery's x");
    code(() => recover(fill(0xff)), "invalid-note-secret");
  }

  // A payment from the address record to the received note, through what the pool posts.
  {
    const fill = (value, length = 32) => new Uint8Array(length).fill(value);
    const makeAccount = (value) => {
      const account = wasm.AccountSecret.fromDeviceCopy(fill(value));
      const spendKey = wasm.Bls12381SpendKey.fromAccountSecret(account);
      const viewKey = wasm.MlKem1024ViewKey.fromAccountSecret(account, 0);
      return { spendKey, viewKey, pkHash: spendKey.pkHash(), record: wasm.bls12381AccountAddressRecord(account, 0) };
    };
    const [payer, payee, feeOwner] = [9, 8, 7].map(makeAccount);
    bdeep(wasm.bls12381DecodeAddressRecord(payee.record).pkHash, payee.pkHash, "the account's address record");
    bdeep(wasm.bls12381DecodeAddressRecord(payee.record).viewPublicKey, payee.viewKey.viewPublicKey(), "its view key");
    const id = (pkHash, secret, amount) => wasm.bls12381FieldToBytes(wasm.bls12381HashOwnershipDeliveredNote(pkHash, secret, amount, 7).noteId);
    const tree = new wasm.Bls12381NotesMmr();
    tree.append(new Uint8Array([...id(payer.pkHash, fill(1), "1000"), ...be(5)]));
    const pool = fill(0x44, 20);
    const start = () => {
      const spend = new wasm.Bls12381SpendBuilder(payer.spendKey, 1, pool, 1, 2, 7, tree.rootAt(2));
      spend.addInput(fill(1), "1000", tree.path(0, 2));
      return spend;
    };
    const proofJson = JSON.stringify({
      pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bls12381",
    });
    const codeOf = (invoke) => {
      try { invoke(); } catch (error) { return error.code; }
      return undefined;
    };

    const builder = start();
    builder.pay(0, feeOwner.record, "1"); // replaced below
    const paid = builder.pay(0, payee.record, "900");
    const change = builder.keep(1, payer.viewKey, "97");
    builder.pay(2, payee.record, "1");
    beq(builder.payFee(2, feeOwner.record), "1", "the fee");
    builder.clearOutput(2);
    beq(codeOf(() => builder.clearOutput(3)), "fee-slot", "clearOutput leaves the fee alone");
    builder.keep(1, payer.viewKey, "99");
    beq(builder.payFee(2, feeOwner.record), "1", "the fee again");
    beq(codeOf(() => builder.pay(0, payee.record.slice(1), "1")), "invalid-argument", "a cut address record");
    beq(codeOf(() => builder.pay(3, payee.record, "1")), "fee-slot", "a payment in the fee slot");
    beq(codeOf(() => builder.pay(1, payee.record, "0")), "invalid-amount", "a payment of 0");
    const spend = builder.aggregation(2, feeOwner.pkHash);
    const effects = wasm.bls12381DecodeEffects(spend.effects());
    bdeep([effects.kind, effects.size, effects.version, effects.feeRate], ["aggregation", 2, 1, 2], "effects");
    bdeep(effects.notesRoot, tree.rootAt(2), "notes root");
    beq(wasm.bls12381FieldFromBytes(effects.feePkHash), feeOwner.pkHash, "fee owner");
    bdeep(effects.noteIds[0], paid.noteId, "the paid note id");
    assert.notDeepEqual(effects.noteIds[1], change);
    bdeep(effects.noteIds[2], fill(0), "an empty slot");
    const records = wasm.bls12381DecodeRecords(spend.proofBytes(proofJson, 0, 0).slice(549));
    bdeep(records.map((record) => record.length), [1592, 24, 0, 1592], "posted records");
    records.forEach((record, slot) => {
      const word = record.length === 0 ? "0" : wasm.bls12381DeliveryWord(record);
      beq(wasm.bls12381FieldFromBytes(effects.deliveryWords[slot]), word, `delivery word ${slot}`);
    });

    // The payee opens and counts the payment, once.
    const { output, paymentSecret } = payee.viewKey.scanAnnouncement(records[0]);
    bdeep(paymentSecret, paid.paymentSecret, "payment secret");
    const notes = new wasm.Bls12381ReceivedNotes(payee.pkHash);
    const receive = (set, slot) => set.receive(output.noteSecret, output.amount, output.tokenId, effects.noteIds[slot]);
    beq(codeOf(() => receive(notes, 1)), "not-posted", "another slot's note id");
    bdeep(wasm.bls12381FieldToBytes(receive(notes, 0).noteId), paid.noteId, "the received note");
    beq(codeOf(() => receive(notes, 0)), "repeated-note", "the same note again");
    bdeep(notes.noteIds(), paid.noteId, "counted note ids");
    const later = new wasm.Bls12381ReceivedNotes(payee.pkHash, notes.noteIds());
    beq(codeOf(() => receive(later, 0)), "repeated-note", "a restored set");
    beq(later.forget(paid.noteId), true, "a forgotten note");
    beq(later.forget(paid.noteId), false, "a note forgotten twice");
    receive(later, 0);
    beq(codeOf(() => new wasm.Bls12381ReceivedNotes(payee.pkHash, fill(1, 33))), "invalid-argument", "33 bytes of note ids");
    beq(codeOf(() => receive(new wasm.Bls12381ReceivedNotes(payer.pkHash), 0)), "not-posted", "another account's set");

    // The payer finds its change, and the fee owner its fee.
    const self = payer.viewKey.selfRecords(1, pool, spend.nullifiers().slice(0, 32));
    beq(self.open(1, records[1], effects.noteIds[1]).amount, "99", "change");
    beq(feeOwner.viewKey.scanAnnouncement(records[3]).output.amount, "1", "fee note");

    // A payment of everything has no change, and a fee of 0 has no note.
    const all = start();
    all.pay(0, payee.record, "1000");
    beq(all.payFee(0, feeOwner.record), "0", "no fee");
    bdeep(wasm.bls12381DecodeEffects(all.aggregation(0, feeOwner.pkHash).effects()).noteIds[3], fill(0), "no fee note");
    all.setFeeNote(fill(5), "1");
    beq(codeOf(() => all.aggregation(0, feeOwner.pkHash)), "fee-note-mismatch", "a fee note of too much");
    all.clearFeeNote();
    all.aggregation(0, feeOwner.pkHash).free();

    // Nothing is kept of a self record before the first input is known.
    const early = new wasm.Bls12381SpendBuilder(payer.spendKey, 1, pool, 1, 2, 7, tree.rootAt(2));
    beq(codeOf(() => early.keep(1, payer.viewKey, "1")), "no-inputs", "change before an input");

    const withdrawal = start().withdrawal(fill(0xc0, 20), "5", 50_000);
    const { notesRoot, ...withdrawn } = wasm.bls12381DecodeEffects(withdrawal.effects());
    bdeep(notesRoot, tree.rootAt(2), "a withdrawal's notes root");
    bdeep(
      withdrawn,
      { kind: "withdrawal", size: 2, version: 1, amount: "1000", tokenId: 7, destination: fill(0xc0, 20), networkFee: "5", payoutGas: 50_000 },
      "withdrawal effects",
    );
    for (const bad of [new Uint8Array(0), withdrawal.effects().slice(1), new Uint8Array([...spend.effects(), 0])]) {
      beq(codeOf(() => wasm.bls12381DecodeEffects(bad)), "invalid-argument", "bytes that are no effects");
    }
    beq(codeOf(() => wasm.bls12381DecodeRecords(fill(1, 9))), "invalid-argument", "bytes that are no records");
  }

  // One field element as decimal text and as bytes.
  for (const value of ["0", "1", (R - 1n).toString()]) {
    bdeep(wasm.bls12381FieldToBytes(value), new Uint8Array(be(value)), "field bytes");
    beq(wasm.bls12381FieldFromBytes(wasm.bls12381FieldToBytes(value)), value, "field text");
  }
  refusedWith(() => wasm.bls12381FieldToBytes(R.toString()), /canonical/);
  refusedWith(() => wasm.bls12381FieldFromBytes(new Uint8Array(be(R))), /canonical/);
  refusedWith(() => wasm.bls12381FieldFromBytes(new Uint8Array(31)), /canonical/);

  // Address records and delivery words: the published test values and the error codes.
  {
    const v = require(path.join(TD, "v4_delivery.json"));
    const hex = (bytes) => Buffer.from(bytes).toString("hex");
    const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));
    const throwsWith = (invoke, fields, message) => {
      assert.throws(invoke, (error) => {
        assert.ok(error instanceof Error && !(error instanceof WebAssembly.RuntimeError), `${message}: not an Error`);
        for (const [key, value] of Object.entries(fields)) assert.strictEqual(error[key], value, `${message}: ${key}`);
        return true;
      });
      blsChecks++;
    };
    const notes = [...v.spends.flatMap((spend) => spend.notes), ...v.channel.later];
    for (const note of notes) beq(wasm.bls12381DeliveryWord(unhex(note.record)), note.deliveryWord, `${note.form} delivery word`);
    for (const account of Object.values(v.accounts)) {
      const secret = wasm.AccountSecret.fromDeviceCopy(unhex(account.accountSecret));
      const viewKey = wasm.MlKem1024ViewKey.fromAccountSecret(secret, 0);
      const record = wasm.bls12381EncodeAddressRecord(0, account.pkHash, viewKey.viewPublicKey());
      beq(hex(record), account.addressRecord, "address record");
      const read = wasm.bls12381DecodeAddressRecord(record);
      const viewPublicKey = viewKey.viewPublicKey();
      bdeep(read, { features: 0, keyVersion: 0, pkHash: account.pkHash, viewPublicKey, code: account.addressCode }, "address record reads");
      viewKey.free();
      secret.free();
    }
    const good = unhex(v.accounts.payee.addressRecord);
    const changed = (change) => () => {
      const record = good.slice();
      return wasm.bls12381DecodeAddressRecord(change(record) ?? record);
    };
    beq(changed((r) => void (r[1] = 1))().features, 1, "an unknown feature is kept");
    throwsWith(changed((r) => void (r[0] = 2)), { code: "unknown-version", version: 2 }, "version 2");
    throwsWith(changed((r) => r.slice(1)), { code: "unknown-version", version: 0 }, "a missing first byte");
    throwsWith(changed((r) => r.slice(0, 1605)), { code: "invalid-length", length: 1605 }, "1605 bytes");
    throwsWith(changed((r) => new Uint8Array([...r, 0])), { code: "invalid-length", length: 1607 }, "1607 bytes");
    throwsWith(changed((r) => void r.fill(0, 6, 38)), { code: "invalid-pk-hash" }, "pkHash 0");
    throwsWith(changed((r) => void r.set(unhex(R.toString(16)), 6)), { code: "invalid-pk-hash" }, "pkHash r");
    throwsWith(changed((r) => void r.fill(0xff, 38, 40)), { code: "invalid-view-public-key" }, "a coefficient of 4095");
    const key = good.slice(38);
    for (const pkHash of ["0", R.toString(), "01", ""]) {
      throwsWith(() => wasm.bls12381EncodeAddressRecord(0, pkHash, key), { code: "invalid-pk-hash" }, `pkHash ${pkHash}`);
    }
    throwsWith(() => wasm.bls12381EncodeAddressRecord(0, "1", key.slice(1)), { code: "invalid-view-public-key" }, "a 1567-byte key");
  }

  // Hash note ownership: the published test values and the error codes. No export
  // returns a spend key or a nullifier key.
  {
    const v = require(path.join(TD, "v4_ownership.json"));
    const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));
    const be32 = (decimal) => unhex(BigInt(decimal).toString(16).padStart(64, "0"));
    const throwsCode = (invoke, code, fields, message) => {
      assert.throws(invoke, (error) => {
        assert.ok(error instanceof Error && !(error instanceof WebAssembly.RuntimeError), `${message}: not an Error`);
        assert.strictEqual(error.code, code, `${message}: code`);
        for (const [key, value] of Object.entries(fields)) assert.strictEqual(error[key], value, `${message}: ${key}`);
        return true;
      });
      blsChecks++;
    };

    const { SPEND, OWNER_KEY, NK, OWNER, NOTE_ID, NULLIFIER } = v.tags;
    bdeep(
      wasm.bls12381HashOwnershipDomainTags(),
      { spend: SPEND.value, ownerKey: OWNER_KEY.value, nullifierKey: NK.value, owner: OWNER.value, noteId: NOTE_ID.value, nullifier: NULLIFIER.value, padding: require(path.join(TD, "v4_spend_encoding.json")).tags.PADDING.value },
      "domain tags",
    );
    for (const note of v.notes) {
      const { pkHash, sharedSecret, amount, ownerHash, noteId } = note;
      const token = Number(note.token);
      beq(wasm.bls12381HashOwnershipOwnerHash(pkHash, be32(sharedSecret)), ownerHash, "ownerHash");
      beq(wasm.bls12381HashOwnershipNoteId(ownerHash, amount, token), noteId, "noteId");
      const delivered = wasm.bls12381HashOwnershipDeliveredNote(pkHash, be32(sharedSecret), amount, token);
      bdeep(delivered, { ownerHash, noteId }, "deliveredNote");
      const { accountSecret } = v.accounts.find((account) => account.pkHash === pkHash);
      if (!accountSecret) continue;
      const account = wasm.AccountSecret.fromDeviceCopy(unhex(accountSecret));
      const spendKey = wasm.Bls12381SpendKey.fromAccountSecret(account);
      beq(spendKey.pkHash(), pkHash, "pkHash");
      const nullifierKey = spendKey.nullifierKey();
      spendKey.free();
      beq(nullifierKey.nullifier(noteId), note.nullifier, "nullifier");
      throwsCode(() => nullifierKey.nullifier(R.toString()), "invalid-field-element", { argument: "noteId" }, "noteId range");
      nullifierKey.free();
      account.free();
    }

    const secret = new Uint8Array(32).fill(0x3f);
    for (const pkHash of [R.toString(), "01", "+1", "-1", ""]) {
      throwsCode(() => wasm.bls12381HashOwnershipOwnerHash(pkHash, secret), "invalid-field-element", { argument: "pkHash" }, `pkHash ${pkHash}`);
    }
    beq(typeof wasm.bls12381HashOwnershipOwnerHash("0", secret), "string", "pkHash 0 is a field element");
    for (const amount of ["", "0", "01", "+1", "1.5", "-1", "79228162514264337593543950336"]) {
      throwsCode(() => wasm.bls12381HashOwnershipNoteId("1", amount, 1), "invalid-amount", {}, `amount ${amount}`);
      throwsCode(() => wasm.bls12381HashOwnershipDeliveredNote("1", secret, amount, 1), "invalid-amount", {}, `amount ${amount}`);
    }
    const large = secret.slice();
    large[0] = 0x40;
    throwsCode(() => wasm.bls12381HashOwnershipOwnerHash("1", large), "invalid-note-secret", {}, "a shared secret of 2^254");
    throwsCode(() => wasm.bls12381HashOwnershipDeliveredNote("1", large, "1", 1), "invalid-note-secret", {}, "a note secret of 2^254");
    refused(() => wasm.bls12381HashOwnershipDeliveredNote("1", new Uint8Array(31), "1", 1), "a 31-byte note secret");
    refusedWith(() => wasm.bls12381HashOwnershipNoteId("1", "1", 2 ** 32), /tokenId must be an integer/);
    refusedWith(() => wasm.bls12381HashOwnershipOwnerHash(1, secret), /pkHash must be a string/);
    refusedWith(() => wasm.bls12381HashOwnershipNoteId("1", 2n, 1), /amount must be a string/);
    for (const name of ["Bls12381SpendKey", "Bls12381NullifierKey"]) {
      const members = [...Object.getOwnPropertyNames(wasm[name].prototype), ...Object.getOwnPropertyNames(wasm[name])];
      beq(members.some((member) => /bytes|export/i.test(member)), false, `${name} hands out no key`);
    }
    beq("spendSecret" in wasm.AccountSecret.prototype, false, "AccountSecret hands out no spend secret");
  }

  console.log(`BLS12-381 smoke test: ${blsChecks} checks passed (${blsNames.length} exports, vectors and refusals)`);
}
