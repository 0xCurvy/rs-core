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
  const blobCodes = ["unknown-version", "unwrap-failed", "unwrap-failed", null, "unwrap-failed"];
  assert.strictEqual(published.refusedBlobs.length, blobCodes.length);
  published.refusedBlobs.forEach((refused, i) => {
    const open = () => wasm.AccountSecret.unwrapWithPasskey(wrapPrf, bytes(refused.blob));
    if (blobCodes[i]) throwsCode(open, blobCodes[i], {}, refused.case);
    else assert.throws(open, /exactly 73 bytes/, refused.case);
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
  const zeros = new Uint8Array(32);
  assert.throws(() => wasm.AccountSecret.fromPasskeyPrf(zeros), /all zero/);
  assert.throws(() => wasm.AccountSecret.fromHostRandom(zeros, "host"), /all zero/);
  assert.throws(() => secret.wrapForPasskey(zeros), /all zero/);

  // A generator that fails gives an error and no account.
  const { getRandomValues } = globalThis.crypto;
  globalThis.crypto.getRandomValues = () => {
    throw new Error("no entropy");
  };
  try {
    assert.throws(() => wasm.AccountSecret.generate(), /secure randomness unavailable/);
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
  assert.throws(() => keys[0].setScanMode("quick"), /scan mode/);
  deliveryChecks++;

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

  const context = new TextEncoder().encode("service|login|record|id|expiry");
  const asked = wasm.mlkem1024AccountChallenge(recipient.viewPublicKey(), context);
  same([asked.challenge.length, asked.answer.length].join(), "1568,32", "account challenge lengths");
  same(hex(recipient.answerAccountChallenge(asked.challenge, context)), hex(asked.answer), "account challenge round trip");
  assert.notEqual(hex(other.answerAccountChallenge(asked.challenge, context)), hex(asked.answer));
  assert.notEqual(hex(recipient.answerAccountChallenge(asked.challenge, context.slice(1))), hex(asked.answer));
  for (const length of [0, 1567, 1569]) {
    assert.throws(() => recipient.answerAccountChallenge(new Uint8Array(length), context));
    deliveryChecks++;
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
  for (const page of [new Set([new Uint8Array(1592)]), {}, null, undefined, new Uint8Array(0), "", [,], [1], thrower, new Proxy([1], { get() { throw new Error("read"); } })]) {
    assert.throws(() => payee.scanAnnouncements(page), /announcements must be an array of Uint8Array/);
    assert.throws(() => payee.scanPortalRecords(page), /portalRecords must be an array of Uint8Array/);
    recordChecks += 2;
  }
  same(payee.scanAnnouncements([]).length, 0, "an empty page");
  for (const mode of [1, null, undefined, ["fast"], new String("fast")]) {
    assert.throws(() => payee.setScanMode(mode), /mode must be a string/);
    recordChecks++;
  }
  // An input whose length cannot be read leaves the object free to use and to erase.
  assert.throws(() => payee.selfRecords(1, new Proxy(new Uint8Array(20), {}), nullifier), /pool could not be read/);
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
// Every BN254 export has a BLS12-381 counterpart (crates/wasm/bls12-381-exports.json),
// present exactly when the module is built with --bls12-381.
const blsExports = require("./bls12-381-exports.json");
const blsNames = Object.keys(wasm).filter((name) => /^bls12381/i.test(name)).sort();
if (!blsBuild) {
  assert.deepEqual(blsNames, [], "a module built without --bls12-381 exports no BLS12-381 name");
  for (const name of Object.values(blsExports.counterparts).concat(blsExports.onlyBls12381)) {
    assert.equal(wasm[name], undefined, `${name} is absent without --bls12-381`);
  }
  console.log(`BLS12-381 exports absent (module built without --bls12-381): ${blsNames.length} found`);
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
  const unpack = (bytes) =>
    Array.from({ length: bytes.length / 32 }, (_, i) =>
      BigInt(`0x${Buffer.from(bytes.slice(32 * i, 32 * i + 32)).toString("hex")}`).toString(),
    );
  const unpackOne = (bytes) => {
    assert.equal(bytes.length, 32);
    return unpack(bytes)[0];
  };
  const leBytes = (decimal) => {
    const bytes = Buffer.alloc(32);
    bytes.writeBigUInt64LE(BigInt.asUintN(64, BigInt(decimal)), 0);
    let rest = BigInt(decimal) >> 64n;
    for (let offset = 8; offset < 32; offset += 8, rest >>= 64n) bytes.writeBigUInt64LE(rest & ((1n << 64n) - 1n), offset);
    return Uint8Array.from(bytes);
  };

  // The exports are exactly the documented set, and every BN254 export is
  // accounted for: it has a counterpart, none by design, or is shared.
  const expectedNames = Object.values(blsExports.counterparts).concat(blsExports.onlyBls12381).sort();
  bdeep(blsNames, expectedNames, "the BLS12-381 export set");
  const accounted = new Set([
    ...Object.keys(blsExports.counterparts),
    ...blsExports.withoutCounterpart,
    ...blsExports.shared,
    ...expectedNames,
  ]);
  for (const name of Object.keys(wasm)) assert.ok(accounted.has(name), `${name} has no BLS12-381 counterpart listed`);
  for (const [bn254, counterpart] of Object.entries(blsExports.counterparts)) {
    beq(typeof wasm[counterpart], typeof wasm[bn254], `${counterpart} is the same kind of export as ${bn254}`);
  }
  for (const name of blsExports.withoutCounterpart) assert.ok(name in wasm, `${name} is still exported`);

  const eddsa = require(path.join(TD, "eddsa_jubjub_vectors.json"));
  const jubjub = require(path.join(TD, "jubjub_vectors.json"));
  const protocol = require(path.join(TD, "bls12_381_protocol_vectors.json"));
  const stealth = require(path.join(TD, "stealth_bls12_381_vectors.json"));
  const cipherVectors = require(path.join(TD, "cipher_bls12_381_vectors.json"));
  const poseidonBls = require(path.join(TD, "poseidon_bls12_381_vectors.json"));
  const witnessBls = require(path.join(TD, "bls12_381_witness_vectors.json"));
  const boundInput = require(path.join(TD, "bls12_381_pending_notes_bound_256_30.json"));

  const R = BigInt(eddsa.field);
  const L = BigInt(eddsa.order);
  const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const Q = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
  const COFACTOR = 76329603384216526031706109802092473003n;
  assert.equal(R, BigInt(jubjub.curve.baseFieldModulus));
  const healthy = wasm.bls12381Poseidon(["1"]);

  // ── G1 arithmetic for the inputs the vectors do not hold ───────────────────
  const modq = (a) => ((a % Q) + Q) % Q;
  const powq = (base, exponent) => {
    let result = 1n;
    base = modq(base);
    for (; exponent > 0n; exponent >>= 1n, base = (base * base) % Q) if (exponent & 1n) result = (result * base) % Q;
    return result;
  };
  const invq = (a) => powq(a, Q - 2n);
  const g1Add = (a, b) => {
    if (!a) return b;
    if (!b) return a;
    const [x1, y1] = a;
    const [x2, y2] = b;
    let slope;
    if (x1 === x2) {
      if (modq(y1 + y2) === 0n) return null;
      slope = modq(3n * x1 * x1 * invq(2n * y1));
    } else {
      slope = modq((y2 - y1) * invq(x2 - x1));
    }
    const x3 = modq(slope * slope - x1 - x2);
    return [x3, modq(slope * (x1 - x3) - y1)];
  };
  const g1Mul = (scalar, point) => {
    let sum = null;
    for (; scalar > 0n; scalar >>= 1n, point = g1Add(point, point)) if (scalar & 1n) sum = g1Add(sum, point);
    return sum;
  };
  const curvePoints = (kind) => {
    const found = [];
    for (let x = 1n; found.length < 3; x++) {
      const rhs = modq(x * x * x + 4n);
      const y = powq(rhs, (Q + 1n) / 4n);
      if (modq(y * y) === rhs) {
        const point = [x, y];
        if (kind === "cofactor" && g1Mul(R, point) !== null) found.push(point);
        if (kind === "subgroup" && g1Mul(R, g1Mul(COFACTOR, point)) === null && g1Mul(COFACTOR, point)) found.push(g1Mul(COFACTOR, point));
      } else if (kind === "offCurve") {
        found.push([x, 1n]);
      }
    }
    return found;
  };
  const nonResidueX = (() => {
    for (let x = 1n; ; x++) {
      const rhs = modq(x * x * x + 4n);
      if (modq(powq(rhs, (Q + 1n) / 4n) ** 2n) !== rhs) return x;
    }
  })();
  const xy = (point) => `${point[0]}.${point[1]}`;
  const dec = (point) => point.map(String);
  const cofactorPoints = curvePoints("cofactor");
  const subgroupPoints = curvePoints("subgroup");
  for (const point of [...cofactorPoints, ...subgroupPoints]) assert.ok(modq(point[1] ** 2n) === modq(point[0] ** 3n + 4n));
  // The vectors' own announcements are prime-order points under that arithmetic.
  for (const row of stealth.send) assert.equal(g1Mul(R, row.R.split(".").map(BigInt)), null);

  // ── Strict field inputs ────────────────────────────────────────────────────
  const secretSentinel = "PRIVATE_SENTINEL_1e+21";
  const notFieldElements = [
    "", " 1", "1 ", "\n1", "1\n", "+1", "-1", "-0", "00", "01", "007", "0x1", "1e3", "1.0", "1_0", "١٢٣",
    R.toString(), (R + 1n).toString(), (R + 5n).toString(), (1n << 256n).toString(),
    "9".repeat(78), "9".repeat(79), "9".repeat(5000), "9".repeat(1_000_000), secretSentinel,
    ...jubjub.invalidCoordinateDecimals.flatMap(({ x, y }) => [x, y]),
  ].filter((value) => value === "" || !/^(0|[1-9][0-9]*)$/.test(value) || BigInt(value) >= R);
  const seed = eddsa.seedSignatures[0];
  const scalarRow = eddsa.scalarSignatures[1];
  const generatorPoint = [jubjub.curve.generator.x, jubjub.curve.generator.y];
  const cipherRow = cipherVectors.cipher[3];
  const strictFieldCalls = [
    (v) => wasm.bls12381Poseidon([v]),
    (v) => wasm.bls12381Poseidon(["1", "2", v]),
    (v) => wasm.bls12381OwnerHash(v, "2", "3"),
    (v) => wasm.bls12381OwnerHash("1", v, "3"),
    (v) => wasm.bls12381OwnerHash("1", "2", v),
    (v) => wasm.bls12381NoteId(v, "2", "3"),
    (v) => wasm.bls12381NoteId("1", v, "3"),
    (v) => wasm.bls12381NoteId("1", "2", v),
    (v) => wasm.bls12381Nullifier(v, "2", "3"),
    (v) => wasm.bls12381Nullifier("1", v, "3"),
    (v) => wasm.bls12381Nullifier("1", "2", v),
    (v) => wasm.bls12381Sign(v, seed.seed),
    (v) => wasm.bls12381SignWithScalar(v, "1"),
    (v) => wasm.bls12381VerifySignature(v, ...generatorPoint, ...generatorPoint, "1"),
    (v) => wasm.bls12381EncryptAmountToken(v, "1", "1", ...cipherRow.ephemeralKey),
    (v) => wasm.bls12381EncryptAmountToken("1", v, "1", ...cipherRow.ephemeralKey),
    (v) => wasm.bls12381EncryptAmountToken("1", "1", v, ...cipherRow.ephemeralKey),
    (v) => wasm.bls12381DecryptAmountToken(v, "1", "1", ...cipherRow.ephemeralKey),
    (v) => wasm.bls12381DecryptAmountToken("1", v, "1", ...cipherRow.ephemeralKey),
    (v) => wasm.bls12381DecryptAmountToken("1", "1", v, ...cipherRow.ephemeralKey),
    (v) => wasm.bls12381DecodeEphemeralKey(v, "1"),
    (v) => wasm.bls12381DecodeEphemeralKey("1", v),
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

  // ── Poseidon and note hashes ───────────────────────────────────────────────
  for (const vector of poseidonBls) beq(wasm.bls12381Poseidon(vector.inputs), vector.output, `poseidon arity ${vector.arity}`);
  assert.notEqual(wasm.bls12381OwnerHash("1", "2", "3"), wasm.ownerHash("1", "2", "3"), "the fields hash differently");
  for (const note of protocol.notes) {
    const [pubX, pubY] = note.publicKey;
    const ownerHash = wasm.bls12381OwnerHash(pubX, pubY, note.sharedSecret);
    beq(ownerHash, note.ownerHash, "bls12381OwnerHash");
    beq(wasm.bls12381NoteId(ownerHash, note.amount, note.token), note.id, "bls12381NoteId");
    beq(wasm.bls12381Nullifier(note.sharedSecret, pubX, pubY), note.nullifier, "bls12381Nullifier");
  }

  // ── EdDSA over Jubjub ──────────────────────────────────────────────────────
  for (const v of eddsa.seedSignatures) {
    bdeep(wasm.bls12381PubFromPrivateKey(v.seed), [v.publicKey.x, v.publicKey.y], "bls12381PubFromPrivateKey");
    bdeep(wasm.bls12381Sign(v.message, v.seed), [v.R8.x, v.R8.y, v.S], "bls12381Sign");
    const signer = new wasm.Bls12381SeedSigner(Uint8Array.from(Buffer.from(v.seed, "hex")));
    bdeep(signer.publicKey(), [v.publicKey.x, v.publicKey.y], "Bls12381SeedSigner.publicKey");
    bdeep(signer.sign(v.message), [v.R8.x, v.R8.y, v.S], "Bls12381SeedSigner.sign");
    signer.free();
    beq(wasm.bls12381VerifySignature(v.message, v.publicKey.x, v.publicKey.y, v.R8.x, v.R8.y, v.S), true, "verifies a seed signature");
  }
  for (const v of eddsa.scalarSignatures) {
    bdeep(wasm.bls12381PubFromScalar(v.secret), [v.publicKey.x, v.publicKey.y], "bls12381PubFromScalar");
    bdeep(wasm.bls12381SignWithScalar(v.message, v.secret), [v.R8.x, v.R8.y, v.S], "bls12381SignWithScalar");
    const signer = new wasm.Bls12381ScalarSigner(leBytes(v.secret));
    bdeep(signer.publicKey(), [v.publicKey.x, v.publicKey.y], "Bls12381ScalarSigner.publicKey");
    bdeep(signer.sign(v.message), [v.R8.x, v.R8.y, v.S], "Bls12381ScalarSigner.sign");
    signer.free();
    beq(wasm.bls12381VerifySignature(v.message, v.publicKey.x, v.publicKey.y, v.R8.x, v.R8.y, v.S), true, "verifies a scalar signature");
  }
  for (const v of eddsa.groupSignatures) {
    beq(
      wasm.bls12381VerifySignature(v.message, v.publicKey.x, v.publicKey.y, v.R8.x, v.R8.y, v.S),
      v.verifies,
      `group signature of ${v.keys} verifies: ${v.verifies}`,
    );
  }
  {
    // A well-formed signature that does not verify returns false.
    const v = eddsa.seedSignatures[0];
    const args = [v.message, v.publicKey.x, v.publicKey.y, v.R8.x, v.R8.y, v.S];
    const withArg = (index, value) => args.map((arg, i) => (i === index ? value : arg));
    beq(wasm.bls12381VerifySignature(...withArg(0, (BigInt(v.message) + 1n).toString())), false, "another message");
    beq(wasm.bls12381VerifySignature(...withArg(5, ((BigInt(v.S) + 1n) % L).toString())), false, "another S");
    beq(wasm.bls12381VerifySignature(...withArg(5, "0")), false, "S = 0");
    beq(wasm.bls12381VerifySignature(args[0], args[3], args[4], args[1], args[2], args[5]), false, "key and R8 swapped");
    const other = eddsa.seedSignatures[1];
    beq(wasm.bls12381VerifySignature(args[0], other.publicKey.x, other.publicKey.y, args[3], args[4], args[5]), false, "another key");
    // The BN254 verifier rejects what BLS12-381 accepts: another curve.
    refused(() => wasm.verifyScalarSignature(...args));
    // Malformed values and points that are no public key or R8 throw.
    refused(() => wasm.bls12381VerifySignature(...withArg(5, L.toString())), "S = l");
    refused(() => wasm.bls12381VerifySignature(...withArg(5, (L + 1n).toString())), "S above l");
    refused(() => wasm.bls12381VerifySignature(...withArg(5, "01")), "S with a leading zero");
    refused(() => wasm.bls12381VerifySignature(...withArg(5, "-1")), "negative S");
    refused(() => wasm.bls12381VerifySignature(...withArg(5, (1n << 256n).toString())), "S of 2^256");
    refused(() => wasm.bls12381VerifySignature(...withArg(0, R.toString())), "a message at the modulus");
    for (const index of [1, 2, 3, 4]) {
      for (const bad of [R.toString(), "01", "-1", "", "9".repeat(100)]) {
        refused(() => wasm.bls12381VerifySignature(...withArg(index, bad)), `coordinate ${index} of ${bad.length} characters`);
      }
    }
    for (const point of jubjub.invalidPoints) {
      refused(() => wasm.bls12381VerifySignature(args[0], point.x, point.y, args[3], args[4], args[5]), `public key: ${point.description}`);
      refused(() => wasm.bls12381VerifySignature(args[0], args[1], args[2], point.x, point.y, args[5]), `R8: ${point.description}`);
    }
    for (const point of jubjub.smallOrderPoints) {
      refused(() => wasm.bls12381VerifySignature(args[0], point.x, point.y, args[3], args[4], args[5]), `public key of order ${point.order}`);
      refused(() => wasm.bls12381VerifySignature(args[0], args[1], args[2], point.x, point.y, args[5]), `R8 of order ${point.order}`);
    }
    for (const { x, y, reason } of jubjub.invalidCoordinateDecimals) {
      refused(() => wasm.bls12381VerifySignature(args[0], x, y, args[3], args[4], args[5]), `public key ${reason}`);
      refused(() => wasm.bls12381VerifySignature(args[0], args[1], args[2], x, y, args[5]), `R8 ${reason}`);
    }
  }
  // Scalars: canonical, non-zero and below the subgroup order.
  for (const { decimal, secret } of jubjub.scalarDecimals) {
    const accepted = secret === null;
    for (const invoke of [
      () => wasm.bls12381PubFromScalar(decimal),
      () => wasm.bls12381SignWithScalar("1", decimal),
    ]) {
      if (accepted) {
        assert.ok(invoke().length >= 2);
        blsChecks++;
      } else {
        refusedWith(invoke, /./, decimal);
      }
    }
  }
  for (const privateKey of ["", "00".repeat(31), "00".repeat(33), `0x${"11".repeat(31)}`, "zz".repeat(32), "1".repeat(63), secretSentinel]) {
    refusedWith(() => wasm.bls12381PubFromPrivateKey(privateKey), /invalid EdDSA private key/, privateKey);
    refusedWith(() => wasm.bls12381Sign("1", privateKey), /invalid EdDSA private key/, privateKey);
  }
  // Byte-key signers copy their key, erase it on free, and take only exact Uint8Arrays.
  {
    const importedSeed = Uint8Array.from(Buffer.from(eddsa.seedSignatures[1].seed, "hex"));
    const importedScalar = leBytes(eddsa.scalarSignatures[1].secret);
    const seedSigner = new wasm.Bls12381SeedSigner(importedSeed);
    const scalarSigner = new wasm.Bls12381ScalarSigner(importedScalar);
    importedSeed.fill(0);
    importedScalar.fill(0);
    bdeep(seedSigner.publicKey(), [eddsa.seedSignatures[1].publicKey.x, eddsa.seedSignatures[1].publicKey.y], "seed signer outlives its input");
    bdeep(scalarSigner.publicKey(), [eddsa.scalarSignatures[1].publicKey.x, eddsa.scalarSignatures[1].publicKey.y], "scalar signer outlives its input");
    for (const invalid of ["", "-1", "01", R.toString(), secretSentinel]) {
      refused(() => seedSigner.sign(invalid));
      refused(() => scalarSigner.sign(invalid));
    }
    seedSigner.free();
    scalarSigner.free();
    refused(() => seedSigner.sign("1"), "a freed seed signer");
    refused(() => scalarSigner.publicKey(), "a freed scalar signer");
  }
  for (const size of [0, 1, 31, 33, 100000]) {
    refused(() => new wasm.Bls12381SeedSigner(new Uint8Array(size)));
    refused(() => new wasm.Bls12381ScalarSigner(new Uint8Array(size)));
  }
  refused(() => new wasm.Bls12381ScalarSigner(new Uint8Array(32)), "the zero scalar");
  refused(() => new wasm.Bls12381ScalarSigner(new Uint8Array(32).fill(255)), "2^256 - 1");
  refused(() => new wasm.Bls12381ScalarSigner(leBytes(L.toString())), "a scalar equal to l");
  refused(() => new wasm.Bls12381ScalarSigner(leBytes((L + 1n).toString())), "a scalar above l");
  new wasm.Bls12381ScalarSigner(leBytes((L - 1n).toString())).free();
  for (const invalid of [null, undefined, "1".repeat(32), Array(32).fill(1), new Uint16Array(16)]) {
    refused(() => new wasm.Bls12381SeedSigner(invalid));
    refused(() => new wasm.Bls12381ScalarSigner(invalid));
  }

  // ── Ephemeral keys: the G1 point at the boundary and its witness encoding ──
  for (const row of witnessBls.ephemeral) {
    bdeep(wasm.bls12381EncodeEphemeralKey(...row.point), row.limbs, `encode the ephemeral key of scalar ${row.scalar}`);
    bdeep(wasm.bls12381DecodeEphemeralKey(...row.limbs), row.point, `decode the ephemeral key of scalar ${row.scalar}`);
  }
  for (const point of subgroupPoints) {
    const limbs = wasm.bls12381EncodeEphemeralKey(...dec(point));
    bdeep(wasm.bls12381DecodeEphemeralKey(...limbs), dec(point), "a prime-order point not in the vectors round-trips");
  }
  {
    // A note with no recipient (padding) takes `R` and the view tag from
    // `bls12381PaddingAnnouncement`, with `R` in the two witness slots. The BN254
    // `ephemeralPubKey` point is no G1 point and the encoding refuses it.
    const padding = Array.from({ length: 32 }, () => wasm.bls12381PaddingAnnouncement());
    for (const announcement of padding) {
      beq(announcement.length, 2, "a padding announcement is [R, viewTag]");
      beq(wasm.bls12381IsValidG1Point(announcement[0]), true, "a padding R is a G1 point");
      assert.match(announcement[1], /^[1-9a-f][0-9a-f]$/);
    }
    beq(new Set(padding.map(([r]) => r)).size, padding.length, "padding announcements do not repeat R");
    assert.ok(new Set(padding.map(([, tag]) => tag)).size > 8, "padding view tags vary");
    const [bigR] = padding[0];
    const [ex, ey] = bigR.split(".");
    const limbs = wasm.bls12381EncodeEphemeralKey(ex, ey);
    beq(limbs.length, 2, "R fills the two witness slots");
    for (const limb of limbs) assert.ok(BigInt(limb) < 1n << 192n && BigInt(limb) < R);
    bdeep(wasm.bls12381DecodeEphemeralKey(...limbs), [ex, ey], "the padding note's R comes back from its slots");
    refused(() => wasm.bls12381EncodeEphemeralKey(...wasm.ephemeralPubKey("1")), "a BN254 ephemeral key is no G1 point");
  }
  {
    const compressed = (x, flags) => (BigInt(flags) << 376n) | x;
    const limbsOf = (value) => [(value >> 192n).toString(), (value & ((1n << 192n) - 1n)).toString()];
    const decodeRefusals = [
      [/at least 2\^192/, [(1n << 192n).toString(), "1"]],
      [/at least 2\^192/, ["1", (1n << 192n).toString()]],
      [/not a compressed/, ["0", "0"]],
      [/not a compressed/, limbsOf(compressed(BigInt(witnessBls.ephemeral[0].point[0]), 0x20))],
      [/identity/, limbsOf(compressed(0n, 0xc0))],
      [/identity/, limbsOf(compressed(BigInt(witnessBls.ephemeral[0].point[0]), 0xc0))],
      [/base field modulus/, limbsOf(compressed(Q, 0x80))],
      [/base field modulus/, limbsOf(compressed((1n << 381n) - 1n, 0x80))],
      [/not a point of BLS12-381 G1/, limbsOf(compressed(nonResidueX, 0x80))],
      [/outside the prime-order subgroup/, limbsOf(compressed(cofactorPoints[0][0], cofactorPoints[0][1] > Q - cofactorPoints[0][1] ? 0xa0 : 0x80))],
    ];
    for (const [reason, limbs] of decodeRefusals) refusedWith(() => wasm.bls12381DecodeEphemeralKey(...limbs), reason);
    const badKeys = [
      ["the identity", /point at infinity/, ["0", "0"]],
      ["an off-curve point", /not on BLS12-381 G1/, ["1", "1"]],
      ["a point of the cofactor subgroup", /not in the prime-order subgroup/, dec(cofactorPoints[0])],
      ["a second cofactor point", /not in the prime-order subgroup/, dec(cofactorPoints[1])],
      ["an x at the base modulus", /exceeds field modulus/, [Q.toString(), "1"]],
      ["a y at the base modulus", /exceeds field modulus/, [witnessBls.ephemeral[0].point[0], Q.toString()]],
      ["an x with a leading zero", /unsigned canonical decimals/, [`0${witnessBls.ephemeral[0].point[0]}`, witnessBls.ephemeral[0].point[1]]],
      ["a negative y", /unsigned canonical decimals/, [witnessBls.ephemeral[0].point[0], `-${witnessBls.ephemeral[0].point[1]}`]],
      ["a coordinate of 1000 digits", /point encoding exceeds/, [witnessBls.ephemeral[0].point[0], "9".repeat(1000)]],
      ["a coordinate with a dot", /unsigned canonical decimals/, ["1.2", "3"]],
      ["a BN254 point", /not on BLS12-381 G1/, [p2.cipher[0].ephemeralKey[0], p2.cipher[0].ephemeralKey[1]]],
      ["a Jubjub point", /not on BLS12-381 G1/, generatorPoint],
      ["empty coordinates", /unsigned canonical decimals/, ["", ""]],
    ];
    for (const [what, reason, point] of badKeys) {
      refusedWith(() => wasm.bls12381EncodeEphemeralKey(...point), reason);
      refused(() => wasm.bls12381EncryptAmountToken("1", "1", "1", ...point), `encrypt under ${what}`);
      refused(() => wasm.bls12381DecryptAmountToken("1", "1", "1", ...point), `decrypt under ${what}`);
      beq(wasm.bls12381IsValidG1Point(point.join(".")), false, `${what} is not a G1 point`);
    }
  }

  // ── The note cipher and the note's shared secret ───────────────────────────
  for (const row of cipherVectors.cipher) {
    const [x, y] = row.ephemeralKey;
    bdeep(wasm.bls12381EncryptAmountToken(row.amount, row.token, row.sharedSecret, x, y), [row.encryptedAmount, row.encryptedToken], "bls12381EncryptAmountToken");
    bdeep(wasm.bls12381DecryptAmountToken(row.encryptedAmount, row.encryptedToken, row.sharedSecret, x, y), [row.amount, row.token], "bls12381DecryptAmountToken");
    beq(BigInt(row.sharedSecret), BigInt(row.spendingKeyX) % R, "the secret is the spending key's x mod r");
    if (row.spendingPubKey) beq(wasm.bls12381SharedSecret(row.spendingPubKey), row.sharedSecret, "bls12381SharedSecret");
  }
  for (const invalid of [R.toString(), "01", "-1", "", secretSentinel, "9".repeat(100)]) {
    refusedWith(() => wasm.bls12381EncryptAmountToken("1", "1", invalid, ...cipherRow.ephemeralKey), /./, invalid);
    refusedWith(() => wasm.bls12381DecryptAmountToken("1", "1", invalid, ...cipherRow.ephemeralKey), /./, invalid);
  }
  refused(() => wasm.encryptAmountToken("1", "1", cipherRow.sharedSecret, ...cipherRow.ephemeralKey), "a G1 coordinate exceeds 256 bits");
  for (const invalid of ["", "1", "1.", ".1", "0.0", "1.2.3", "abc.def", `${cipherRow.spendingPubKey}0`, secretSentinel, cipherRow.spendingKeyX]) {
    refused(() => wasm.bls12381SharedSecret(invalid), `shared secret of ${invalid.slice(0, 12)}`);
  }
  // The spending public key is a secp256k1 point: a G1 point is not one.
  refused(() => wasm.bls12381SharedSecret(stealth.keys[0].V));
  for (const [what, point] of [["the identity", "0.0"], ["a point off the curve", "1.1"]]) {
    refused(() => wasm.bls12381SharedSecret(point), what);
  }

  // ── Stealth addressing ─────────────────────────────────────────────────────
  for (const key of stealth.keys) {
    bdeep(wasm.bls12381GetMeta(key.k, key.v), [key.k, key.v, key.K, key.V], "bls12381GetMeta");
    beq(wasm.bls12381IsValidG1Point(key.V), true, "V is a G1 point");
    beq(wasm.bls12381IsValidG1Point(key.K), false, "K, a secp256k1 point, is not a G1 point");
    beq(wasm.dbg_isValidSECP256k1Point(key.K), true, "K is a secp256k1 point");
    beq(wasm.dbg_isValidSECP256k1Point(key.V), false, "V is not a secp256k1 point");
  }
  const metaFor = (row) => stealth.keys.find((key) => key.K === row.K && key.V === row.V);
  for (const row of stealth.send) {
    const key = metaFor(row);
    assert.ok(key, "a send row belongs to a key set");
    beq(wasm.bls12381IsValidG1Point(row.R), true, "R is a G1 point");
    const [found] = wasm.bls12381Scan(key.k, key.v, [row.R], [row.viewTag]);
    beq(found.spendingPubKey, row.spendingPubKey, "the recipient scans the announcement");
    beq(found.index, 0);
    assert.ok(found instanceof wasm.ScanMatch);
    found.free();
    const [viewer] = wasm.bls12381ViewerScan(key.v, key.K, [row.R], [row.viewTag]);
    beq(viewer.spendingPubKey, row.spendingPubKey, "a viewer derives the same spending public key");
    assert.ok(viewer instanceof wasm.ViewerMatch);
    viewer.free();
    // R and -R are two encodings of one announcement.
    const [x, y] = row.R.split(".").map(BigInt);
    const [negated] = wasm.bls12381Scan(key.k, key.v, [`${x}.${Q - y}`], [row.viewTag]);
    beq(negated.spendingPubKey, row.spendingPubKey, "-R has the same spending key");
    negated.free();
    beq(wasm.bls12381Scan(key.k, key.v, [row.R], [row.viewTag === "00" ? "01" : "00"]).length, 0, "a tag mismatch is no match");
    beq(wasm.bls12381SharedSecret(row.spendingPubKey).length > 0, true);
  }
  for (const vector of stealth.scan) {
    const matches = wasm.bls12381Scan(vector.k, vector.v, vector.Rs, vector.viewTags);
    const pubs = vector.Rs.map(() => "");
    const privs = vector.Rs.map(() => "");
    for (const match of matches) {
      pubs[match.index] = match.spendingPubKey;
      privs[match.index] = match.spendingPrivKey;
      match.free();
    }
    bdeep(pubs, vector.spendingPubKeys, "bls12381Scan spending public keys");
    bdeep(privs, vector.spendingPrivKeys, "bls12381Scan spending private keys");
    const key = stealth.keys.find((entry) => entry.k === vector.k);
    const viewers = wasm.bls12381ViewerScan(vector.v, key.K, vector.Rs, vector.viewTags);
    const viewerPubs = vector.Rs.map(() => "");
    for (const match of viewers) {
      viewerPubs[match.index] = match.spendingPubKey;
      match.free();
    }
    bdeep(viewerPubs, vector.spendingPubKeys, "bls12381ViewerScan spending public keys");
  }
  {
    // A fresh meta key and announcement round-trip through scan and the secret.
    const [k, v, bigK, bigV] = wasm.bls12381NewMeta();
    assert.match(k, /^[0-9a-f]{64}$/);
    assert.match(v, /^[0-9a-f]{64}$/);
    bdeep(wasm.bls12381GetMeta(k, v), [k, v, bigK, bigV], "bls12381NewMeta keys derive their public keys");
    for (let i = 0; i < 3; i++) {
      const [r, bigR, viewTag, spendingPubKey] = wasm.bls12381Send(bigK, bigV);
      assert.ok(BigInt(r) > 0n && BigInt(r) < R && r === BigInt(r).toString());
      beq(wasm.bls12381IsValidG1Point(bigR), true, "send announces a G1 point");
      const [match] = wasm.bls12381Scan(k, v, [bigR], [viewTag]);
      beq(match.spendingPubKey, spendingPubKey, "scan finds what send announced");
      assert.match(match.spendingPrivKey, /^0x[0-9a-f]{64}$/);
      match.free();
      const secret = wasm.bls12381SharedSecret(spendingPubKey);
      assert.ok(BigInt(secret) < R);
      const [ex, ey] = bigR.split(".");
      const encrypted = wasm.bls12381EncryptAmountToken("1000", "7", secret, ex, ey);
      bdeep(wasm.bls12381DecryptAmountToken(...encrypted, secret, ex, ey), ["1000", "7"], "the announcement keys the cipher");
      const limbs = wasm.bls12381EncodeEphemeralKey(ex, ey);
      bdeep(wasm.bls12381DecodeEphemeralKey(...limbs), [ex, ey], "the announcement fits two witness slots");
    }
  }
  const stealthKey = stealth.keys[2];
  const wrongKeys = [
    "", "00".repeat(32), "00".repeat(31), "00".repeat(33), `0x${"11".repeat(31)}`, "zz".repeat(32), secretSentinel,
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", // the secp256k1 order
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", // the G1 order
    "ff".repeat(32),
  ];
  // The G1 order is a valid secp256k1 scalar, so only the view key refuses it.
  for (const wrong of wrongKeys.filter((value) => value !== "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")) {
    refusedWith(() => wasm.bls12381GetMeta(wrong, stealthKey.v), /./, wrong);
    refusedWith(() => wasm.bls12381Scan(wrong, stealthKey.v, [], []), /./, wrong);
  }
  for (const wrong of wrongKeys) {
    refusedWith(() => wasm.bls12381GetMeta(stealthKey.k, wrong), /./, wrong);
    refusedWith(() => wasm.bls12381Scan(stealthKey.k, wrong, [], []), /./, wrong);
    refusedWith(() => wasm.bls12381ViewerScan(wrong, stealthKey.K, [], []), /./, wrong);
  }
  const badAnnouncementPoints = [
    "0.0", "1.1", "1.2", xy(cofactorPoints[0]), xy(cofactorPoints[1]), `${Q}.1`, `01.${stealth.send[0].R.split(".")[1]}`,
    stealthKey.K, "", ".", "1.", ".1", "1.2.3", "-1.-2", secretSentinel, "9".repeat(2000),
  ];
  for (const point of badAnnouncementPoints) {
    beq(wasm.bls12381IsValidG1Point(point), false, `${point.slice(0, 20)} is no G1 point`);
    refused(() => wasm.bls12381Send(stealthKey.K, point), `send to V = ${point.slice(0, 20)}`);
    // An announcement that is not a G1 point is skipped, not an error.
    bdeep(wasm.bls12381Scan(stealthKey.k, stealthKey.v, [point], ["00"]), [], "an invalid announcement is a non-match");
    bdeep(wasm.bls12381ViewerScan(stealthKey.v, stealthKey.K, [point], ["00"]), [], "an invalid announcement is a non-match for a viewer");
  }
  for (const point of ["0.0", "1.1", stealthKey.V, "", "1.2.3", `${Q}.1`]) {
    refused(() => wasm.bls12381Send(point, stealthKey.V), `send with K = ${point.slice(0, 20)}`);
    refused(() => wasm.bls12381ViewerScan(stealthKey.v, point, [], []), `viewer scan with K = ${point.slice(0, 20)}`);
  }
  beq(wasm.bls12381IsValidG1Point(stealth.send[0].R.replace(".", ".0")), false, "a y with a leading zero is no G1 point");
  beq(wasm.bls12381Poseidon(["1"]), healthy, "refusals leave the module usable");

  // ── Trees ──────────────────────────────────────────────────────────────────
  const classes = (name) => wasm[`Bls12381${name}`];
  for (const tree of protocol.trees) {
    const leavesPacked = pack(tree.leaves);
    for (const Tree of [classes("MerkleTree"), classes("OrderedMerkleTree")]) {
      const built = Tree.fromLeaves(tree.depth, leavesPacked);
      beq(unpackOne(built.root()), tree.root, `${Tree.name} root, depth ${tree.depth} with ${tree.leaves.length} leaves`);
      beq(built.depth, tree.depth);
      beq(built.leafCount, tree.leaves.length);
      for (const proof of tree.proofs) {
        const opened = built.proofAt(proof.index);
        bdeep(unpack(opened.siblings), proof.siblings, `${Tree.name} proof at ${proof.index}`);
        beq(unpackOne(opened.leaf), tree.leaves[proof.index]);
        beq(unpackOne(opened.root), tree.root);
        beq(opened.index, proof.index);
        beq(wasm.bls12381VerifyMerkleProof(tree.depth, opened.leaf, opened.index, opened.siblings, opened.root), true, "a proof verifies");
        beq(wasm.bls12381VerifyMerkleProof(tree.depth + 1, opened.leaf, opened.index, opened.siblings, opened.root), false, "another depth");
        beq(wasm.bls12381VerifyMerkleProof(tree.depth, opened.leaf, opened.index + 2 ** tree.depth, opened.siblings, opened.root), false, "an index above the capacity");
        opened.free();
      }
      // Sequential insertion and bulk construction reach the same root.
      const grown = new Tree(tree.depth);
      for (const leaf of tree.leaves) grown.insert(be(leaf));
      beq(unpackOne(grown.root()), tree.root, `${Tree.name} root by insertion`);
      grown.free();
      built.free();
    }
    const indexed = classes("MerkleTree").fromLeaves(tree.depth, leavesPacked);
    if (tree.leaves.length < 2 ** tree.depth) {
      bdeep(unpack(indexed.nextLeafFrontier()), tree.nextLeafFrontier, "nextLeafFrontier");
    } else {
      refusedWith(() => indexed.nextLeafFrontier(), /full/);
    }
    bdeep(unpack(indexed.leaves()), tree.leaves, "leaves");
    for (const [index, leaf] of tree.leaves.entries()) beq(indexed.getIndex(be(leaf)), index, "reverse index");
    indexed.free();
  }
  {
    const Merkle = classes("MerkleTree");
    const tree = Merkle.fromLeaves(8, pack([5, 6, 7]));
    refused(() => tree.insert(be(6)), "a repeated leaf");
    refused(() => tree.insert(be(R)), "a leaf at the modulus");
    refused(() => tree.insert(be(R + 1n)), "a leaf above the modulus");
    refused(() => tree.insertMany(pack([8, R])), "a bulk insertion with a leaf at the modulus");
    beq(tree.leafCount, 3, "refused leaves leave the tree unchanged");
    // BN254 refuses a value that is a BLS12-381 field element, and the reverse.
    const sharedValue = BN254_R + 1n;
    beq(tree.insert(be(sharedValue)), 3, "a value above the BN254 modulus is a BLS12-381 field element");
    refused(() => wasm.MerkleTree.fromLeaves(8, pack([sharedValue])), "BN254 refuses it");
    tree.truncate(0);
    beq(tree.leafCount, 0);
    tree.free();
    const singleton = new Merkle(0);
    beq(unpackOne(singleton.root()), "0");
    beq(singleton.insert(be(7)), 0);
    const singletonProof = singleton.proofAt(0);
    beq(singletonProof.siblings.length, 0);
    beq(wasm.bls12381VerifyMerkleProof(0, singletonProof.leaf, 0, singletonProof.siblings, singletonProof.root), true, "a depth-zero proof");
    singletonProof.free();
    singleton.free();
  }
  for (const vector of protocol.sharded.cases) {
    const { depth, shardHeight } = protocol.sharded;
    const ShardedTree = classes("ShardedNotesTree");
    const sharded = new ShardedTree(depth, shardHeight);
    for (const witness of vector.witnesses) sharded.markOwned(be(vector.leaves[witness.leafIndex]), witness.leafIndex);
    sharded.appendMany(pack(vector.leaves));
    beq(unpackOne(sharded.root()), vector.root, "sharded root");
    beq(sharded.leafCount, vector.leaves.length);
    for (const witness of vector.witnesses) {
      const proof = sharded.witness(be(vector.leaves[witness.leafIndex]));
      bdeep(unpack(proof.siblings), witness.siblings, `sharded witness at ${witness.leafIndex}`);
      beq(proof.index, witness.leafIndex);
      beq(wasm.bls12381VerifyMerkleProof(depth, proof.leaf, proof.index, proof.siblings, proof.root), true, "a sharded witness verifies");
      proof.free();
    }
    const frontier = new (classes("NotesFrontier"))(depth, shardHeight);
    const completed = frontier.appendMany(pack(vector.leaves));
    beq(unpackOne(frontier.root()), vector.root, "frontier root");
    beq(completed.length, sharded.completedShardCount, "completed shards");
    for (const [index, shard] of completed.entries()) {
      beq(shard.shardIndex, index);
      beq(unpackOne(shard.root), unpackOne(sharded.completedShardRoot(index)), "completed shard root");
      shard.free();
    }
    const snapshot = sharded.snapshot();
    const restored = ShardedTree.restore(snapshot);
    assert.deepEqual(Buffer.from(restored.snapshot()), Buffer.from(snapshot));
    const parts = ShardedTree.restoreParts(depth, shardHeight, sharded.completedShardRoots(), sharded.liveLeaves());
    beq(unpackOne(parts.root()), vector.root, "restored from parts");
    for (const owned of sharded.drainDirtyOwnedNotes()) {
      assert.ok(owned.leafIndex < vector.leaves.length);
      owned.free();
    }
    for (const object of [restored, parts, sharded, frontier]) object.free();
  }
  {
    // Owned notes: marked before their leaves arrive, frozen when their shard completes,
    // adopted into a tree restored from storage, and the live shard rewound.
    const { depth, shardHeight } = protocol.sharded;
    const vector = protocol.sharded.cases.find((entry) => entry.leaves.length === 23);
    const ShardedTree = classes("ShardedNotesTree");
    const tree = new ShardedTree(depth, shardHeight);
    for (const witness of vector.witnesses) tree.markOwned(be(vector.leaves[witness.leafIndex]), witness.leafIndex);
    beq(tree.ownedNoteCount, vector.witnesses.length);
    tree.appendMany(pack(vector.leaves));
    beq(tree.completedShardCount, 2);
    beq(tree.shardSize, 1 << shardHeight);
    const dirty = tree.drainDirtyOwnedNotes();
    beq(dirty.length, vector.witnesses.length);
    for (const note of dirty) {
      beq(note.frozen, note.leafIndex < tree.completedShardCount * tree.shardSize, "frozen exactly when its shard completed");
      beq(unpackOne(note.noteId), vector.leaves[note.leafIndex]);
      beq(note.withinShardSiblings.length, note.frozen ? 32 * shardHeight : 0);
      note.free();
    }
    beq(tree.drainDirtyOwnedNotes().length, 0, "nothing is dirty after a drain");
    const restored = ShardedTree.restoreParts(depth, shardHeight, tree.completedShardRoots(), tree.liveLeaves());
    for (const note of tree.ownedNotes()) {
      if (note.frozen) restored.adoptFrozenWitness(note.noteId, note.leafIndex, note.withinShardSiblings);
      else restored.markOwned(note.noteId, note.leafIndex);
      note.free();
    }
    assert.deepEqual(Buffer.from(restored.snapshot()), Buffer.from(tree.snapshot()));
    blsChecks++;
    for (const witness of vector.witnesses) {
      const proof = restored.witness(be(vector.leaves[witness.leafIndex]));
      bdeep(unpack(proof.siblings), witness.siblings, `adopted witness at ${witness.leafIndex}`);
      proof.free();
    }
    const [first] = vector.witnesses;
    beq(restored.unmarkOwned(be(vector.leaves[first.leafIndex])), true, "unmarkOwned drops an owned note");
    beq(restored.unmarkOwned(be(vector.leaves[first.leafIndex])), false, "and only once");
    refused(() => restored.witness(be(vector.leaves[first.leafIndex])), "no witness for a note no longer owned");
    const rewound = new ShardedTree(depth, shardHeight);
    for (const index of [3, 21, 22]) rewound.markOwned(be(vector.leaves[index]), index);
    rewound.appendMany(pack(vector.leaves));
    bdeep(unpack(rewound.rewindLiveTo(21)), vector.leaves.slice(21), "rewindLiveTo returns the owned notes it unmarks");
    beq(rewound.leafCount, 21);
    beq(rewound.ownedNoteCount, 1);
    refused(() => rewound.rewindLiveTo(0), "a rewind across a completed shard");
    for (const object of [tree, restored, rewound]) object.free();
  }
  {
    // The frontier keeps its state across a snapshot and reports the shard it completes.
    const Frontier = classes("NotesFrontier");
    const frontier = new Frontier(8, 3);
    const first = frontier.append(be(1));
    beq(first.leafIndex, 0);
    beq(first.hasCompletedShard, false);
    beq(first.completedShardIndex, undefined);
    beq(first.completedShardRoot.length, 0);
    first.free();
    frontier.appendMany(pack([2, 3, 4, 5, 6, 7]));
    const last = frontier.append(be(8));
    beq(last.hasCompletedShard, true);
    beq(last.completedShardIndex, 0);
    beq(last.completedShardRoot.length, 32);
    last.free();
    const snapshot = frontier.snapshot();
    const restored = Frontier.restore(snapshot);
    assert.deepEqual(Buffer.from(restored.snapshot()), Buffer.from(snapshot));
    beq(restored.leafCount, 8);
    beq(restored.shardCount, 1);
    for (const object of [restored, frontier]) object.free();
    const production = Frontier.production();
    beq(production.depth, wasm.notesTreeDepth());
    beq(production.shardHeight, wasm.notesShardHeight());
    beq(production.shardSize, wasm.notesShardSize());
    production.free();
  }
  {
    // A snapshot of one field is refused by the other field's classes.
    const blsFrontier = new (classes("NotesFrontier"))(8, 3);
    blsFrontier.appendMany(pack([1, 2, 3]));
    const bnFrontier = new wasm.NotesFrontier(8, 3);
    bnFrontier.appendMany(pack([1, 2, 3]));
    refusedWith(() => classes("NotesFrontier").restore(bnFrontier.snapshot()), /is not a BLS12-381 snapshot/);
    refusedWith(() => wasm.NotesFrontier.restore(blsFrontier.snapshot()), /is not a BN254 snapshot/);
    const blsSharded = new (classes("ShardedNotesTree"))(8, 3);
    blsSharded.appendMany(pack([1, 2, 3]));
    const bnSharded = new wasm.ShardedNotesTree(8, 3);
    bnSharded.appendMany(pack([1, 2, 3]));
    refusedWith(() => classes("ShardedNotesTree").restore(bnSharded.snapshot()), /is not a BLS12-381 snapshot/);
    refusedWith(() => wasm.ShardedNotesTree.restore(blsSharded.snapshot()), /is not a BN254 snapshot/);
    // The same leaves hash to different roots.
    assert.notDeepEqual(Buffer.from(blsFrontier.root()), Buffer.from(bnFrontier.root()));
    blsSharded.append(be(R - 1n));
    refusedWith(() => blsSharded.append(be(R)), /canonical 32-byte/);
    refusedWith(() => blsSharded.append(be(R + 1n)), /canonical 32-byte/);
    refusedWith(() => blsSharded.appendMany(pack([5, R])), /not canonical/);
    refusedWith(() => classes("ShardedNotesTree").restoreParts(8, 3, pack([R]), new Uint8Array(0)), /not canonical/);
    beq(blsSharded.leafCount, 4, "refused leaves leave the sharded tree unchanged");
    for (const object of [blsFrontier, bnFrontier, blsSharded, bnSharded]) object.free();
  }
  {
    // Field, packed-field and snapshot bytes are Uint8Arrays, never another array-like.
    const Merkle = classes("MerkleTree");
    const tree = Merkle.fromLeaves(8, new Uint8Array(pack([1, 2, 3])));
    const shards = new (classes("ShardedNotesTree"))(8, 3);
    beq(tree.getIndex(new Uint8Array(be(2))), 1, "a plain Uint8Array field input");
    for (const bytes of [Array.from(be(2)), "1".repeat(32), new Uint16Array(16), new Uint8ClampedArray(32), new DataView(new ArrayBuffer(32)), { length: 32 }, null, undefined]) {
      refused(() => tree.getIndex(bytes));
      refused(() => tree.insertMany(bytes));
      refused(() => Merkle.fromLeaves(8, bytes));
      refused(() => wasm.bls12381VerifyMerkleProof(8, bytes, 0, bytes, bytes));
      refused(() => classes("NotesFrontier").restore(bytes));
      refused(() => classes("ShardedNotesTree").restore(bytes));
      refused(() => shards.append(bytes));
      refused(() => tree.buildBoundPendingCommitment(4, bytes));
    }
    beq(tree.leafCount, 3);
    beq(shards.leafCount, 0);
    tree.free();
    shards.free();
  }

  // ── The calldata binding and the calldata-bound pending-notes commitment ───
  for (const vector of protocol.calldata) {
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
  const checkBoundCommitment = (bound, expected, batchSize, label) => {
    beq(unpackOne(bound.newNotesRoot), expected.newNotesRoot, `${label} newNotesRoot`);
    beq(String(bound.newNoteIndex), expected.newNoteIndex, `${label} newNoteIndex`);
    beq(unpackOne(bound.commitment), expected.commitment, `${label} commitment`);
    beq(unpackOne(bound.y), expected.y, `${label} y`);
    beq(unpackOne(bound.x), expected.x, `${label} x`);
    bdeep(unpack(bound.noteIds), expected.noteIds, `${label} noteIds`);
    const input = JSON.parse(bound.circuitInputJson);
    beq(input.currentNoteIndex, expected.currentNoteIndex, `${label} currentNoteIndex`);
    beq(input.currentNotesRoot, expected.currentNotesRoot, `${label} currentNotesRoot`);
    bdeep(input.pendingNoteIds, [...expected.noteIds, ...Array(batchSize - expected.noteIds.length).fill("0")], `${label} pendingNoteIds`);
    bdeep(input.frontier, expected.frontier, `${label} frontier`);
    beq(input.x, expected.x, `${label} circuit input x`);
  };
  {
    const { batchSize, treeDepth, cases } = protocol.boundPending;
    for (const vector of cases) {
      const tree = classes("MerkleTree").fromLeaves(treeDepth, pack(vector.existing));
      const frontier = new (classes("NotesFrontier"))(treeDepth, 2);
      frontier.appendMany(pack(vector.existing));
      bdeep(unpack(tree.nextLeafFrontier()), vector.frontier, "tree frontier");
      bdeep(unpack(frontier.nextLeafFrontier()), vector.frontier, "frontier frontier");
      const fromTree = tree.buildBoundPendingCommitment(batchSize, pack(vector.noteIds));
      const fromFrontier = frontier.buildBoundPendingCommitment(batchSize, pack(vector.noteIds));
      for (const [bound, label] of [[fromTree, "tree"], [fromFrontier, "frontier"]]) {
        checkBoundCommitment(bound, vector, batchSize, `${label} with ${vector.existing.length} existing`);
        assert.ok(bound instanceof wasm.Bls12381BoundPendingCommitment);
        bound.free();
      }
      beq(unpackOne(tree.root()), vector.newNotesRoot, "the tree holds the batch");
      beq(unpackOne(frontier.root()), vector.newNotesRoot, "the frontier holds the batch");
      beq(tree.leafCount, Number(vector.newNoteIndex));
      tree.free();
      frontier.free();
    }
    // A refused batch leaves the tree unchanged.
    const tree = classes("MerkleTree").fromLeaves(treeDepth, pack([11, 12]));
    const frontier = new (classes("NotesFrontier"))(treeDepth, 2);
    frontier.appendMany(pack([11, 12]));
    const root = Buffer.from(tree.root()).toString("hex");
    for (const target of [tree, frontier]) {
      refused(() => target.buildBoundPendingCommitment(batchSize, pack([7, 0])), "a zero id");
      refused(() => target.buildBoundPendingCommitment(batchSize, pack([7, 7])), "a repeated id");
      refused(() => target.buildBoundPendingCommitment(batchSize, pack([R])), "an id at the modulus");
      refused(() => target.buildBoundPendingCommitment(batchSize, pack([R + 1n])), "an id above the modulus");
      refused(() => target.buildBoundPendingCommitment(batchSize, new Uint8Array(0)), "no ids");
      refused(() => target.buildBoundPendingCommitment(2, pack([7, 8, 9])), "more ids than the batch");
      refused(() => target.buildBoundPendingCommitment(batchSize, new Uint8Array(33)), "a partial id");
      for (const size of [2 ** 32 + 4, 4.9, -1, Number.NaN, 0, 4097, "4", true, [4], 4n, null, undefined]) {
        refused(() => target.buildBoundPendingCommitment(size, pack([7])), `batch size ${String(size)}`);
      }
    }
    refused(() => tree.buildBoundPendingCommitment(batchSize, pack([11])), "an id already in the tree");
    beq(Buffer.from(tree.root()).toString("hex"), root, "a refused batch leaves the tree unchanged");
    beq(tree.leafCount, 2);
    beq(frontier.leafCount, 2);
    tree.free();
    frontier.free();
  }
  {
    // The production geometry: batch 256, depth 30, five notes already in the tree.
    const existing = [11, 12, 13, 14, 15];
    const batch = [21, 22, 23];
    const frontier = classes("NotesFrontier").production();
    frontier.appendMany(pack(existing));
    const tree = classes("MerkleTree").fromLeaves(30, pack(existing));
    for (const target of [frontier, tree]) {
      const bound = target.buildBoundPendingCommitment(256, pack(batch));
      const input = JSON.parse(bound.circuitInputJson);
      beq(input.currentNoteIndex, String(boundInput.currentNoteIndex));
      beq(input.currentNotesRoot, boundInput.currentNotesRoot);
      bdeep(input.pendingNoteIds, boundInput.pendingNoteIds);
      bdeep(input.frontier, boundInput.frontier);
      beq(input.x, boundInput.x);
      beq(unpackOne(bound.x), boundInput.x);
      bound.free();
    }
    frontier.free();
    tree.free();
  }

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
          assert.ok(["string", "string[]", "number", "Uint8Array", "AccountSecret", "Bls12381SpendKey"].includes(type), `${name}: ${type} has no wrong-type values`);
          return { name, type };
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
    };

    // A valid call of each export, and for a class the object to call it on
    // and what must not change when the call is refused.
    const sharedVector = protocol.sharded.cases.find((entry) => entry.leaves.length === 23);
    const shardedParts = () => {
      const source = new (classes("ShardedNotesTree"))(protocol.sharded.depth, protocol.sharded.shardHeight);
      for (const witness of sharedVector.witnesses) source.markOwned(be(sharedVector.leaves[witness.leafIndex]), witness.leafIndex);
      source.appendMany(pack(sharedVector.leaves));
      const frozen = source.ownedNotes().find((note) => note.frozen);
      return { source, frozen };
    };
    const { source: shardedSource, frozen: frozenNote } = shardedParts();
    const frozenWitness = [frozenNote.noteId, frozenNote.leafIndex, frozenNote.withinShardSiblings];
    const shardedRestored = () =>
      classes("ShardedNotesTree").restoreParts(protocol.sharded.depth, protocol.sharded.shardHeight, shardedSource.completedShardRoots(), shardedSource.liveLeaves());
    const exportKey = stealth.keys.find((entry) => entry.K === stealth.send[0].K && entry.V === stealth.send[0].V);
    const signatureRow = eddsa.seedSignatures[0];
    const signatureArguments = [signatureRow.message, signatureRow.publicKey.x, signatureRow.publicKey.y, signatureRow.R8.x, signatureRow.R8.y, signatureRow.S];
    const ephemeral = witnessBls.ephemeral[0];
    const proofTree = classes("MerkleTree").fromLeaves(8, pack([5, 6, 7]));
    const treeProof = proofTree.proofAt(1);
    const bytes = (...values) => new Uint8Array(pack(values));
    const treeSummary = (tree) => [Buffer.from(tree.root()).toString("hex"), tree.leafCount];
    const shardedSummary = (tree) => [...treeSummary(tree), tree.ownedNoteCount];
    const frontierWith = (leaves) => {
      const frontier = new (classes("NotesFrontier"))(8, 3);
      frontier.appendMany(bytes(...leaves));
      return frontier;
    };
    const merkleWith = (Tree, leaves) => Tree.fromLeaves(8, bytes(...leaves));
    const batchSize = 4;
    const seedBytes = () => Uint8Array.from(Buffer.from(eddsa.seedSignatures[1].seed, "hex"));
    const scalarBytes = () => leBytes(eddsa.scalarSignatures[1].secret);
    const signerSummary = (signer) => signer.publicKey();
    const notesMmrLeaves = (count) => bytes(...Array.from({ length: count }, (_, i) => i + 1));
    const notesMmr = (count = 5) => {
      const tree = new wasm.Bls12381NotesMmr();
      tree.append(notesMmrLeaves(count));
      return tree;
    };
    const notesMmrSummary = (tree) => [tree.noteCount, tree.rootAt(tree.noteCount), tree.heldBlocks()];
    const ownershipAccount = wasm.AccountSecret.fromDeviceCopy(new Uint8Array(32).fill(9));
    const spendOwner = () => wasm.Bls12381SpendKey.fromAccountSecret(ownershipAccount);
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
    const cases = {
      bls12381Poseidon: { valid: () => [["1", "2"]] },
      bls12381OwnerHash: { valid: () => ["1", "2", "3"] },
      bls12381NoteId: { valid: () => ["1", "2", "3"] },
      bls12381Nullifier: { valid: () => ["1", "2", "3"] },
      bls12381PubFromPrivateKey: { valid: () => [signatureRow.seed] },
      bls12381Sign: { valid: () => ["1", signatureRow.seed] },
      bls12381PubFromScalar: { valid: () => ["1"] },
      bls12381SignWithScalar: { valid: () => ["1", "1"] },
      bls12381VerifySignature: { valid: () => [...signatureArguments] },
      bls12381EncryptAmountToken: { valid: () => ["1", "1", cipherRow.sharedSecret, ...cipherRow.ephemeralKey] },
      bls12381DecryptAmountToken: { valid: () => ["1", "1", cipherRow.sharedSecret, ...cipherRow.ephemeralKey] },
      bls12381SharedSecret: { valid: () => [cipherRow.spendingPubKey] },
      bls12381EncodeEphemeralKey: { valid: () => [...ephemeral.point] },
      bls12381DecodeEphemeralKey: { valid: () => [...ephemeral.limbs] },
      bls12381GetMeta: { valid: () => [exportKey.k, exportKey.v] },
      bls12381Send: { valid: () => [exportKey.K, exportKey.V] },
      bls12381Scan: { valid: () => [exportKey.k, exportKey.v, [stealth.send[0].R], [stealth.send[0].viewTag]] },
      bls12381ViewerScan: { valid: () => [exportKey.v, exportKey.K, [stealth.send[0].R], [stealth.send[0].viewTag]] },
      bls12381IsValidG1Point: { valid: () => [stealth.send[0].R] },
      bls12381BindCalldata: { valid: () => [["1", "2"]] },
      bls12381VerifyMerkleProof: {
        valid: () => [8, treeProof.leaf, treeProof.index, treeProof.siblings, treeProof.root],
      },
      "Bls12381SeedSigner.constructor": { valid: () => [seedBytes()] },
      "Bls12381ScalarSigner.constructor": { valid: () => [scalarBytes()] },
      "Bls12381SeedSigner.sign": { make: () => new wasm.Bls12381SeedSigner(seedBytes()), summary: signerSummary, valid: () => ["1"] },
      "Bls12381ScalarSigner.sign": { make: () => new wasm.Bls12381ScalarSigner(scalarBytes()), summary: signerSummary, valid: () => ["1"] },
      "Bls12381MerkleTree.constructor": { valid: () => [8] },
      "Bls12381MerkleTree.fromLeaves": { valid: () => [8, bytes(5, 6, 7)] },
      "Bls12381MerkleTree.insert": { make: () => merkleWith(classes("MerkleTree"), [5, 6, 7]), summary: treeSummary, valid: () => [bytes(100)] },
      "Bls12381MerkleTree.insertMany": { make: () => merkleWith(classes("MerkleTree"), [5, 6, 7]), summary: treeSummary, valid: () => [bytes(100, 101)] },
      "Bls12381MerkleTree.getIndex": { make: () => merkleWith(classes("MerkleTree"), [5, 6, 7]), summary: treeSummary, valid: () => [bytes(6)] },
      "Bls12381MerkleTree.proof": { make: () => merkleWith(classes("MerkleTree"), [5, 6, 7]), summary: treeSummary, valid: () => [bytes(6)] },
      "Bls12381MerkleTree.proofAt": { make: () => merkleWith(classes("MerkleTree"), [5, 6, 7]), summary: treeSummary, valid: () => [1] },
      "Bls12381MerkleTree.truncate": { make: () => merkleWith(classes("MerkleTree"), [5, 6, 7]), summary: treeSummary, valid: () => [1] },
      "Bls12381MerkleTree.buildBoundPendingCommitment": { make: () => merkleWith(classes("MerkleTree"), [11, 12]), summary: treeSummary, valid: () => [batchSize, bytes(7)] },
      "Bls12381OrderedMerkleTree.constructor": { valid: () => [8] },
      "Bls12381OrderedMerkleTree.fromLeaves": { valid: () => [8, bytes(5, 5, 7)] },
      "Bls12381OrderedMerkleTree.insert": { make: () => merkleWith(classes("OrderedMerkleTree"), [5, 5, 7]), summary: treeSummary, valid: () => [bytes(5)] },
      "Bls12381OrderedMerkleTree.insertMany": { make: () => merkleWith(classes("OrderedMerkleTree"), [5, 5, 7]), summary: treeSummary, valid: () => [bytes(5, 6)] },
      "Bls12381OrderedMerkleTree.proofAt": { make: () => merkleWith(classes("OrderedMerkleTree"), [5, 5, 7]), summary: treeSummary, valid: () => [1] },
      "Bls12381NotesFrontier.constructor": { valid: () => [8, 3] },
      "Bls12381NotesFrontier.restore": { valid: () => [frontierWith([1, 2, 3]).snapshot()] },
      "Bls12381NotesFrontier.append": { make: () => frontierWith([1, 2, 3]), summary: treeSummary, valid: () => [bytes(9)] },
      "Bls12381NotesFrontier.appendMany": { make: () => frontierWith([1, 2, 3]), summary: treeSummary, valid: () => [bytes(9, 10)] },
      "Bls12381NotesFrontier.buildBoundPendingCommitment": { make: () => frontierWith([11, 12]), summary: treeSummary, valid: () => [batchSize, bytes(7)] },
      "Bls12381ShardedNotesTree.constructor": { valid: () => [8, 3] },
      "Bls12381ShardedNotesTree.restore": { valid: () => [shardedSource.snapshot()] },
      "Bls12381ShardedNotesTree.restoreParts": { valid: () => [8, 3, shardedSource.completedShardRoots(), shardedSource.liveLeaves()] },
      "Bls12381ShardedNotesTree.append": { make: () => shardedRestored(), summary: shardedSummary, valid: () => [bytes(900)] },
      "Bls12381ShardedNotesTree.appendMany": { make: () => shardedRestored(), summary: shardedSummary, valid: () => [bytes(900, 901)] },
      "Bls12381ShardedNotesTree.markOwned": { make: () => shardedRestored(), summary: shardedSummary, valid: () => [bytes(900), 23] },
      "Bls12381ShardedNotesTree.unmarkOwned": { make: () => shardedRestored(), summary: shardedSummary, valid: () => [bytes(900)] },
      "Bls12381ShardedNotesTree.adoptFrozenWitness": { make: () => shardedRestored(), summary: shardedSummary, valid: () => [...frozenWitness] },
      "Bls12381ShardedNotesTree.witness": { make: () => { const tree = shardedRestored(); tree.adoptFrozenWitness(...frozenWitness); return tree; }, summary: shardedSummary, valid: () => [frozenNote.noteId] },
      "Bls12381ShardedNotesTree.rewindLiveTo": { make: () => shardedRestored(), summary: shardedSummary, valid: () => [22] },
      "Bls12381ShardedNotesTree.completedShardRoot": { make: () => shardedRestored(), summary: shardedSummary, valid: () => [0] },
      "Bls12381SpendBuilder.constructor": { valid: () => [spendOwner(), 1, new Uint8Array(20), 1, 2, 7, bytes(3)] },
      "Bls12381SpendBuilder.addInput": { make: () => spendBuilder(), summary: spendSummary, valid: () => [new Uint8Array(32), "5", spendTree.path(0, 1)] },
      "Bls12381SpendBuilder.setOutput": { make: () => spendBuilder(), summary: spendSummary, valid: () => [0, "1", new Uint8Array(32), "5"] },
      "Bls12381SpendBuilder.setFeeNote": { make: () => spendBuilder(), summary: spendSummary, valid: () => [new Uint8Array(32), "5"] },
      "Bls12381SpendBuilder.setRecord": { make: () => spendBuilder(), summary: spendSummary, valid: () => [0, new Uint8Array(24)] },
      "Bls12381SpendBuilder.protocolFee": { make: () => spendBuilder(), summary: spendSummary, valid: () => [2] },
      "Bls12381SpendBuilder.aggregation": { make: () => spendToSelf(), summary: spendSummary, valid: () => [2, "1"] },
      "Bls12381SpendBuilder.withdrawal": { make: () => spendOfOne(), summary: spendSummary, valid: () => [new Uint8Array(20), "0", 5] },
      "Bls12381Spend.proofBytes": { make: () => spendOfOne().withdrawal(new Uint8Array(20), "0", 5), summary: (spend) => spend.effects(), valid: () => [spendProof, 1, 5] },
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
        if (!["Uint8Array", "AccountSecret", "Bls12381SpendKey"].includes(type)) {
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
      params.forEach(({ name, type }, index) => {
        for (const [label, value] of wrongValues[type](entry.valid()[index])) {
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
      const shared = new Uint8Array(new SharedArrayBuffer(64));
      shared.set(bytes(5, 6));
      const resizable = new ArrayBuffer(96, { maxByteLength: 128 });
      new Uint8Array(resizable).set(bytes(5, 6, 7));
      const tracking = new Uint8Array(resizable, 0, 64);
      for (const input of [shared, new Uint8Array(resizable).subarray(0, 64), tracking]) {
        const tree = classes("MerkleTree").fromLeaves(8, input);
        beq(tree.leafCount, 2, "a shared or resizable buffer is read as it is");
        tree.free();
      }
      const lengthTracking = new Uint8Array(resizable);
      resizable.resize(64);
      beq(classes("MerkleTree").fromLeaves(8, lengthTracking).leafCount, 2, "a length-tracking view reads its current length");
    }
    // A detached buffer is refused by every byte input, never read as an empty one, and
    // leaves the tree callable and freeable.
    {
      const tree = merkleWith(classes("MerkleTree"), [5, 6, 7]);
      const root = tree.root();
      for (const call of [
        (detached) => tree.insertMany(detached), (detached) => tree.insert(detached), (detached) => tree.getIndex(detached),
        (detached) => tree.proof(detached), (detached) => tree.buildBoundPendingCommitment(4, detached),
        (detached) => classes("MerkleTree").fromLeaves(8, detached), (detached) => classes("NotesFrontier").restore(detached),
        (detached) => classes("ShardedNotesTree").restore(detached), (detached) => wasm.bls12381VerifyMerkleProof(8, detached, 0, bytes(1), bytes(1)),
        (detached) => new wasm.Bls12381SeedSigner(detached), (detached) => new wasm.Bls12381ScalarSigner(detached),
      ]) {
        for (const size of [0, 32, 64]) refusedWith(() => call(detach(new Uint8Array(size))), /detached/);
      }
      assert.deepEqual(Buffer.from(tree.root()), Buffer.from(root));
      beq(tree.leafCount, 3, "a refused detached input leaves the tree unchanged");
      tree.insert(bytes(8));
      tree.free();
    }
    // An engine without `ArrayBuffer.prototype.detached` still refuses a detached
    // buffer, an empty one included: the copy reports it.
    {
      const descriptor = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "detached");
      Object.defineProperty(ArrayBuffer.prototype, "detached", { configurable: true, value: undefined });
      try {
        const tree = merkleWith(classes("MerkleTree"), [5, 6, 7]);
        for (const size of [0, 32, 64]) {
          refusedWith(() => tree.insertMany(detach(new Uint8Array(size))), /detached or out of bounds/);
          refusedWith(() => new wasm.Bls12381SeedSigner(detach(new Uint8Array(size))), /detached or out of bounds|exactly 32 bytes/);
        }
        refusedWith(() => tree.insertMany(outOfBounds()), /detached or out of bounds/);
        beq(tree.leafCount, 3, "a refused buffer leaves the tree unchanged without the detached property");
        tree.insert(bytes(8));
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
    refusedWith(() => restored.path(200, 4097), /block 3 are not held/);
    refusedWith(() => restored.addBlock(3, leaves(193, 257)), /not those of block 3/);
    restored.addBlock(3, leaves(192, 256));
    bdeep(restored.path(200, 4097), tree.path(200, 4097), "a path once its block is held");
    bdeep([...restored.heldBlocks()], [3], "held blocks");
    beq(restored.dropBlock(3), true, "a dropped block");
    beq(restored.dropBlock(3), false, "a block dropped twice");
    refusedWith(() => tree.append(new Uint8Array(32)), /note id is 0/);
    refusedWith(() => tree.append(new Uint8Array(33)), /noteIds/);
    refusedWith(() => tree.rootAt(4098), /never had 4098 notes/);
    refusedWith(() => tree.path(4097, 4097), /note 4097 is not under this root/);
    refusedWith(() => wasm.bls12381NotePathRoot(new Uint8Array(2), leaves(0, 1)), /not a note path/);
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
    const input = JSON.parse(spend.circuitInput());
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

    const recover = (blinding) => new wasm.Bls12381PortalRecovery(key, blinding, 31337, fill(0x12, 20), fill(0xee, 20), fill(0xbe, 20));
    const recovery = recover(fill(3));
    beq(recovery.ownerHash(), wasm.bls12381HashOwnershipOwnerHash(key.pkHash(), fill(3)), "the portal's owner hash");
    bdeep(be32(JSON.parse(recovery.circuitInput()).x), recovery.publicSignals().slice(64), "the recovery's x");
    code(() => recover(fill(0xff)), "invalid-note-secret");
  }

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
