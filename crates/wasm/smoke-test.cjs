// Proves the Rust core, compiled to wasm and called from the JS runtime, produces
// byte-identical results to the TS oracle (the committed golden vectors).
// Run: node crates/wasm/smoke-test.cjs

const assert = require("node:assert/strict");
const path = require("node:path");
const wasm = require("./pkg-node/curvy_wasm.js");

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
  same(blob.length, 40, "blob length");
  const opened = wasm.AccountSecret.unwrapWithPasskey(prf, blob);
  same(secretHex(opened), secretHex(secret), "passkey round trip");
  opened.free();
  const otherPrf = prf.slice();
  otherPrf[0] ^= 1;
  throwsCode(() => wasm.AccountSecret.unwrapWithPasskey(otherPrf, blob), "unwrap-failed", {}, "other passkey");
  const altered = blob.slice();
  altered[39] ^= 0x80;
  throwsCode(() => wasm.AccountSecret.unwrapWithPasskey(prf, altered), "unwrap-failed", {}, "altered blob");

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
  const words = vectors.bip39[0].mnemonic.split(" ");
  same(secretHex(wasm.AccountSecret.fromPhrase(`  ${words.join("\t ").toUpperCase()} \n`)), vectors.bip39[0].entropy, "normalized");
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
  const opened = (outputs) =>
    outputs.map((o) => ({ amount: o.amount, tokenId: o.tokenId, noteSecret: o.noteSecret ? hex(o.noteSecret) : undefined }));
  const expected = (outputs, withSecrets = true) =>
    outputs.map((o) => ({ amount: o.amount, tokenId: o.tokenId, noteSecret: withSecrets ? o.noteSecret : undefined }));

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
      if (scanner === payment.recipient) same(opened(scanned.outputs), expected(payment.outputs), "payment opens");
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
    same(opened(keys[c.scanner].scanAnnouncement(bytes(c.announcement)).outputs).map(({ amount, tokenId }) => ({ amount, tokenId })), c.outputs, c.case);
  }
  }
  assert.throws(() => keys[0].setScanMode("quick"), /scan mode/);
  deliveryChecks++;

  const page = [...v.payments.map((p) => bytes(p.announcement)), new Uint8Array(10)];
  same(keys[0].scanAnnouncements(page).map((m) => m.index), v.payments.flatMap((p, i) => (p.recipient === 0 ? [i] : [])), "page scan");
  same(keys[1].scanPortalRecords(v.portalRecords.map((r) => bytes(r.portalRecord))).map((m) => m.index), [2], "portal page scan");

  // Round trips through the account secret and both payer functions.
  const secret = wasm.AccountSecret.fromDeviceCopy(new Uint8Array(32).fill(3));
  const recipient = wasm.MlKem1024ViewKey.fromAccountSecret(secret, 5);
  const other = wasm.MlKem1024ViewKey.fromAccountSecret(secret, 6);
  const outputs = [
    { amount: "79228162514264337593543950335", tokenId: 4294967295 },
    { amount: "0", tokenId: 0 },
    { amount: "123456789", tokenId: 17 },
  ];
  const sent = wasm.mlkem1024SendPayment(recipient.viewPublicKey(), outputs);
  same(sent.announcement.length, 1576 + 16 * outputs.length, "announcement length");
  const received = recipient.scanAnnouncement(sent.announcement);
  same(received.outputs.map(({ amount, tokenId }) => ({ amount, tokenId })), outputs, "payment round trip");
  same(received.outputs.map((o) => hex(o.noteSecret)), sent.noteSecrets.map(hex), "note secrets");
  same(other.scanAnnouncement(sent.announcement), undefined, "other key version");
  const portal = wasm.mlkem1024SendPortalRecord(recipient.viewPublicKey());
  same(hex(recipient.scanPortalRecord(portal.portalRecord)), hex(portal.portalOwnerBlinding), "portal round trip");

  // Error codes and exact-length inputs.
  const badKey = recipient.viewPublicKey();
  badKey[0] = 0xff;
  badKey[1] |= 0x0f;
  throwsCode(() => wasm.mlkem1024SendPayment(badKey, outputs), "invalid-view-public-key", {}, "invalid key");
  throwsCode(() => wasm.mlkem1024SendPayment(recipient.viewPublicKey(), []), "no-outputs", {}, "no outputs");
  throwsCode(() => wasm.mlkem1024SendPayment(recipient.viewPublicKey(), [outputs[2], { amount: "79228162514264337593543950336", tokenId: 1 }]), "amount-too-large", { outputIndex: 1 }, "amount");
  for (const amount of ["-1", "1.5", "", " 1", "0x10", 5, 5n, undefined]) {
    throwsCode(() => wasm.mlkem1024SendPayment(recipient.viewPublicKey(), [{ amount, tokenId: 1 }]), "invalid-amount", { outputIndex: 0 }, `amount ${String(amount)}`);
  }
  for (const tokenId of [-1, 2 ** 32, 1.5, "1", undefined]) {
    throwsCode(() => wasm.mlkem1024SendPayment(recipient.viewPublicKey(), [{ amount: "1", tokenId }]), "invalid-token-id", { outputIndex: 0 }, `tokenId ${String(tokenId)}`);
  }
  for (const length of [0, 1576, 1591, 1593]) {
    throwsCode(() => recipient.scanAnnouncement(new Uint8Array(length)), "announcement-length", { length }, `length ${length}`);
  }
  for (const bad of [new Uint8Array(63), new Uint8Array(65), "00".repeat(64)]) {
    assert.throws(() => wasm.MlKem1024ViewKey.fromViewKeySeed(bad));
    deliveryChecks++;
  }
  assert.throws(() => recipient.scanPortalRecord(new Uint8Array(1575)));
  assert.throws(() => wasm.MlKem1024ViewKey.fromAccountSecret(secret, -1), /keyVersion/);
  deliveryChecks += 2;

  for (const key of [...keys, recipient, other]) key.free();
  secret.free();
  console.log(`ML-KEM-1024 delivery checks passed: ${deliveryChecks}`);
}

// Hash note ownership: committed vectors (WebCrypto and circomlibjs), round
// trips and error codes.
{
  const v = require("../core/testdata/hash_ownership_vectors.json");
  const hex = (bytes) => Buffer.from(bytes).toString("hex");
  const bytes = (text) => new Uint8Array(Buffer.from(text, "hex"));
  let ownershipChecks = 0;
  const same = (a, b, msg) => {
    assert.deepStrictEqual(a, b, msg);
    ownershipChecks++;
  };
  const throwsCode = (invoke, code, fields, msg) => {
    assert.throws(invoke, (error) => {
      assert.ok(error instanceof Error, `${msg}: not an Error`);
      assert.strictEqual(error.code, code, `${msg}: code`);
      for (const [key, value] of Object.entries(fields)) assert.strictEqual(error[key], value, `${msg}: ${key}`);
      return true;
    });
    ownershipChecks++;
  };

  same(wasm.hashOwnershipDomainTags(), v.domainTags, "domain tags");
  for (const vector of v.spendSecrets) {
    const account = wasm.AccountSecret.fromDeviceCopy(bytes(vector.accountSecret));
    const raw = account.spendSecret();
    same(hex(raw), vector.spendSecret, "AccountSecret.spendSecret");
    raw.fill(0);
    const spendSecret = wasm.SpendSecret.fromAccountSecret(account);
    same(hex(spendSecret.toBytes()), vector.spendSecret, "SpendSecret.toBytes");
    same(spendSecret.pkHash(), vector.pkHash, "pkHash");
    const nullifierKey = spendSecret.nullifierKey();
    same(hex(nullifierKey.toBytes()), vector.nullifierKey, "nullifierKey");
    nullifierKey.free();
    spendSecret.free();
    account.free();
  }
  for (const vector of v.importedSpendSecrets) {
    const spendSecret = wasm.SpendSecret.fromBytes(bytes(vector.spendSecret));
    same(spendSecret.pkHash(), vector.pkHash, "imported pkHash");
    const nullifierKey = spendSecret.nullifierKey();
    same(hex(nullifierKey.toBytes()), vector.nullifierKey, "imported nullifierKey");
    nullifierKey.free();
    spendSecret.free();
  }
  for (const rejected of v.rejectedFieldElements) {
    throwsCode(() => wasm.SpendSecret.fromBytes(bytes(rejected)), "invalid-field-element", { argument: "bytes" }, "spend secret");
    throwsCode(() => wasm.NullifierKey.fromBytes(bytes(rejected)), "invalid-field-element", { argument: "bytes" }, "nullifier key");
  }
  for (const note of v.notes) {
    const ownerHash = wasm.hashOwnershipOwnerHash(note.pkHash, note.sharedSecret);
    same(ownerHash, note.ownerHash, "ownerHash");
    same(wasm.hashOwnershipNoteId(ownerHash, note.amount, note.token), note.noteId, "noteId");
  }
  for (const vector of v.nullifiers) {
    const nullifierKey = wasm.NullifierKey.fromBytes(bytes(vector.nullifierKey));
    same(nullifierKey.nullifier(vector.noteId), vector.nullifier, "nullifier");
    nullifierKey.free();
  }
  const owner = wasm.NullifierKey.fromBytes(bytes(v.spendSecrets[0].nullifierKey));
  for (const note of v.deliveredNotes) {
    const delivered = wasm.hashOwnershipDeliveredNote(note.pkHash, bytes(note.noteSecret), note.amount, note.token);
    same(delivered, { sharedSecret: note.sharedSecret, ownerHash: note.ownerHash, noteId: note.noteId }, "deliveredNote");
    same(owner.nullifier(delivered.noteId), note.nullifier, "delivered nullifier");
  }
  owner.free();

  const modulus = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
  throwsCode(() => wasm.hashOwnershipOwnerHash(modulus, "1"), "invalid-field-element", { argument: "pkHash" }, "pkHash range");
  throwsCode(() => wasm.hashOwnershipOwnerHash("1", "01"), "invalid-field-element", { argument: "sharedSecret" }, "leading zero");
  throwsCode(() => wasm.hashOwnershipNoteId("1", "-1", "1"), "invalid-field-element", { argument: "amount" }, "negative amount");
  const note = v.deliveredNotes[0];
  throwsCode(() => wasm.hashOwnershipDeliveredNote(note.pkHash, new Uint8Array(32).fill(1), "1", "1"), "invalid-note-secret", {}, "note secret");
  for (const amount of ["", "1.5", "-1", "340282366920938463463374607431768211456"]) {
    throwsCode(() => wasm.hashOwnershipDeliveredNote(note.pkHash, bytes(note.noteSecret), amount, "1"), "invalid-amount", {}, `amount ${amount}`);
  }
  assert.throws(() => wasm.hashOwnershipDeliveredNote(note.pkHash, new Uint8Array(31), "1", "1"));
  assert.throws(() => wasm.SpendSecret.fromBytes(new Uint8Array(33)));
  ownershipChecks += 2;
  console.log(`Hash ownership checks passed: ${ownershipChecks}`);
}

// ML-KEM-1024 channels: committed vectors, round trips and error codes.
{
  const v = require("../core/testdata/mlkem1024_channel_vectors.json");
  const delivery = require("../core/testdata/mlkem1024_delivery_vectors.json");
  const hex = (bytes) => Buffer.from(bytes).toString("hex");
  const bytes = (text) => new Uint8Array(Buffer.from(text, "hex"));
  let channelChecks = 0;
  const same = (a, b, msg) => {
    assert.deepStrictEqual(a, b, msg);
    channelChecks++;
  };
  const throwsCode = (invoke, code, fields, msg) => {
    assert.throws(invoke, (error) => {
      assert.ok(error instanceof Error, `${msg}: not an Error`);
      assert.strictEqual(error.code, code, `${msg}: code`);
      for (const [key, value] of Object.entries(fields)) assert.strictEqual(error[key], value, `${msg}: ${key}`);
      return true;
    });
    channelChecks++;
  };
  const opened = (output) => ({ amount: output.amount, tokenId: output.tokenId, noteSecret: hex(output.noteSecret) });
  const expected = (output) => ({ amount: output.amount, tokenId: output.tokenId, noteSecret: output.noteSecret });

  const viewKeys = delivery.viewKeys.map((key) => wasm.MlKem1024ViewKey.fromViewKeySeed(bytes(key.viewKeySeed)));
  for (const channel of v.channels) {
    const payment = delivery.payments[channel.payment];
    same(hex(viewKeys[payment.recipient].scanAnnouncement(bytes(payment.announcement)).channelKey), channel.channelKey, "first contact channel key");
  }
  same(hex(viewKeys[0].scanAnnouncements([bytes(delivery.payments[0].announcement)])[0].channelKey), v.channels[0].channelKey, "page channel key");
  for (const channel of v.selfChannels) {
    same(hex(viewKeys[channel.viewKey].selfChannelKey()), channel.selfChannelKey, "self channel key");
  }
  const channelKey = (index) => wasm.MlKem1024ChannelKey.fromBytes(bytes(v.channels[index].channelKey));
  for (const vector of v.lookupTags) {
    const key = channelKey(vector.channel);
    same(hex(key.lookupTag(vector.paymentIndex)), vector.lookupTag, "lookupTag");
    key.free();
  }
  const tagged = [
    ...v.taggedOutputs.map((vector) => [channelKey(vector.channel), vector]),
    ...v.selfTaggedOutputs.map((vector) => [wasm.MlKem1024ChannelKey.fromBytes(viewKeys[vector.viewKey].selfChannelKey()), vector]),
  ];
  for (const [key, vector] of tagged) {
    const sent = key.sendTaggedOutput(vector.paymentIndex, { amount: vector.amount, tokenId: vector.tokenId });
    same(hex(sent.taggedOutput), vector.taggedOutput, "taggedOutput");
    same(hex(sent.noteSecret), vector.noteSecret, "tagged note secret");
    same(opened(key.openTaggedOutput(vector.paymentIndex, sent.taggedOutput)), expected(vector), "openTaggedOutput");
    same(key.openTaggedOutput((vector.paymentIndex + 1) % 2 ** 32, sent.taggedOutput), undefined, "other index");
    key.free();
  }
  for (const vector of v.rekeys) {
    const key = channelKey(vector.channel);
    const received = key.openRekey(viewKeys[vector.recipient], vector.paymentIndex, bytes(vector.rekey));
    same(hex(received.channelKey), vector.newChannelKey, "re-keyed channel key");
    same(received.outputs.map(opened), vector.outputs.map(expected), "re-key outputs");
    key.free();
  }
  for (const c of v.rejectedRekeys) {
    const key = channelKey(0);
    same(key.openRekey(viewKeys[c.viewKey], c.paymentIndex, bytes(c.rekey)), undefined, c.case);
    key.free();
  }

  // Round trip: first contact, tagged outputs, re-key, then the new key.
  const secret = wasm.AccountSecret.fromDeviceCopy(new Uint8Array(32).fill(9));
  const recipient = wasm.MlKem1024ViewKey.fromAccountSecret(secret, 0);
  const first = wasm.mlkem1024SendPayment(recipient.viewPublicKey(), [{ amount: "5", tokenId: 1 }]);
  const received = recipient.scanAnnouncement(first.announcement);
  same(hex(received.channelKey), hex(first.channelKey), "payer and recipient channel keys");
  const payer = wasm.MlKem1024ChannelKey.fromBytes(first.channelKey);
  const payee = wasm.MlKem1024ChannelKey.fromBytes(received.channelKey);
  same(hex(payee.toBytes()), hex(first.channelKey), "toBytes");
  const window = payee.lookupTags(0, 4).map(hex);
  same(window.length, 4, "window");
  same(payee.lookupTags(2 ** 32 - 2, 5).length, 2, "window end");
  const sent = payer.sendTaggedOutput(2, { amount: "79228162514264337593543950335", tokenId: 7 });
  const found = window.indexOf(hex(sent.taggedOutput.slice(0, 8)));
  same(found, 2, "lookup");
  same(payee.openTaggedOutput(found, sent.taggedOutput).amount, "79228162514264337593543950335", "tagged amount");
  const rekey = payer.sendRekey(3, recipient.viewPublicKey(), [{ amount: "40", tokenId: 1 }, { amount: "2", tokenId: 9 }]);
  same(rekey.rekey.length, 1600 + 16, "re-key length");
  const rekeyed = payee.openRekey(recipient, 3, rekey.rekey);
  same(hex(rekeyed.channelKey), hex(rekey.channelKey), "re-keyed keys agree");
  same(rekeyed.outputs.map((o) => hex(o.noteSecret)), rekey.noteSecrets.map(hex), "re-key note secrets");
  same(payee.openRekey(recipient, 4, rekey.rekey), undefined, "re-key at another index");
  recipient.setScanMode("fast");
  same(hex(payee.openRekey(recipient, 3, rekey.rekey).channelKey), hex(rekey.channelKey), "fast mode re-key");

  // Error codes and exact-length inputs.
  for (const bad of [-1, 2 ** 32, 1.5, "0", undefined]) {
    throwsCode(() => payee.lookupTag(bad), "invalid-payment-index", {}, `paymentIndex ${String(bad)}`);
  }
  throwsCode(() => payee.lookupTags(0, -1), "invalid-count", {}, "count");
  throwsCode(() => payee.lookupTags(0, 65537), "invalid-count", {}, "count above 65536");
  same(payee.lookupTags(0, 65536).length, 65536, "largest window");
  throwsCode(() => payer.sendTaggedOutput(0, { amount: "79228162514264337593543950336", tokenId: 1 }), "amount-too-large", { outputIndex: 0 }, "tagged amount");
  throwsCode(() => payer.sendTaggedOutput(0, { amount: "1", tokenId: -1 }), "invalid-token-id", { outputIndex: 0 }, "tagged token id");
  throwsCode(() => payer.sendRekey(0, recipient.viewPublicKey(), []), "no-outputs", {}, "re-key outputs");
  for (const length of [0, 8, 1592, 1599, 1601]) {
    throwsCode(() => payee.openRekey(recipient, 0, new Uint8Array(length)), "rekey-length", { length }, `re-key length ${length}`);
  }
  for (const bad of [new Uint8Array(31), new Uint8Array(33), "00".repeat(32)]) {
    assert.throws(() => wasm.MlKem1024ChannelKey.fromBytes(bad));
    channelChecks++;
  }
  assert.throws(() => payee.openTaggedOutput(0, new Uint8Array(23)));
  channelChecks++;

  for (const key of [...viewKeys, recipient, payer, payee]) key.free();
  secret.free();
  console.log(`ML-KEM-1024 channel checks passed: ${channelChecks}`);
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
