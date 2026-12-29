// The BLS12-381 notes trees and calldata binding against the vectors committed
// with curvy-core (`bls12_381_protocol_vectors.json`, computed from the
// definitions by a standalone Python model, and the pending-notes circuit input
// `bls12_381_pending_notes_bound_256_30.json`), and the refusals at their
// boundary.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import test from "node:test";

import { BLS12_381_MODULUS, BN254_MODULUS, coreTestdata, packFields, readJson } from "./support/fixtures.mjs";

const binding = createRequire(import.meta.url)("../index.js");
const { Bls12381IndexedMerkleTree: Tree, Bls12381NotesFrontier: Frontier } = binding;

const vectors = readJson(resolve(coreTestdata, "bls12_381_protocol_vectors.json"));
const boundCircuitInput = readJson(resolve(coreTestdata, "bls12_381_pending_notes_bound_256_30.json"));

const invalidArg = (pattern) => (error) => error.code === "InvalidArg" && pattern.test(error.message);
const full = (error) => error.code === "GenericFailure" && /tree is full/.test(error.message);
const modulus = String(BLS12_381_MODULUS);

test("exports the BLS12-381 counterparts of the trees and the calldata binding", () => {
  for (const name of ["Bls12381IndexedMerkleTree", "Bls12381NotesFrontier"]) {
    assert.equal(typeof binding[name], "function", name);
  }
  for (const name of ["bls12381BindCalldata", "bls12381BindCalldataPacked"]) {
    assert.equal(typeof binding[name], "function", name);
  }
  assert.notEqual(Tree, binding.IndexedMerkleTree);
  assert.notEqual(Frontier, binding.NotesFrontier);
});

test("tree roots, leaf counts and next-leaf frontiers match the vectors, from either tree form", () => {
  assert.ok(vectors.trees.length >= 11);
  for (const vector of vectors.trees) {
    const label = `depth ${vector.depth}, ${vector.leaves.length} leaves`;
    const fromJson = new Tree(vector.depth, JSON.stringify(vector.leaves));
    const fromPacked = Tree.fromPackedLeaves(vector.depth, packFields(vector.leaves));
    for (const tree of [fromJson, fromPacked]) {
      assert.equal(tree.root(), vector.root, label);
      assert.deepEqual(tree.rootPacked(), packFields([vector.root]), label);
      assert.equal(tree.leafCount, vector.leaves.length, label);
      if (vector.nextLeafFrontier === null) {
        assert.throws(() => tree.nextLeafFrontier(), full, label);
      } else {
        assert.deepEqual(tree.nextLeafFrontier(), vector.nextLeafFrontier, label);
      }
    }

    // A frontier needs a shard height below the depth.
    if (vector.depth < 2) {
      assert.throws(() => new Frontier(vector.depth, 1), /shard height/, label);
      continue;
    }
    const shardHeight = Math.min(2, vector.depth - 1);
    const frontiers = [new Frontier(vector.depth, shardHeight), new Frontier(vector.depth, shardHeight)];
    frontiers[0].append(JSON.stringify(vector.leaves));
    frontiers[1].appendPacked(packFields(vector.leaves));
    for (const frontier of frontiers) {
      assert.equal(frontier.root(), vector.root, label);
      assert.deepEqual(frontier.rootPacked(), packFields([vector.root]), label);
      assert.equal(frontier.leafCount, vector.leaves.length, label);
      assert.equal(frontier.depth, vector.depth, label);
      if (vector.nextLeafFrontier === null) {
        assert.throws(() => frontier.nextLeafFrontier(), full, label);
      } else {
        assert.deepEqual(frontier.nextLeafFrontier(), vector.nextLeafFrontier, label);
      }
      const restored = Frontier.fromSnapshot(frontier.snapshot());
      assert.equal(restored.root(), vector.root, label);
      assert.deepEqual(restored.snapshot(), frontier.snapshot(), label);
    }
  }
});

test("a frontier fed one leaf at a time or a page at a time reaches the same root", () => {
  const leaves = vectors.trees.find((vector) => vector.depth === 30 && vector.leaves.length === 100);
  assert.ok(leaves);
  const oneByOne = Frontier.production();
  for (const leaf of leaves.leaves) oneByOne.append(JSON.stringify([leaf]));
  const paged = Frontier.production();
  for (let start = 0; start < leaves.leaves.length; start += 37) {
    paged.appendPacked(packFields(leaves.leaves.slice(start, start + 37)));
  }
  for (const frontier of [oneByOne, paged]) {
    assert.equal(frontier.root(), leaves.root);
    assert.equal(frontier.leafCount, 100);
    assert.deepEqual(frontier.nextLeafFrontier(), leaves.nextLeafFrontier);
  }
});

test("binds calldata like the vectors, from JSON and packed words", () => {
  assert.ok(vectors.calldata.length >= 7);
  for (const vector of vectors.calldata) {
    const fromJson = binding.bls12381BindCalldata(JSON.stringify(vector.words));
    // The proof's public signals, in their order.
    assert.deepEqual(
      Object.entries(fromJson),
      [
        ["commitment", vector.commitment],
        ["y", vector.y],
        ["x", vector.x],
      ],
      vector.name,
    );
    assert.deepEqual(binding.bls12381BindCalldataPacked(packFields(vector.words)), fromJson, vector.name);
  }
});

test("bls12381BindCalldata takes 8,192 words, and names its byte budget when JSON exceeds it", () => {
  const words = Array.from({ length: 8192 }, (_, index) => String(BLS12_381_MODULUS - 1n - BigInt(index)));
  const compact = binding.bls12381BindCalldata(JSON.stringify(words));
  assert.deepEqual(binding.bls12381BindCalldataPacked(packFields(words)), compact);
  // The same words pretty-printed: legal JSON, but past the byte budget.
  assert.throws(
    () => binding.bls12381BindCalldata(JSON.stringify(words, null, 2)),
    invalidArg(/byte budget.*use bls12381BindCalldataPacked/),
  );
  assert.throws(() => binding.bls12381BindCalldata(JSON.stringify([...words, "1"])), invalidArg(/at most 8192 words/));
  assert.throws(() => binding.bls12381BindCalldataPacked(packFields([...words, "1"])), invalidArg(/at most 8192 words/));
  // Short words fit far more than 8,192 in the byte budget; the count is refused
  // before any word is parsed, so a bad first word is never reported.
  const short = ["x", ...Array.from({ length: 100_000 }, () => "1")];
  assert.throws(() => binding.bls12381BindCalldata(JSON.stringify(short)), invalidArg(/at most 8192 words; got 100001/));
});

test("builds the bound pending-notes commitments of the vectors from either tree form", () => {
  const { batchSize, treeDepth, cases } = vectors.boundPending;
  assert.ok(cases.length >= 7);
  for (const [index, vector] of cases.entries()) {
    const label = `case ${index}`;
    const json = JSON.stringify(vector.noteIds);
    const packed = packFields(vector.noteIds);
    const tree = new Tree(treeDepth, JSON.stringify(vector.existing));
    const packedTree = Tree.fromPackedLeaves(treeDepth, packFields(vector.existing));
    const frontier = new Frontier(treeDepth, 2);
    frontier.append(JSON.stringify(vector.existing));
    const packedFrontier = new Frontier(treeDepth, 2);
    packedFrontier.appendPacked(packFields(vector.existing));

    for (const notes of [tree, packedTree, frontier, packedFrontier]) {
      assert.equal(notes.root(), vector.currentNotesRoot, label);
      assert.deepEqual(notes.nextLeafFrontier(), vector.frontier, label);
    }
    const built = [
      tree.buildBoundPendingCommitment(batchSize, json),
      packedTree.buildBoundPendingCommitmentPacked(batchSize, packed),
      frontier.buildBoundPendingCommitment(batchSize, json),
      packedFrontier.buildBoundPendingCommitmentPacked(batchSize, packed),
    ];
    for (const result of built) {
      assert.deepEqual(result, built[0], label);
      assert.deepEqual(result.noteIds, vector.noteIds, label);
      assert.equal(result.newNotesRoot, vector.newNotesRoot, label);
      assert.equal(String(result.newNoteIndex), vector.newNoteIndex, label);
      // The proof's public signals, in their order.
      assert.deepEqual([result.commitment, result.y, result.x], [vector.commitment, vector.y, vector.x], label);

      const circuitInput = JSON.parse(result.circuitInputJson);
      assert.deepEqual(Object.keys(circuitInput).sort(), ["currentNoteIndex", "currentNotesRoot", "frontier", "pendingNoteIds", "x"]);
      assert.equal(circuitInput.currentNoteIndex, vector.currentNoteIndex, label);
      assert.equal(circuitInput.currentNotesRoot, vector.currentNotesRoot, label);
      assert.deepEqual(circuitInput.pendingNoteIds, vector.words.slice(0, batchSize), label);
      assert.deepEqual(circuitInput.frontier, vector.frontier, label);
      assert.equal(circuitInput.x, vector.x, label);
    }
    for (const notes of [tree, packedTree, frontier, packedFrontier]) {
      assert.equal(notes.root(), vector.newNotesRoot, label);
      assert.equal(notes.leafCount, Number(vector.newNoteIndex), label);
    }
  }
});

test("reproduces the bound pending-notes circuit's witness input, batch 256 at depth 30", () => {
  const existing = [11, 12, 13, 14, 15].map(String);
  const batch = ["21", "22", "23"];
  assert.equal(boundCircuitInput.pendingNoteIds.length, 256);
  assert.equal(boundCircuitInput.frontier.length, 30);

  const tree = new Tree(30, JSON.stringify(existing));
  const frontier = Frontier.production();
  frontier.append(JSON.stringify(existing));
  for (const notes of [tree, frontier]) {
    const result = notes.buildBoundPendingCommitment(256, JSON.stringify(batch));
    const circuitInput = JSON.parse(result.circuitInputJson);
    assert.equal(circuitInput.currentNoteIndex, String(boundCircuitInput.currentNoteIndex));
    assert.equal(circuitInput.currentNotesRoot, boundCircuitInput.currentNotesRoot);
    assert.deepEqual(circuitInput.pendingNoteIds, boundCircuitInput.pendingNoteIds);
    assert.deepEqual(circuitInput.frontier, boundCircuitInput.frontier);
    assert.equal(circuitInput.x, boundCircuitInput.x);
    assert.equal(result.x, boundCircuitInput.x);
  }
});

test("builds the SHA-256 pending-notes commitments of the vectors from either tree form", () => {
  const { batchSize, treeDepth, cases } = vectors.shaPending;
  assert.ok(cases.length >= 4);
  for (const [index, vector] of cases.entries()) {
    const label = `case ${index}`;
    const json = JSON.stringify(vector.pendingNoteIds);
    const packed = packFields(vector.pendingNoteIds);
    const tree = new Tree(treeDepth, JSON.stringify(vector.existing));
    const frontier = new Frontier(treeDepth, 2);
    frontier.append(JSON.stringify(vector.existing));
    const packedTree = Tree.fromPackedLeaves(treeDepth, packFields(vector.existing));

    // A batch of no notes is the vectors' padding-only case; the exports take
    // at least one note.
    if (vector.pendingNoteIds.length === 0) {
      for (const notes of [tree, frontier]) {
        assert.throws(() => notes.buildPendingCommitment(batchSize, json), invalidArg(/must not be empty/), label);
        assert.equal(notes.root(), vector.currentNotesRoot, label);
      }
      continue;
    }
    const built = [
      tree.buildPendingCommitment(batchSize, json),
      packedTree.buildPendingCommitmentPacked(batchSize, packed),
      frontier.buildPendingCommitment(batchSize, json),
    ];
    for (const result of built) {
      assert.deepEqual(result, built[0], label);
      assert.equal(result.inputHash, vector.inputHash, label);
      assert.deepEqual(result.paddedNoteIds, vector.paddedPendingNoteIds, label);
      assert.equal(result.newNotesRoot, vector.newNotesRoot, label);

      const circuitInput = JSON.parse(result.circuitInputJson);
      assert.equal(circuitInput.currentNoteIndex, vector.currentNoteIndex, label);
      assert.equal(circuitInput.currentNotesRoot, vector.currentNotesRoot, label);
      assert.equal(circuitInput.inputHash, vector.inputHash, label);
      assert.deepEqual(circuitInput.pendingNoteIds, vector.paddedPendingNoteIds, label);
      assert.deepEqual(circuitInput.siblings, vector.siblings, label);
    }
  }
});

test("a frontier builds the same pending-commitment input as the indexed tree", () => {
  // Every history length up to a few full subtrees, then three batches in a row
  // on each: the second and third start from a state the first produced.
  for (const historyLength of [0, 1, 2, 3, 7, 8, 9, 37]) {
    const history = Array.from({ length: historyLength }, (_, index) => 1_000 + index);
    const tree = Tree.fromPackedLeaves(30, packFields(history));
    const frontier = Frontier.production();
    frontier.appendPacked(packFields(history));
    assert.equal(frontier.root(), tree.root());

    let next = 5_000;
    const batch = (count) => JSON.stringify(Array.from({ length: count }, () => String(next++)));
    for (const [batchSize, count] of [[5, 5], [5, 2], [50, 31]]) {
      const label = `history ${historyLength}, batch ${batchSize}/${count}`;
      const json = batch(count);
      assert.deepEqual(frontier.buildPendingCommitment(batchSize, json), tree.buildPendingCommitment(batchSize, json), label);
      const boundJson = batch(count);
      assert.deepEqual(
        frontier.buildBoundPendingCommitment(batchSize, boundJson),
        tree.buildBoundPendingCommitment(batchSize, boundJson),
        label,
      );
      assert.equal(frontier.root(), tree.root(), label);
      assert.equal(frontier.leafCount, tree.leafCount, label);
    }
  }
});

test("a frontier cannot see a note that is already in the tree", () => {
  const tree = new Tree(30, JSON.stringify(["5"]));
  const frontier = Frontier.production();
  frontier.append(JSON.stringify(["5"]));
  assert.throws(() => tree.buildPendingCommitment(2, JSON.stringify(["5"])), /leaf already exists/);
  assert.throws(() => tree.buildBoundPendingCommitment(2, JSON.stringify(["5"])), invalidArg(/leaf already exists/));
  assert.equal(frontier.buildPendingCommitment(2, JSON.stringify(["5"])).paddedNoteIds[0], "5");
});

test("batches that fail leave both tree forms unchanged", () => {
  // Depth 2 holds four leaves.
  const tree = new Tree(2, JSON.stringify(["5"]));
  const frontier = new Frontier(2, 1);
  frontier.append(JSON.stringify(["5"]));
  for (const notes of [tree, frontier]) {
    const root = notes.root();
    const snapshot = notes === frontier ? frontier.snapshot() : null;
    for (const [build, error] of [
      [() => notes.buildBoundPendingCommitment(4, "[]"), invalidArg(/must not be empty/)],
      [() => notes.buildBoundPendingCommitment(2, JSON.stringify(["6", "7", "8"])), invalidArg(/exceeds batch size/)],
      // The count is refused before any id is parsed.
      [() => notes.buildBoundPendingCommitment(2, JSON.stringify(["x", "7", "8"])), invalidArg(/count 3 exceeds batch size 2/)],
      [() => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", "0"])), invalidArg(/zero is padding/)],
      [() => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", "6"])), invalidArg(/repeats within the batch/)],
      [() => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", modulus])), invalidArg(/modulus/)],
      [() => notes.buildBoundPendingCommitmentPacked(4, packFields([6n, BLS12_381_MODULUS])), invalidArg(/not canonical/)],
      [() => notes.buildBoundPendingCommitmentPacked(4, Buffer.alloc(40)), invalidArg(/multiple of 32/)],
      [() => notes.buildBoundPendingCommitmentPacked(2, packFields([6n, 7n, 8n])), invalidArg(/exceeds batch size/)],
      // A full tree is not the caller's mistake.
      [() => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", "7", "8", "9"])), full],
      [() => notes.buildPendingCommitment(4, JSON.stringify(["6", "7", "8", "9"])), /tree is full/],
      [() => notes.buildPendingCommitmentPacked(4, packFields([6n, 7n, 8n, 9n])), /tree is full/],
      [() => notes.buildPendingCommitment(4, JSON.stringify(["7", "7"])), /leaf already exists/],
      [() => notes.buildPendingCommitmentPacked(4, packFields([7n, 7n])), /leaf already exists/],
      [() => notes.buildPendingCommitment(4, "[]"), invalidArg(/must not be empty/)],
    ]) {
      assert.throws(build, error);
      assert.equal(notes.root(), root);
      assert.equal(notes.leafCount, 1);
      if (snapshot) assert.deepEqual(frontier.snapshot(), snapshot);
    }
  }
  assert.throws(() => frontier.append(JSON.stringify(["6", "7", "8", "9"])), /tree is full/);
  assert.equal(frontier.leafCount, 1);

  const result = frontier.buildPendingCommitment(4, JSON.stringify(["6", "7"]));
  assert.equal(JSON.parse(result.circuitInputJson).currentNoteIndex, "1");
  assert.equal(frontier.leafCount, 3);
  assert.equal(frontier.root(), result.newNotesRoot);
});

test("a snapshot taken before a batch undoes it", () => {
  const frontier = Frontier.production();
  frontier.append(JSON.stringify(["1", "2", "3"]));
  const before = frontier.snapshot();
  assert.ok(Buffer.isBuffer(before));
  assert.ok(before.length <= 1_015);
  const root = frontier.root();

  frontier.buildBoundPendingCommitment(5, JSON.stringify(["4", "5"]));
  assert.equal(frontier.leafCount, 5);

  const undone = Frontier.fromSnapshot(before);
  assert.equal(undone.root(), root);
  assert.equal(undone.leafCount, 3);
  assert.equal(undone.depth, 30);
  assert.deepEqual(undone.snapshot(), before);
});

test("decimal field elements are canonical and below the modulus, never reduced", () => {
  const refused = [
    ["the modulus", modulus, /greater than or equal to the field modulus/],
    ["the modulus plus one", String(BLS12_381_MODULUS + 1n), /greater than or equal to the field modulus/],
    ["2^256", String(2n ** 256n), /greater than or equal to the field modulus/],
    ["a leading zero", "01", /non-canonical/],
    ["leading zeros past the modulus' length", "0".repeat(80) + "1", /greater than or equal to the field modulus/],
    ["a decimal with 78 digits", "1".repeat(78), /greater than or equal to the field modulus/],
    ["a decimal of 100,000 digits", "9".repeat(100_000), /greater than or equal to the field modulus/],
    ["a sign", "+1", /invalid unsigned decimal/],
    ["a negative", "-1", /invalid unsigned decimal/],
    ["a space", " 1", /invalid unsigned decimal/],
    ["a fraction", "1.5", /invalid unsigned decimal/],
    ["hex", "0x1", /invalid unsigned decimal/],
    ["an empty string", "", /invalid unsigned decimal/],
  ];
  for (const [name, value, pattern] of refused) {
    const array = JSON.stringify([value]);
    const error = (thrown) => thrown.code === "InvalidArg" && pattern.test(thrown.message);
    // A batch's JSON has a byte budget that a very long decimal exceeds first.
    const inBatch = (thrown) => error(thrown) || (thrown.code === "InvalidArg" && /batch byte budget/.test(thrown.message));
    assert.throws(() => new Tree(4, array), error, `constructor, ${name}`);
    assert.throws(() => new Frontier(4, 2).append(array), error, `append, ${name}`);
    assert.throws(() => new Tree(4, "[]").buildPendingCommitment(2, array), inBatch, `pending commitment, ${name}`);
    assert.throws(() => new Frontier(4, 2).buildPendingCommitment(2, array), inBatch, `pending commitment, ${name}`);
    assert.throws(() => new Tree(4, "[]").buildBoundPendingCommitment(2, array), inBatch, `bound commitment, ${name}`);
    assert.throws(() => new Frontier(4, 2).buildBoundPendingCommitment(2, array), inBatch, `bound commitment, ${name}`);
    assert.throws(() => binding.bls12381BindCalldata(array), error, `calldata, ${name}`);
  }
  // A JSON number or a non-array is the wrong shape, not a decimal.
  for (const json of ["[1]", '{"0":"1"}', '"1"', "[null]", "not json"]) {
    assert.throws(() => new Tree(4, json), invalidArg(/JSON array of decimal strings/), json);
    assert.throws(() => binding.bls12381BindCalldata(json), invalidArg(/JSON array of decimal strings/), json);
  }
  // The largest element is accepted and stays itself.
  const largest = String(BLS12_381_MODULUS - 1n);
  const tree = new Tree(4, JSON.stringify([largest]));
  assert.equal(tree.leafCount, 1);
  assert.equal(binding.bls12381BindCalldata(JSON.stringify([largest])).y, largest);
  // The error names the position of the element and never echoes it.
  assert.throws(
    () => new Tree(4, JSON.stringify(["1", "2", "9".repeat(90)])),
    (error) => /leaves field element 2/.test(error.message) && !error.message.includes("9999"),
  );
});

test("packed field elements are 32-byte canonical values below the modulus", () => {
  const encoded = (value) => packFields([value]);
  const notCanonical = invalidArg(/packed element 0 is not canonical/);
  for (const bad of [BLS12_381_MODULUS, BLS12_381_MODULUS + 1n, 2n ** 256n - 1n]) {
    const leaves = encoded(bad);
    assert.throws(() => Tree.fromPackedLeaves(4, leaves), notCanonical, String(bad));
    assert.throws(() => new Frontier(4, 2).appendPacked(leaves), notCanonical, String(bad));
    assert.throws(() => new Tree(4, "[]").buildPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
    assert.throws(() => new Frontier(4, 2).buildPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
    assert.throws(() => new Tree(4, "[]").buildBoundPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
    assert.throws(() => new Frontier(4, 2).buildBoundPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
    assert.throws(() => binding.bls12381BindCalldataPacked(leaves), notCanonical, String(bad));
  }
  // The element after a good one is reported by its position.
  assert.throws(
    () => Tree.fromPackedLeaves(4, Buffer.concat([encoded(1n), encoded(BLS12_381_MODULUS)])),
    invalidArg(/packed element 1 is not canonical/),
  );
  assert.equal(Tree.fromPackedLeaves(4, encoded(BLS12_381_MODULUS - 1n)).leafCount, 1);

  const multipleOf32 = invalidArg(/not a multiple of 32/);
  for (const length of [1, 31, 33, 63, 65]) {
    const bytes = Buffer.alloc(length);
    assert.throws(() => Tree.fromPackedLeaves(4, bytes), multipleOf32, `${length} bytes`);
    assert.throws(() => new Frontier(4, 2).appendPacked(bytes), multipleOf32, `${length} bytes`);
    assert.throws(() => new Tree(4, "[]").buildPendingCommitmentPacked(4, bytes), multipleOf32, `${length} bytes`);
    assert.throws(() => new Frontier(4, 2).buildBoundPendingCommitmentPacked(4, bytes), multipleOf32, `${length} bytes`);
    assert.throws(() => binding.bls12381BindCalldataPacked(bytes), multipleOf32, `${length} bytes`);
  }
  assert.throws(() => binding.bls12381BindCalldataPacked(Buffer.alloc(0)), invalidArg(/at least one word/));
  assert.equal(Tree.fromPackedLeaves(4, Buffer.alloc(0)).leafCount, 0);
  // More ids than the batch holds is refused before any is decoded.
  assert.throws(
    () => new Tree(4, "[]").buildPendingCommitmentPacked(1, Buffer.alloc(64)),
    invalidArg(/pending note ids exceed batch size/),
  );
});

test("batch sizes must be integers in range, not coerced to one", () => {
  const tree = new Tree(30, "[]");
  const frontier = Frontier.production();
  for (const notes of [tree, frontier]) {
    const root = notes.root();
    for (const batchSize of [2 ** 32 + 4, 4.9, -1, -0, Number.NaN, Number.POSITIVE_INFINITY, 4097, 0]) {
      for (const build of [
        () => notes.buildBoundPendingCommitment(batchSize, '["1"]'),
        () => notes.buildBoundPendingCommitmentPacked(batchSize, packFields([1n])),
        () => notes.buildPendingCommitment(batchSize, '["1"]'),
        () => notes.buildPendingCommitmentPacked(batchSize, packFields([1n])),
      ]) {
        assert.throws(build, invalidArg(/batchSize must be an integer between 1 and 4096/), String(batchSize));
        assert.equal(notes.root(), root);
        assert.equal(notes.leafCount, 0);
      }
    }
    assert.equal(notes.buildBoundPendingCommitment(4096, '["1"]').newNoteIndex, 1);
  }
});

test("frontier snapshots and geometries of the wrong kind are refused", () => {
  const snapshot = Frontier.production().snapshot();
  assert.throws(() => Frontier.fromSnapshot(Buffer.alloc(3)), /snapshot/);
  assert.throws(() => Frontier.fromSnapshot(Buffer.concat([snapshot, Buffer.alloc(1)])), /snapshot/);
  const badMagic = Buffer.from(snapshot);
  badMagic[0] ^= 0xff;
  assert.throws(() => Frontier.fromSnapshot(badMagic), /snapshot/);
  assert.throws(() => new Frontier(30, 0), /shard height/);
  assert.throws(() => new Frontier(30, 30), /shard height/);
  assert.throws(() => new Frontier(32, 14), /at most 31/);

  // A snapshot records the field it was taken over, and each export refuses the other's.
  const bn254 = binding.NotesFrontier.production();
  bn254.append(JSON.stringify(["1", "2", "3"]));
  const bls12381 = Frontier.production();
  bls12381.append(JSON.stringify(["1", "2", "3"]));
  assert.notDeepEqual(bn254.snapshot(), bls12381.snapshot());
  assert.throws(() => Frontier.fromSnapshot(bn254.snapshot()), /not a BLS12-381 snapshot/);
  assert.throws(() => Frontier.fromSnapshot(binding.NotesFrontier.production().snapshot()), /not a BLS12-381 snapshot/);
  assert.throws(() => binding.NotesFrontier.fromSnapshot(bls12381.snapshot()), /not a BN254 snapshot/);
  assert.equal(Frontier.fromSnapshot(bls12381.snapshot()).root(), bls12381.root());
  assert.notEqual(bn254.root(), bls12381.root());
});

test("the two fields accept their own ranges", () => {
  // The BN254 modulus is a BLS12-381 field element and the BN254 export refuses
  // it; the BLS12-381 modulus is refused by both.
  const bn254Modulus = String(BN254_MODULUS);
  assert.equal(new Tree(4, JSON.stringify([bn254Modulus])).leafCount, 1);
  assert.throws(() => new binding.IndexedMerkleTree(4, JSON.stringify([bn254Modulus])), /modulus/);
  assert.equal(binding.bls12381BindCalldata(JSON.stringify([bn254Modulus])).y, bn254Modulus);
  assert.throws(() => binding.bindCalldata(JSON.stringify([bn254Modulus])), /modulus/);
  assert.throws(() => new binding.IndexedMerkleTree(4, JSON.stringify([modulus])), /modulus/);
  assert.equal(
    new binding.IndexedMerkleTree(4, JSON.stringify(["1", "2"])).root() === new Tree(4, JSON.stringify(["1", "2"])).root(),
    false,
  );
});

test("a tree that cannot hold its leaves is refused", () => {
  assert.throws(() => new Tree(64, "[]"), /initialize native Merkle tree: tree: depth 64 does not fit/);
  assert.throws(() => new Tree(2, JSON.stringify(["1", "2", "3", "4", "5"])), /tree is full/);
  assert.throws(() => Tree.fromPackedLeaves(2, packFields([1, 2, 3, 4, 5])), /tree is full/);
  assert.throws(() => new Tree(4, JSON.stringify(["1", "1"])), /leaf already exists/);
});

test("tree depths and shard heights are integers in range, not coerced to one", () => {
  const refused = [
    [2 ** 32 + 2, "4294967298"],
    [4.9, "4.9"],
    [-1, "-1"],
    [Number.NaN, "NaN"],
    [Number.POSITIVE_INFINITY, "Infinity"],
    [Number.NEGATIVE_INFINITY, "-Infinity"],
    [1e300, "1e300"],
  ];
  for (const [value, shown] of refused) {
    const error = (name) => invalidArg(new RegExp(`^${name} must be an integer between 0 and 4294967295; received ${shown}$`));
    assert.throws(() => new Tree(value, "[]"), error("depth"), shown);
    assert.throws(() => Tree.fromPackedLeaves(value, Buffer.alloc(0)), error("depth"), shown);
    assert.throws(() => new Frontier(value, 1), error("depth"), shown);
    assert.throws(() => new Frontier(4, value), error("shardHeight"), shown);
  }
  // The arguments are checked before the leaves are read.
  assert.throws(() => new Tree(4.9, "not json"), invalidArg(/^depth must be an integer/));
  assert.throws(() => Tree.fromPackedLeaves(4.9, Buffer.alloc(7)), invalidArg(/^depth must be an integer/));

  // The values that were converted to a depth of 4 and a shard height of 1.
  for (const build of [() => new Frontier(4.9, 1.9), () => new Frontier(2 ** 32 + 4, 1), () => new Frontier(4, 2 ** 32 + 1)]) {
    assert.throws(build, invalidArg(/must be an integer between 0 and 4294967295/));
  }
  // A tree of depth 2 + 2^32 would hold 4 leaves, so that is the depth it must not become.
  assert.throws(() => new Tree(2 ** 32 + 2, JSON.stringify(["1", "2", "3", "4"])), invalidArg(/^depth must be an integer/));

  // Whole numbers in range are accepted, -0 as 0.
  assert.equal(new Tree(-0, JSON.stringify(["1"])).leafCount, 1);
  assert.equal(Tree.fromPackedLeaves(4, packFields([1n])).leafCount, 1);
  assert.equal(new Frontier(4, 1).depth, 4);
  assert.throws(() => new Frontier(2 ** 32 - 1, 1), invalidArg(/frontier depth must be at most 31; received 4294967295/));
  assert.throws(() => new Tree(2 ** 32 - 1, "[]"), /does not fit/);

  // The BN254 classes keep the Node-API conversion to an unsigned 32-bit integer.
  assert.equal(new binding.NotesFrontier(4.9, 1.9).depth, 4);
  assert.equal(new binding.NotesFrontier(2 ** 32 + 4, 1).depth, 4);
  assert.equal(new binding.IndexedMerkleTree(2 ** 32 + 2, JSON.stringify(["1", "2", "3", "4"])).leafCount, 4);
  assert.throws(() => new binding.IndexedMerkleTree(2 ** 32 + 2, JSON.stringify(["1", "2", "3", "4", "5"])), full);
});

test("a constructor's leaves are counted against the tree's capacity as they are read", () => {
  // Depth 2 holds four leaves.
  const tooMany = (error) => error.code === "GenericFailure" && /depth-2 tree is full/.test(error.message);
  assert.equal(new Tree(2, JSON.stringify(["1", "2", "3", "4"])).leafCount, 4);
  assert.equal(new Tree(0, JSON.stringify(["1"])).leafCount, 1);
  assert.throws(() => new Tree(0, JSON.stringify(["1", "2"])), /depth-0 tree is full/);
  assert.throws(() => new Tree(2, JSON.stringify(["1", "2", "3", "4", "5"])), tooMany);
  assert.throws(() => new Tree(2, JSON.stringify(Array.from({ length: 100_000 }, (_, index) => String(index)))), tooMany);
  // The count is refused before any leaf is parsed, so a bad first leaf is not reported.
  assert.throws(() => new Tree(2, JSON.stringify(["x", "1", "2", "3", "4"])), tooMany);
  // An element that is not a string is a malformed array wherever it stands.
  assert.throws(() => new Tree(2, JSON.stringify(["1", "2", "3", "4", "5", 6])), invalidArg(/JSON array of decimal strings/));
  assert.throws(() => new Tree(2, '["1", "2"] []'), invalidArg(/JSON array of decimal strings/));
  // A depth no tree has is refused before the leaves are read.
  assert.throws(() => new Tree(64, '["x"]'), /depth 64 does not fit/);
});

test("append takes at most 1,048,576 leaves per call, counted before they are parsed", () => {
  const limit = 1_048_576;
  const frontier = Frontier.production();
  frontier.append(JSON.stringify(["1", "2"]));
  const before = frontier.snapshot();
  const tooMany = invalidArg(/^append accepts at most 1048576 leaves per call$/);
  const ones = (count) => Array.from({ length: count }, () => "1");

  assert.throws(() => frontier.append(JSON.stringify(ones(limit + 1))), tooMany);
  // The count is refused before any leaf is parsed, so a bad first leaf is not reported.
  assert.throws(() => frontier.append(JSON.stringify(["x", ...ones(limit)])), tooMany);
  assert.throws(() => frontier.appendPacked(Buffer.alloc((limit + 1) * 32)), tooMany);
  // An element that is not a string is a malformed array wherever it stands.
  assert.throws(() => frontier.append(JSON.stringify([...ones(limit + 1), 1])), invalidArg(/JSON array of decimal strings/));
  assert.deepEqual(frontier.snapshot(), before);
  assert.equal(frontier.leafCount, 2);
});

test("a pending-ids JSON over the byte budget of its batch is refused before it is parsed", () => {
  // The budget is 82 bytes for each id the batch holds, and 2.
  for (const batchSize of [1, 4]) {
    const budget = 82 * batchSize + 2;
    const pad = (ids) => ids + " ".repeat(budget - ids.length);
    const refused = invalidArg(new RegExp(`^pending note ids JSON exceeds the batch byte budget of ${budget} bytes$`));
    for (const create of [() => new Tree(30, "[]"), () => Frontier.production()]) {
      for (const method of ["buildPendingCommitment", "buildBoundPendingCommitment"]) {
        const label = `${method}, batch ${batchSize}`;
        assert.equal(create()[method](batchSize, pad('["1"]')).newNotesRoot.length > 0, true, label);
        assert.throws(() => create()[method](batchSize, `${pad('["1"]')} `), refused, label);
        // The budget is checked first: this is also not a canonical decimal.
        assert.throws(() => create()[method](batchSize, `${pad('["x"]')} `), refused, label);
      }
    }
  }
});

/** A frontier snapshot of `Class` with the given geometry and leaf count and arbitrary canonical nodes. */
function frontierSnapshot(Class, { depth, shardHeight = 14, leafCount = 0n }) {
  const bytes = [Buffer.from(Class.production().snapshot().subarray(0, 24))];
  bytes[0][9] = depth;
  bytes[0][10] = shardHeight;
  bytes[0].writeBigUInt64BE(BigInt(leafCount), 12);
  bytes[0].writeUInt32BE(depth + 1, 20);
  for (let level = 0; level <= depth; level++) {
    const present = (BigInt(leafCount) >> BigInt(level)) & 1n;
    bytes.push(present ? Buffer.concat([Buffer.from([1]), packFields([level + 1])]) : Buffer.from([0]));
  }
  return Buffer.concat(bytes);
}

test("a restored snapshot is refused beyond depth 31, which a u32 leafCount holds in full", () => {
  for (const [Class, name] of [[Frontier, "BLS12-381"], [binding.NotesFrontier, "BN254"]]) {
    assert.deepEqual(frontierSnapshot(Class, { depth: 30 }), Class.production().snapshot(), name);
    assert.equal(Class.fromSnapshot(frontierSnapshot(Class, { depth: 31 })).depth, 31, name);
    for (const depth of [32, 33, 63]) {
      for (const leafCount of [0n, 2n ** 32n]) {
        assert.throws(
          () => Class.fromSnapshot(frontierSnapshot(Class, { depth, leafCount })),
          invalidArg(new RegExp(`^frontier depth must be at most 31; received ${depth}$`)),
          `${name}, depth ${depth}, ${leafCount} leaves`,
        );
      }
    }
  }
});

test("leafCount is a u32: it reports counts past 65,535 and up to 2^31", () => {
  for (const [Class, name] of [[Frontier, "BLS12-381"], [binding.NotesFrontier, "BN254"]]) {
    for (const leafCount of [65_535n, 65_536n, 65_537n, 2n ** 31n - 1n, 2n ** 31n]) {
      const frontier = Class.fromSnapshot(frontierSnapshot(Class, { depth: 31, leafCount }));
      assert.equal(frontier.leafCount, Number(leafCount), `${name}, ${leafCount} leaves`);
    }
  }
  const leaves = Array.from({ length: 65_537 }, (_, index) => index + 1);
  assert.equal(Tree.fromPackedLeaves(17, packFields(leaves)).leafCount, 65_537);
});
