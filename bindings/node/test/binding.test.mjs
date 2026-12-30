import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, open, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createRequire } from "node:module";

import { BN254_MODULUS, digest, multiplierGraph, packFields } from "./support/fixtures.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const binding = require("../index.js");
const zkeyPath = resolve(here, "../../../crates/prover/testdata/multiplier.zkey");
const zkeySha256 = "320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f";

test("exports only the resident prover name", () => {
  assert.equal(typeof binding.ResidentProver, "function");
  assert.equal(binding["Circuit" + "Prover"], undefined);
});

test("exports both forms of the notes tree", () => {
  assert.equal(typeof binding.IndexedMerkleTree, "function");
  assert.equal(typeof binding.NotesFrontier, "function");
});

test("proves an authenticated generic circuit with one worker", async () => {
  const directory = await mkdtemp(join(tmpdir(), "curvy-node-test-"));
  const graph = multiplierGraph();
  const graphPath = join(directory, "multiplier.graph.bin");
  await writeFile(graphPath, graph);

  const prover = new binding.ResidentProver({
    zkeyPath,
    zkeySha256,
    witnessGraphPath: graphPath,
    witnessGraphSha256: digest(graph),
    threads: 1,
  });

  assert.equal(binding.rsCoreVersion(), "0.1.5");
  assert.equal(prover.mode, "resident");
  assert.equal(prover.profile, "HAWK");
  assert.equal(prover.threads, 1);
  assert.equal(prover.numConstraints, 1);
  assert.equal(prover.numPublic, 1);
  assert.match(prover.r1csSha256, /^[0-9a-f]{64}$/);

  const result = await prover.prove(JSON.stringify({ a: "3", b: "11" }));
  assert.deepEqual(JSON.parse(result.publicSignalsJson), ["33"]);

  await assert.rejects(
    binding.ResidentProver.create({
      zkeyPath,
      zkeySha256,
      witnessGraphPath: graphPath,
      witnessGraphSha256: digest(graph),
      threads: 0,
    }),
    /between 1 and 64/,
  );
  assert.equal(JSON.parse(result.proofJson).protocol, "groth16");
  assert.ok(result.witnessCalculationMs >= 0);
  assert.ok(result.proofGenerationMs >= 0);
});

test("initializes an authenticated prover through the async factory", async () => {
  const directory = await mkdtemp(join(tmpdir(), "curvy-node-test-"));
  const graph = multiplierGraph();
  const graphPath = join(directory, "multiplier.graph.bin");
  await writeFile(graphPath, graph);

  const initialization = binding.ResidentProver.create({
    zkeyPath,
    zkeySha256,
    witnessGraphPath: graphPath,
    witnessGraphSha256: digest(graph),
    threads: 1,
  });
  assert.ok(initialization instanceof Promise);

  const prover = await initialization;
  assert.ok(prover instanceof binding.ResidentProver);
  assert.equal(prover.numConstraints, 1);
  const result = await prover.prove(JSON.stringify({ a: "3", b: "11" }));
  assert.deepEqual(JSON.parse(result.publicSignalsJson), ["33"]);
});

test("defaults to one worker and rejects unsafe thread counts", async () => {
  const directory = await mkdtemp(join(tmpdir(), "curvy-node-test-"));
  const graph = multiplierGraph();
  const graphPath = join(directory, "multiplier.graph.bin");
  await writeFile(graphPath, graph);
  const options = {
    zkeyPath,
    zkeySha256,
    witnessGraphPath: graphPath,
    witnessGraphSha256: digest(graph),
  };

  assert.equal(new binding.ResidentProver(options).threads, 1);
  assert.throws(() => new binding.ResidentProver({ ...options, threads: 0 }), /between 1 and 64/);
  assert.throws(() => new binding.ResidentProver({ ...options, threads: 65 }), /between 1 and 64/);
});

test("threads and maxPendingProofs are integers from 1 to 64, not coerced to one", () => {
  // The refusal comes before the artifacts are read.
  const options = { zkeyPath, zkeySha256, witnessGraphSha256: zkeySha256 };
  for (const Prover of [binding.ResidentProver, binding.Bls12381ResidentProver]) {
    for (const name of ["threads", "maxPendingProofs"]) {
      for (const value of [1.5, -1, 0, 65, 2 ** 32 + 1, Number.NaN]) {
        assert.throws(
          () => new Prover({ ...options, [name]: value }),
          invalidArg(new RegExp(`^${name} must be an integer between 1 and 64; received `)),
          `${Prover.name} ${name} ${value}`,
        );
      }
    }
  }
});

test("constructs pending-commitment input with the native indexed tree", () => {
  const tree = new binding.IndexedMerkleTree(4, JSON.stringify([]));
  const previousRoot = tree.root();
  const result = tree.buildPendingCommitment(2, JSON.stringify(["1"]));
  const input = JSON.parse(result.circuitInputJson);

  assert.equal(tree.leafCount, 1);
  assert.notEqual(result.newNotesRoot, previousRoot);
  assert.equal(tree.root(), result.newNotesRoot);
  assert.deepEqual(result.paddedNoteIds, ["1", "0"]);
  assert.deepEqual(input.pendingNoteIds, ["1", "0"]);
  assert.equal(input.siblings.length, 2);
  assert.equal(input.siblings[0].length, 4);
});

test("accepts canonical packed tree fields without decimal JSON arrays", () => {
  const tree = binding.IndexedMerkleTree.fromPackedLeaves(4, packFields([]));
  const previousRoot = tree.rootPacked();
  const result = tree.buildPendingCommitmentPacked(2, packFields([1n]));

  assert.ok(Buffer.isBuffer(previousRoot));
  assert.equal(previousRoot.length, 32);
  assert.equal(tree.rootPacked().length, 32);
  assert.notDeepEqual(tree.rootPacked(), previousRoot);
  assert.deepEqual(result.paddedNoteIds, ["1", "0"]);
  assert.throws(
    () => binding.IndexedMerkleTree.fromPackedLeaves(4, Buffer.alloc(31)),
    /multiple of 32/,
  );
  assert.throws(
    () => binding.IndexedMerkleTree.fromPackedLeaves(
      4,
      Buffer.from("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001", "hex"),
    ),
    /not canonical/,
  );
});

test("a frontier builds the same pending-commitment input as the indexed tree", () => {
  // Every history length up to a few full subtrees, then three batches in a
  // row on each: the second and third start from a state the first produced.
  for (const historyLength of [0, 1, 2, 3, 7, 8, 9, 37]) {
    const history = Array.from({ length: historyLength }, (_, index) => BigInt(1_000 + index));
    const tree = binding.IndexedMerkleTree.fromPackedLeaves(30, packFields(history));
    const frontier = binding.NotesFrontier.production();
    frontier.appendPacked(packFields(history));
    assert.equal(frontier.root(), tree.root());
    assert.equal(frontier.leafCount, tree.leafCount);

    let next = 5_000n;
    for (const [batchSize, count] of [[5, 5], [5, 2], [50, 31]]) {
      const noteIds = Array.from({ length: count }, () => next++);
      const json = JSON.stringify(noteIds.map(String));
      const expected = tree.buildPendingCommitment(batchSize, json);
      const actual = frontier.buildPendingCommitment(batchSize, json);

      assert.deepEqual(actual, expected, `history ${historyLength}, batch ${batchSize}/${count}`);
      assert.equal(frontier.root(), tree.root());
      assert.equal(frontier.leafCount, tree.leafCount);
    }
  }
});

test("the packed frontier calls agree with the JSON ones", () => {
  const viaJson = new binding.NotesFrontier(8, 3);
  const viaPacked = new binding.NotesFrontier(8, 3);
  viaJson.append(JSON.stringify(["11", "12", "13"]));
  viaPacked.appendPacked(packFields([11n, 12n, 13n]));
  assert.deepEqual(viaPacked.rootPacked(), viaJson.rootPacked());

  assert.deepEqual(
    viaPacked.buildPendingCommitmentPacked(4, packFields([21n, 22n])),
    viaJson.buildPendingCommitment(4, JSON.stringify(["21", "22"])),
  );
  assert.equal(viaPacked.leafCount, 5);
  assert.throws(() => viaPacked.appendPacked(Buffer.alloc(31)), /multiple of 32/);
});

test("a frontier resumes from its snapshot and from pages of leaves", () => {
  const leaves = Array.from({ length: 23 }, (_, index) => BigInt(100 + index));
  const paged = binding.NotesFrontier.production();
  for (let start = 0; start < leaves.length; start += 10) {
    paged.appendPacked(packFields(leaves.slice(start, start + 10)));
  }
  assert.equal(paged.leafCount, 23);
  assert.equal(paged.root(), binding.IndexedMerkleTree.fromPackedLeaves(30, packFields(leaves)).root());

  const snapshot = paged.snapshot();
  assert.ok(Buffer.isBuffer(snapshot));
  assert.ok(snapshot.length <= 1_015);
  const restored = binding.NotesFrontier.fromSnapshot(snapshot);
  assert.equal(restored.root(), paged.root());
  assert.equal(restored.leafCount, 23);
  assert.deepEqual(restored.snapshot(), snapshot);
  assert.deepEqual(
    restored.buildPendingCommitment(5, JSON.stringify(["900", "901"])),
    paged.buildPendingCommitment(5, JSON.stringify(["900", "901"])),
  );

  assert.equal(
    binding.NotesFrontier.production().root(),
    new binding.IndexedMerkleTree(30, "[]").root(),
  );
  assert.equal(binding.NotesFrontier.production().depth, 30);
  assert.equal(restored.depth, 30);
  assert.equal(new binding.NotesFrontier(8, 3).depth, 8);
});

test("a snapshot taken before a batch undoes it", () => {
  const frontier = binding.NotesFrontier.production();
  frontier.append(JSON.stringify(["1", "2", "3"]));
  const before = frontier.snapshot();
  const root = frontier.root();

  frontier.buildPendingCommitment(5, JSON.stringify(["4", "5"]));
  assert.equal(frontier.leafCount, 5);

  const undone = binding.NotesFrontier.fromSnapshot(before);
  assert.equal(undone.root(), root);
  assert.equal(undone.leafCount, 3);
});

test("frontier batches that fail leave it unchanged", () => {
  // Depth 2 holds four leaves.
  const frontier = new binding.NotesFrontier(2, 1);
  frontier.append(JSON.stringify(["5"]));
  const before = frontier.root();
  const snapshot = frontier.snapshot();
  for (const [build, error] of [
    [() => frontier.buildPendingCommitment(4, JSON.stringify(["7", "7"])), /leaf already exists/],
    [() => frontier.buildPendingCommitment(4, JSON.stringify(["6", "7", "8", "9"])), /tree is full/],
    [() => frontier.buildPendingCommitmentPacked(4, packFields([7n, 7n])), /leaf already exists/],
    [() => frontier.buildPendingCommitmentPacked(4, packFields([6n, 7n, 8n, 9n])), /tree is full/],
    [() => frontier.buildPendingCommitment(0, '["1"]'), /batchSize must be an integer between/],
    [() => frontier.buildPendingCommitment(4097, '["1"]'), /batchSize must be an integer between/],
    [() => frontier.buildPendingCommitment(4, "[]"), /must not be empty/],
    [() => frontier.append(JSON.stringify(["6", "7", "8", "9"])), /tree is full/],
  ]) {
    assert.throws(build, error);
    assert.equal(frontier.root(), before);
    assert.equal(frontier.leafCount, 1);
    assert.deepEqual(frontier.snapshot(), snapshot);
  }
  const result = frontier.buildPendingCommitment(4, JSON.stringify(["6", "7"]));
  const input = JSON.parse(result.circuitInputJson);
  assert.equal(input.currentNotesRoot, before);
  assert.equal(input.currentNoteIndex, "1");
  assert.equal(frontier.leafCount, 3);
  assert.equal(frontier.root(), result.newNotesRoot);
});

test("a frontier cannot see a note that is already in the tree", () => {
  // The indexed tree keeps every leaf and refuses a repeat. A frontier has
  // forgotten them, so this check is the contract's, not the frontier's.
  const tree = new binding.IndexedMerkleTree(30, JSON.stringify(["5"]));
  const frontier = binding.NotesFrontier.production();
  frontier.append(JSON.stringify(["5"]));

  assert.throws(() => tree.buildPendingCommitment(2, JSON.stringify(["5"])), /leaf already exists/);
  assert.equal(frontier.buildPendingCommitment(2, JSON.stringify(["5"])).paddedNoteIds[0], "5");
});

// Real proofs of the calldata-bound circuits: each vector records the words a proof
// was made for and the [commitment, y, x] it verified with.
const calldataVectors = JSON.parse(
  await readFile(resolve(here, "../../../crates/core/testdata/calldata_binding_vectors.json"), "utf8"),
);

const fieldModulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const invalidArg = (pattern) => (error) => error.code === "InvalidArg" && pattern.test(error.message);
const modulus = String(BN254_MODULUS);

test("binds calldata like the bound circuits, from JSON and packed words", () => {
  // The proofs' vectors, then 1, 15 and 30 words from an independent implementation.
  for (const vector of [...calldataVectors.spend, ...calldataVectors.binding]) {
    const name = vector.circuit ?? vector.name;
    const fromJson = binding.bindCalldata(JSON.stringify(vector.words));
    // The proof's public signals, in their order.
    assert.deepEqual(Object.entries(fromJson), [
      ["commitment", vector.commitment],
      ["y", vector.y],
      ["x", vector.x],
    ], name);
    assert.deepEqual(binding.bindCalldataPacked(packFields(vector.words.map(BigInt))), fromJson, name);
  }
  assert.throws(() => binding.bindCalldata("[]"), invalidArg(/at least one word/));
  assert.throws(() => binding.bindCalldataPacked(Buffer.alloc(0)), invalidArg(/at least one word/));
  // The modulus is one value to the proof and another to the contract: refused,
  // as an invalid argument, from JSON and packed alike.
  assert.throws(() => binding.bindCalldata(JSON.stringify([String(fieldModulus)])), invalidArg(/modulus/));
  assert.throws(() => binding.bindCalldataPacked(packFields([fieldModulus])), invalidArg(/not canonical/));
  assert.throws(() => binding.bindCalldata('["01"]'), invalidArg(/non-canonical/));
  assert.throws(() => binding.bindCalldataPacked(Buffer.alloc(33)), invalidArg(/multiple of 32/));
});

test("bindCalldata takes 8,192 words, and names its byte budget when JSON exceeds it", () => {
  const words = Array.from({ length: 8192 }, (_, index) => String(fieldModulus - 1n - BigInt(index)));
  const compact = binding.bindCalldata(JSON.stringify(words));
  assert.deepEqual(binding.bindCalldataPacked(packFields(words.map(BigInt))), compact);
  // The same words pretty-printed: legal JSON, but past the byte budget.
  assert.throws(() => binding.bindCalldata(JSON.stringify(words, null, 2)), invalidArg(/byte budget/));
  assert.throws(() => binding.bindCalldata(JSON.stringify([...words, "1"])), invalidArg(/at most 8192 words/));
  assert.throws(() => binding.bindCalldataPacked(packFields([...words, "1"].map(BigInt))), invalidArg(/at most 8192 words/));
  // Short words fit far more than 8,192 in the byte budget; the count is refused
  // before any word is parsed, so a bad first word is never reported.
  const short = ["x", ...Array.from({ length: 100_000 }, () => "1")];
  assert.throws(() => binding.bindCalldata(JSON.stringify(short)), invalidArg(/at most 8192 words; got 100001/));
});

test("builds the bound pending-notes commitment the circuit proved, from either tree form", () => {
  const { batchSize, treeDepth, commits } = calldataVectors.pendingNotesCommitment;
  const frontier = binding.NotesFrontier.production();
  const tree = new binding.IndexedMerkleTree(treeDepth, "[]");
  const packedTree = new binding.IndexedMerkleTree(treeDepth, "[]");

  for (const commit of commits) {
    const json = JSON.stringify(commit.noteIds);
    const fromFrontier = frontier.buildBoundPendingCommitment(batchSize, json);
    const fromTree = tree.buildBoundPendingCommitment(batchSize, json);
    const fromPacked = packedTree.buildBoundPendingCommitmentPacked(batchSize, packFields(commit.noteIds.map(BigInt)));
    assert.deepEqual(fromTree, fromFrontier);
    assert.deepEqual(fromPacked, fromFrontier);

    assert.deepEqual(fromFrontier.noteIds, commit.noteIds);
    assert.equal(fromFrontier.newNotesRoot, commit.newNotesRoot);
    assert.equal(String(fromFrontier.newNoteIndex), commit.newNoteIndex);
    assert.equal(fromFrontier.commitment, commit.commitment);
    assert.equal(fromFrontier.x, commit.x);
    assert.equal(fromFrontier.y, commit.y);

    const input = JSON.parse(fromFrontier.circuitInputJson);
    assert.deepEqual(Object.keys(input).sort(), ["currentNoteIndex", "currentNotesRoot", "frontier", "pendingNoteIds", "x"]);
    assert.equal(input.pendingNoteIds.length, batchSize);
    assert.equal(input.frontier.length, treeDepth);
    assert.equal(input.x, commit.x);
    assert.equal(frontier.root(), commit.newNotesRoot);
  }
});

test("the next leaf's frontier is what the bound input carries", () => {
  for (const historyLength of [0, 1, 2, 3, 7, 8, 9, 37]) {
    const history = Array.from({ length: historyLength }, (_, index) => BigInt(1_000 + index));
    const tree = binding.IndexedMerkleTree.fromPackedLeaves(30, packFields(history));
    const frontier = binding.NotesFrontier.production();
    frontier.appendPacked(packFields(history));

    const expected = tree.nextLeafFrontier();
    assert.equal(expected.length, 30);
    assert.deepEqual(frontier.nextLeafFrontier(), expected);
    // Zero wherever the next leaf's path turns left.
    expected.forEach((node, level) => {
      if (((historyLength >> level) & 1) === 0) assert.equal(node, "0");
    });
    const input = JSON.parse(frontier.buildBoundPendingCommitment(4, JSON.stringify(["9001"])).circuitInputJson);
    assert.deepEqual(input.frontier, expected);
  }
});

test("builds the bound pending-notes commitment from given tree states", () => {
  // Shard boundaries and the production tree's capacity, from an independent
  // implementation; each case starts from a frontier snapshot.
  const { batchSize, treeDepth, cases } = calldataVectors.pendingNotesCommitmentFromState;
  for (const vector of cases) {
    const fromJson = binding.NotesFrontier.fromSnapshot(Buffer.from(vector.snapshot, "hex"));
    const fromPacked = binding.NotesFrontier.fromSnapshot(Buffer.from(vector.snapshot, "hex"));
    assert.equal(fromJson.depth, treeDepth);
    assert.equal(fromJson.root(), vector.currentNotesRoot, vector.name);
    assert.deepEqual(fromJson.nextLeafFrontier(), vector.frontier, vector.name);

    const built = fromJson.buildBoundPendingCommitment(batchSize, JSON.stringify(vector.noteIds));
    assert.deepEqual(
      fromPacked.buildBoundPendingCommitmentPacked(batchSize, packFields(vector.noteIds.map(BigInt))),
      built,
    );
    assert.deepEqual(built.noteIds, vector.noteIds);
    assert.equal(built.newNotesRoot, vector.newNotesRoot, vector.name);
    assert.equal(String(built.newNoteIndex), vector.newNoteIndex, vector.name);
    assert.deepEqual([built.commitment, built.y, built.x], [vector.commitment, vector.y, vector.x], vector.name);
    const input = JSON.parse(built.circuitInputJson);
    assert.equal(input.currentNoteIndex, vector.currentNoteIndex);
    assert.deepEqual(input.frontier, vector.frontier);
  }
});

test("bound batches that fail leave the tree unchanged", () => {
  // Depth 2 holds four leaves.
  const tree = new binding.IndexedMerkleTree(2, JSON.stringify(["5"]));
  const frontier = new binding.NotesFrontier(2, 1);
  frontier.append(JSON.stringify(["5"]));
  const modulus = String(fieldModulus);
  for (const notes of [tree, frontier]) {
    const root = notes.root();
    for (const [build, error] of [
      [() => notes.buildBoundPendingCommitment(4, "[]"), invalidArg(/must not be empty/)],
      [() => notes.buildBoundPendingCommitment(2, JSON.stringify(["6", "7", "8"])), invalidArg(/exceeds batch size/)],
      // The count is refused before any id is parsed.
      [() => notes.buildBoundPendingCommitment(2, JSON.stringify(["x", "7", "8"])), invalidArg(/count 3 exceeds batch size 2/)],
      [() => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", "0"])), invalidArg(/zero is padding/)],
      [() => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", "6"])), invalidArg(/repeats within the batch/)],
      [() => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", modulus])), invalidArg(/modulus/)],
      [() => notes.buildBoundPendingCommitmentPacked(4, packFields([6n, fieldModulus])), invalidArg(/not canonical/)],
      [() => notes.buildBoundPendingCommitmentPacked(4, Buffer.alloc(40)), invalidArg(/multiple of 32/)],
      [() => notes.buildBoundPendingCommitmentPacked(2, packFields([6n, 7n, 8n])), invalidArg(/exceeds batch size/)],
      [() => notes.buildBoundPendingCommitment(0, '["6"]'), invalidArg(/batchSize must be an integer between/)],
      // A full tree is not the caller's mistake.
      [
        () => notes.buildBoundPendingCommitment(4, JSON.stringify(["6", "7", "8", "9"])),
        (error) => error.code === "GenericFailure" && /tree is full/.test(error.message),
      ],
    ]) {
      assert.throws(build, error);
      assert.equal(notes.root(), root);
      assert.equal(notes.leafCount, 1);
    }
  }
  // Only the indexed tree holds its leaves, so only it refuses one again, as an
  // invalid argument like every other refused id.
  assert.throws(() => tree.buildBoundPendingCommitment(4, JSON.stringify(["5"])), invalidArg(/leaf already exists/));
  assert.equal(tree.leafCount, 1);
});

test("batch sizes must be integers in range, not coerced to one", () => {
  const tree = new binding.IndexedMerkleTree(30, "[]");
  const frontier = binding.NotesFrontier.production();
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

test("rejects malformed frontier snapshots and geometries", () => {
  const snapshot = binding.NotesFrontier.production().snapshot();
  assert.throws(() => binding.NotesFrontier.fromSnapshot(Buffer.alloc(3)), /snapshot/);
  assert.throws(() => binding.NotesFrontier.fromSnapshot(Buffer.concat([snapshot, Buffer.alloc(1)])), /snapshot/);
  const badMagic = Buffer.from(snapshot);
  badMagic[0] ^= 0xff;
  assert.throws(() => binding.NotesFrontier.fromSnapshot(badMagic), /snapshot/);
  assert.throws(() => new binding.NotesFrontier(30, 0), /shard height/);
  assert.throws(() => new binding.NotesFrontier(30, 30), /shard height/);
  assert.throws(() => new binding.NotesFrontier(32, 14), /at most 31/);
});

async function fixtureOptions() {
  const directory = await mkdtemp(join(tmpdir(), "curvy-node-paths-"));
  const graph = multiplierGraph();
  const witnessGraphPath = join(directory, "graph.bin");
  await writeFile(witnessGraphPath, graph);
  return { zkeyPath, zkeySha256, witnessGraphPath, witnessGraphSha256: digest(graph), threads: 1 };
}

test("rejects oversized artifact files before authentication or whole-file allocation", async () => {
  const options = await fixtureOptions();
  const directory = dirname(options.witnessGraphPath);
  try {
    for (const [field, pin, limit, prefix] of [
      ["witnessGraphPath", "witnessGraphSha256", 64 * 1024 * 1024, Buffer.from("CVYW")],
      ["witnessGraphPath", "witnessGraphSha256", 32 * 1024 * 1024, Buffer.from([0x28, 0xb5, 0x2f, 0xfd])],
      ["sageProgramPath", "sageProgramSha256", 64 * 1024 * 1024, Buffer.alloc(4)],
      ["zkeyManifestPath", "zkeyManifestSha256", 4 * 1024 * 1024, Buffer.alloc(4)],
    ]) {
      const path = join(directory, "oversized.bin");
      const file = await open(path, "w");
      try { await file.write(prefix); await file.truncate(limit + 1); } finally { await file.close(); }
      const oversized = { ...options, [field]: path, [pin]: "00".repeat(32) };
      const error = new RegExp(`exceeds ${limit} byte limit`);
      assert.throws(() => new binding.ResidentProver(oversized), error);
      await assert.rejects(binding.ResidentProver.create(oversized), error);
    }
  } finally { await rm(directory, { recursive: true, force: true, maxRetries: 3 }); }
});

test("the batch profile widens the artifact budget, and only when asked", async () => {
  const options = await fixtureOptions();
  const directory = dirname(options.witnessGraphPath);
  const clientLimit = 64 * 1024 * 1024;
  const batchLimit = 96 * 1024 * 1024;
  const sized = async (bytes) => {
    const path = join(directory, `graph-${bytes}.bin`);
    const file = await open(path, "w");
    try { await file.write(Buffer.from("CVYW")); await file.truncate(bytes); } finally { await file.close(); }
    return { ...options, witnessGraphPath: path, witnessGraphSha256: "00".repeat(32) };
  };
  try {
    const overClient = await sized(clientLimit + 1);
    assert.throws(() => new binding.ResidentProver(overClient), /exceeds 67108864 byte limit/);
    assert.throws(() => new binding.ResidentProver({ ...overClient, batchProfile: false }), /exceeds 67108864 byte limit/);
    // Inside the batch budget the size check passes; the file then fails for
    // what it is, an unauthenticated graph.
    assert.throws(
      () => new binding.ResidentProver({ ...overClient, batchProfile: true }),
      (error) => !/byte limit/.test(error.message),
    );
    const overBatch = await sized(batchLimit + 1);
    assert.throws(() => new binding.ResidentProver({ ...overBatch, batchProfile: true }), /exceeds 100663296 byte limit/);
    await assert.rejects(binding.ResidentProver.create({ ...overBatch, batchProfile: true }), /exceeds 100663296 byte limit/);
  } finally { await rm(directory, { recursive: true, force: true, maxRetries: 3 }); }
});

test("SAGE and manifest loading produce verified proofs", async () => {
  const options = await fixtureOptions();
  const zkey = await readFile(zkeyPath);
  const header = Buffer.alloc(60);
  header.write("CVYZKM01");
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(65536, 12);
  header.writeBigUInt64LE(BigInt(zkey.length), 16);
  Buffer.from(zkeySha256, "hex").copy(header, 24);
  header.writeUInt32LE(1, 56);
  const manifest = Buffer.concat([header, Buffer.from(zkeySha256, "hex")]);
  const zkeyManifestPath = join(dirname(options.witnessGraphPath), "manifest.bin");
  await writeFile(zkeyManifestPath, manifest);
  const prover = await binding.ResidentProver.create({ ...options, useSage: true,
    zkeyManifestPath, zkeyManifestSha256: digest(manifest) });
  assert.equal(prover.witnessBackend, "sage");
  assert.deepEqual(JSON.parse((await prover.prove('{"a":"7","b":"5"}')).publicSignalsJson), ["35"]);
  await assert.rejects(binding.ResidentProver.create({ ...options, zkeyManifestPath }), /together/);
  await assert.rejects(binding.ResidentProver.create({ ...options, zkeyManifestPath,
    zkeyManifestSha256: "00".repeat(32) }), /SHA-256 mismatch/);
  await assert.rejects(binding.ResidentProver.create({ ...options, sageProgramPath: "unused" }), /together/);
});

test("loads a compiled SAGE cache without the source graph file", async () => {
  const options = await fixtureOptions();
  // Generated by derive_sage_cache from multiplierGraph(); deterministic SAGEPC01.
  const program = Buffer.from("U0FHRVBDMDEBAAAAbAAAAIEcAj2XphAPvRxzqyNKoDX6R7rfXcVa9FwjJpHXCW0YAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAQAAAACAAAAAwAAAAQAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAEAAAAAAAAAAAAAAAEAAAABAAAAAwAAAAAAAAAAAAAAAQAAAAIAAAACAAAAAwAAAAMAAAABAAAAjOwBhkzcY68BAAAAAQAAAKXxAYZM32OvAgAAAAEAAAA=", "base64");
  const sageProgramPath = join(dirname(options.witnessGraphPath), "program.bin");
  await writeFile(sageProgramPath, program);
  const cachedOptions = { ...options, witnessGraphPath: undefined, sageProgramPath, sageProgramSha256: digest(program) };
  const prover = await binding.ResidentProver.create(cachedOptions);
  assert.equal(prover.witnessBackend, "sage");
  assert.deepEqual(JSON.parse((await prover.prove('{"a":"3","b":"11"}')).publicSignalsJson), ["33"]);
  await assert.rejects(binding.ResidentProver.create({ ...cachedOptions, witnessGraphSha256: "00".repeat(32) }), /source hash mismatch/);
  await assert.rejects(binding.ResidentProver.create({ ...cachedOptions, sageProgramSha256: "00".repeat(32) }), /SHA-256 mismatch/);
});

test("bounded proof queue rejects overload and recovers after errors", async () => {
  const options = await fixtureOptions();
  for (const maxPendingProofs of [0, 65]) {
    assert.throws(() => new binding.ResidentProver({ ...options, maxPendingProofs }), /between 1 and 64/);
  }
  const prover = new binding.ResidentProver({ ...options, maxPendingProofs: 1 });
  const results = await Promise.allSettled(Array.from({ length: 32 }, () => prover.prove('{"a":"3","b":"11"}')));
  assert.equal(results[0].status, "fulfilled");
  assert.ok(results.some(result => result.status === "rejected" && /queue is full/.test(result.reason.message)));
  await assert.rejects(prover.prove("{"));
  for (let i = 0; i < 3; i++) {
    assert.deepEqual(JSON.parse((await prover.prove('{"a":"3","b":"11"}')).publicSignalsJson), ["33"]);
  }
});

test("waiting proofs leave the shared libuv pool available", async () => {
  const options = await fixtureOptions();
  const { stdout } = await promisify(execFile)(process.execPath,
    [join(here, "queue-child.mjs"), JSON.stringify(options)],
    { env: { ...process.env, UV_THREADPOOL_SIZE: "1" }, timeout: 30000 });
  const result = JSON.parse(stdout);
  assert.equal(result.completed, 32);
  assert.ok(result.completedAtIO < 32, JSON.stringify(result));
});

test("pending batches reject resource-exhausting sizes without changing the tree", () => {
  const tree = new binding.IndexedMerkleTree(30, "[]");
  const before = tree.root();
  for (const count of [0,4097,200000,0xffffffff]) {
    assert.throws(()=>tree.buildPendingCommitment(count,'["1"]'), /batchSize must be an integer between/);
    assert.throws(()=>tree.buildPendingCommitmentPacked(count,Buffer.alloc(32)), /batchSize must be an integer between/);
    assert.equal(tree.root(),before);
    assert.equal(tree.leafCount,0);
  }
});

test("pending batches that fail mid-insert leave the live tree unchanged", () => {
  // Depth 2 holds four leaves. Each failing batch inserts at least one note
  // into the working copy before the error, so only clone-and-swap keeps the
  // live tree intact.
  const tree = new binding.IndexedMerkleTree(2, JSON.stringify(["5"]));
  const before = tree.root();
  for (const [build, error] of [
    [() => tree.buildPendingCommitment(4, JSON.stringify(["7", "5"])), /leaf already exists/],
    [() => tree.buildPendingCommitment(4, JSON.stringify(["7", "7"])), /leaf already exists/],
    [() => tree.buildPendingCommitment(4, JSON.stringify(["6", "7", "8", "9"])), /tree is full/],
    [() => tree.buildPendingCommitmentPacked(4, packFields([7n, 5n])), /leaf already exists/],
    [() => tree.buildPendingCommitmentPacked(4, packFields([6n, 7n, 8n, 9n])), /tree is full/],
  ]) {
    assert.throws(build, error);
    assert.equal(tree.root(), before);
    assert.equal(tree.leafCount, 1);
  }
  const result = tree.buildPendingCommitment(4, JSON.stringify(["6", "7"]));
  const input = JSON.parse(result.circuitInputJson);
  assert.equal(input.currentNotesRoot, before);
  assert.equal(input.currentNoteIndex, "1");
  assert.equal(tree.leafCount, 3);
  assert.equal(tree.root(), result.newNotesRoot);
});

test("close lets accepted proofs settle, then rejects new work", async () => {
  const prover = new binding.ResidentProver({ ...(await fixtureOptions()), maxPendingProofs: 4 });
  assert.equal(prover.closed, false);
  const accepted = [
    prover.prove('{"a":"3","b":"11"}'),
    prover.prove('{"a":"7","b":"5"}'),
    prover.prove("{"),
  ];
  const closing = prover.close();
  assert.equal(prover.closed, true);
  await assert.rejects(prover.prove('{"a":"3","b":"11"}'), /prover is closed/);
  assert.equal(typeof prover.numConstraints, "number");

  // Accepted before close(): each settles exactly as it would have otherwise.
  const [first, second, invalid] = await Promise.allSettled(accepted);
  assert.deepEqual(JSON.parse(first.value.publicSignalsJson), ["33"]);
  assert.deepEqual(JSON.parse(second.value.publicSignalsJson), ["35"]);
  assert.equal(invalid.status, "rejected");
  assert.doesNotMatch(invalid.reason.message, /closed/);
  assert.equal(await closing, undefined);
  assert.equal(await prover.close(), undefined);
  assert.equal(prover.closed, true);
});

test("an idle prover closes immediately; proving fails but metadata stays readable", async () => {
  const prover = await binding.ResidentProver.create(await fixtureOptions());
  const getters = [
    "artifactLoadMs", "artifactInitializationMs", "numConstraints", "numPublic", "threads",
    "mode", "profile", "witnessBackend", "verifyingKeyDigest", "r1csSha256",
  ];
  const before = Object.fromEntries(getters.map((getter) => [getter, prover[getter]]));
  await prover.close();
  await assert.rejects(
    prover.prove('{"a":"3","b":"11"}'),
    (error) => error.code === "Closing" && error.message === "prover is closed",
  );
  for (const getter of getters) {
    assert.equal(prover[getter], before[getter], getter);
  }
  await Promise.all([prover.close(), prover.close()]);
  assert.equal(prover.closed, true);
});

test("explicit resource management closes the prover", async () => {
  const options = await fixtureOptions();
  const awaited = new binding.ResidentProver(options);
  assert.equal(await awaited[Symbol.asyncDispose](), undefined);
  assert.equal(awaited.closed, true);

  const synchronous = new binding.ResidentProver(options);
  assert.equal(synchronous[Symbol.dispose](), undefined);
  assert.equal(synchronous.closed, true);
  await synchronous.close();
});


test("witness errors redact invalid values and reject duplicate signals", async () => {
  const prover = new binding.ResidentProver(await fixtureOptions());
  for (const input of ['{"a":"PRIVATE_SENTINEL!","b":"11"}', '{"a":"3","a":"4","b":"11"}']) {
    await assert.rejects(prover.prove(input), error => !error.message.includes("PRIVATE_SENTINEL"));
  }
  assert.deepEqual(JSON.parse((await prover.prove('{"a":"3","b":"11"}')).publicSignalsJson),["33"]);
});

test("zkey file size is bounded before hashing", async () => {
  const directory = await mkdtemp(join(tmpdir(), "curvy-node-size-test-"));
  const path = join(directory, "oversized.zkey");
  try {
    const file = await open(path, "w");
    try { await file.truncate(4 * 1024 ** 3 + 1); } finally { await file.close(); }
    assert.throws(() => new binding.ResidentProver({
      zkeyPath: path, zkeySha256, witnessGraphPath: zkeyPath, witnessGraphSha256: zkeySha256,
    }), /byte limit/);
  } finally { await rm(directory, { recursive: true, force: true, maxRetries: 3 }); }
});

test("decimal field elements are canonical and below the modulus, never reduced", () => {
  const refused = [
    ["the modulus", modulus, /greater than or equal to the field modulus/],
    ["the modulus plus one", String(BN254_MODULUS + 1n), /greater than or equal to the field modulus/],
    ["2^256", String(2n ** 256n), /greater than or equal to the field modulus/],
    ["a leading zero", "01", /non-canonical/],
    ["leading zeros past the modulus' length", "0".repeat(80) + "1", /non-canonical/],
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
    assert.throws(() => new binding.IndexedMerkleTree(4, array), error, `constructor, ${name}`);
    assert.throws(() => new binding.NotesFrontier(4, 2).append(array), error, `append, ${name}`);
    assert.throws(() => new binding.IndexedMerkleTree(4, "[]").buildPendingCommitment(2, array), inBatch, `pending commitment, ${name}`);
    assert.throws(() => new binding.NotesFrontier(4, 2).buildPendingCommitment(2, array), inBatch, `pending commitment, ${name}`);
    assert.throws(() => new binding.IndexedMerkleTree(4, "[]").buildBoundPendingCommitment(2, array), inBatch, `bound commitment, ${name}`);
    assert.throws(() => new binding.NotesFrontier(4, 2).buildBoundPendingCommitment(2, array), inBatch, `bound commitment, ${name}`);
  }
  // A JSON number or a non-array is the wrong shape, not a decimal.
  for (const json of ["[1]", '{"0":"1"}', '"1"', "[null]", "not json"]) {
    assert.throws(() => new binding.IndexedMerkleTree(4, json), invalidArg(/JSON array of decimal strings/), json);
  }
  // The largest element is accepted and stays itself.
  const largest = String(BN254_MODULUS - 1n);
  const tree = new binding.IndexedMerkleTree(4, JSON.stringify([largest]));
  assert.equal(tree.leafCount, 1);
  // The error names the position of the element and never echoes it.
  assert.throws(
    () => new binding.IndexedMerkleTree(4, JSON.stringify(["1", "2", "9".repeat(90)])),
    (error) => /leaves field element 2/.test(error.message) && !error.message.includes("9999"),
  );
});

test("packed field elements are 32-byte canonical values below the modulus", () => {
  const encoded = (value) => packFields([value]);
  const notCanonical = invalidArg(/packed element 0 is not canonical/);
  for (const bad of [BN254_MODULUS, BN254_MODULUS + 1n, 2n ** 256n - 1n]) {
    const leaves = encoded(bad);
    assert.throws(() => binding.IndexedMerkleTree.fromPackedLeaves(4, leaves), notCanonical, String(bad));
    assert.throws(() => new binding.NotesFrontier(4, 2).appendPacked(leaves), notCanonical, String(bad));
    assert.throws(() => new binding.IndexedMerkleTree(4, "[]").buildPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
    assert.throws(() => new binding.NotesFrontier(4, 2).buildPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
    assert.throws(() => new binding.IndexedMerkleTree(4, "[]").buildBoundPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
    assert.throws(() => new binding.NotesFrontier(4, 2).buildBoundPendingCommitmentPacked(2, leaves), notCanonical, String(bad));
  }
  // The element after a good one is reported by its position.
  assert.throws(
    () => binding.IndexedMerkleTree.fromPackedLeaves(4, Buffer.concat([encoded(1n), encoded(BN254_MODULUS)])),
    invalidArg(/packed element 1 is not canonical/),
  );
  assert.equal(binding.IndexedMerkleTree.fromPackedLeaves(4, encoded(BN254_MODULUS - 1n)).leafCount, 1);

  const multipleOf32 = invalidArg(/not a multiple of 32/);
  for (const length of [1, 31, 33, 63, 65]) {
    const bytes = Buffer.alloc(length);
    assert.throws(() => binding.IndexedMerkleTree.fromPackedLeaves(4, bytes), multipleOf32, `${length} bytes`);
    assert.throws(() => new binding.NotesFrontier(4, 2).appendPacked(bytes), multipleOf32, `${length} bytes`);
    assert.throws(() => new binding.IndexedMerkleTree(4, "[]").buildPendingCommitmentPacked(4, bytes), multipleOf32, `${length} bytes`);
    assert.throws(() => new binding.NotesFrontier(4, 2).buildBoundPendingCommitmentPacked(4, bytes), multipleOf32, `${length} bytes`);
  }
  assert.equal(binding.IndexedMerkleTree.fromPackedLeaves(4, Buffer.alloc(0)).leafCount, 0);
  // More ids than the batch holds is refused before any is decoded.
  assert.throws(
    () => new binding.IndexedMerkleTree(4, "[]").buildPendingCommitmentPacked(1, Buffer.alloc(64)),
    invalidArg(/pending note ids exceed batch size/),
  );
});

test("a tree that cannot hold its leaves is refused", () => {
  assert.throws(() => new binding.IndexedMerkleTree(64, "[]"), /initialize native Merkle tree: tree: depth 64 is above the maximum of 31/);
  assert.throws(() => new binding.IndexedMerkleTree(2, JSON.stringify(["1", "2", "3", "4", "5"])), /tree is full/);
  assert.throws(() => binding.IndexedMerkleTree.fromPackedLeaves(2, packFields([1, 2, 3, 4, 5])), /tree is full/);
  assert.throws(() => new binding.IndexedMerkleTree(4, JSON.stringify(["1", "1"])), /leaf already exists/);
});

test("a constructor's leaves are counted against the tree's capacity as they are read", () => {
  // Depth 2 holds four leaves.
  const tooMany = (error) => error.code === "GenericFailure" && /depth-2 tree is full/.test(error.message);
  assert.equal(new binding.IndexedMerkleTree(2, JSON.stringify(["1", "2", "3", "4"])).leafCount, 4);
  assert.equal(new binding.IndexedMerkleTree(0, JSON.stringify(["1"])).leafCount, 1);
  assert.throws(() => new binding.IndexedMerkleTree(0, JSON.stringify(["1", "2"])), /depth-0 tree is full/);
  assert.throws(() => new binding.IndexedMerkleTree(2, JSON.stringify(["1", "2", "3", "4", "5"])), tooMany);
  assert.throws(() => new binding.IndexedMerkleTree(2, JSON.stringify(Array.from({ length: 100_000 }, (_, index) => String(index)))), tooMany);
  // The count is refused before any leaf is parsed, so a bad first leaf is not reported.
  assert.throws(() => new binding.IndexedMerkleTree(2, JSON.stringify(["x", "1", "2", "3", "4"])), tooMany);
  // An element that is not a string is a malformed array wherever it stands.
  assert.throws(() => new binding.IndexedMerkleTree(2, JSON.stringify(["1", "2", "3", "4", "5", 6])), invalidArg(/JSON array of decimal strings/));
  assert.throws(() => new binding.IndexedMerkleTree(2, '["1", "2"] []'), invalidArg(/JSON array of decimal strings/));
  // A depth no tree has is refused before the leaves are read.
  assert.throws(() => new binding.IndexedMerkleTree(64, '["x"]'), /depth 64 is above the maximum of 31/);
});

test("append takes at most 1,048,576 leaves per call, counted before they are parsed", () => {
  const limit = 1_048_576;
  const frontier = binding.NotesFrontier.production();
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
    for (const create of [() => new binding.IndexedMerkleTree(30, "[]"), () => binding.NotesFrontier.production()]) {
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

/** A frontier snapshot of the BN254 frontier with the given geometry and leaf count and arbitrary canonical nodes. */
function frontierSnapshot({ depth, shardHeight = 14, leafCount = 0n }) {
  const bytes = [Buffer.from(binding.NotesFrontier.production().snapshot().subarray(0, 24))];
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
  assert.deepEqual(frontierSnapshot({ depth: 30 }), binding.NotesFrontier.production().snapshot());
  assert.equal(binding.NotesFrontier.fromSnapshot(frontierSnapshot({ depth: 31 })).depth, 31);
  for (const depth of [32, 33, 63]) {
    for (const leafCount of [0n, 2n ** 32n]) {
      assert.throws(
        () => binding.NotesFrontier.fromSnapshot(frontierSnapshot({ depth, leafCount })),
        new RegExp(`restore notes frontier: tree: depth ${depth} is above the maximum of 31`),
        `depth ${depth}, ${leafCount} leaves`,
      );
    }
  }
});

test("leafCount is a u32: it reports counts past 65,535 and up to 2^31", () => {
  for (const leafCount of [65_535n, 65_536n, 65_537n, 2n ** 31n - 1n, 2n ** 31n]) {
    const frontier = binding.NotesFrontier.fromSnapshot(frontierSnapshot({ depth: 31, leafCount }));
    assert.equal(frontier.leafCount, Number(leafCount), `${leafCount} leaves`);
  }
  const leaves = Array.from({ length: 65_537 }, (_, index) => BigInt(index + 1));
  assert.equal(binding.IndexedMerkleTree.fromPackedLeaves(17, packFields(leaves)).leafCount, 65_537);
});

test("tree depths and shard heights are integers in range, not coerced to one", () => {
  const refused = [
    [2 ** 32 + 1, "4294967297"],
    [4.9, "4.9"],
    [-1, "-1"],
    [Number.NaN, "NaN"],
    [Number.POSITIVE_INFINITY, "Infinity"],
    [Number.NEGATIVE_INFINITY, "-Infinity"],
    [1e300, "1e300"],
  ];
  for (const [value, shown] of refused) {
    const error = (name) => invalidArg(new RegExp(`^${name} must be an integer between 0 and 4294967295; received ${shown}$`));
    assert.throws(() => new binding.IndexedMerkleTree(value, "[]"), error("depth"), shown);
    assert.throws(() => binding.IndexedMerkleTree.fromPackedLeaves(value, Buffer.alloc(0)), error("depth"), shown);
    assert.throws(() => new binding.NotesFrontier(value, 1), error("depth"), shown);
    assert.throws(() => new binding.NotesFrontier(4, value), error("shardHeight"), shown);
  }
  // The arguments are checked before the leaves are read.
  assert.throws(() => new binding.IndexedMerkleTree(4.9, "not json"), invalidArg(/^depth must be an integer/));
  assert.throws(() => binding.IndexedMerkleTree.fromPackedLeaves(4.9, Buffer.alloc(7)), invalidArg(/^depth must be an integer/));

  // Depth 31 is the deepest tree.
  const tooDeep = (error) => /depth 32 is above the maximum of 31/.test(error.message);
  assert.throws(() => new binding.IndexedMerkleTree(32, "[]"), tooDeep);
  assert.throws(() => binding.IndexedMerkleTree.fromPackedLeaves(32, Buffer.alloc(0)), tooDeep);
  assert.throws(() => new binding.NotesFrontier(32, 14), invalidArg(/frontier depth must be at most 31; received 32/));

  // Whole numbers in range are accepted, -0 as 0.
  assert.equal(new binding.IndexedMerkleTree(-0, JSON.stringify(["1"])).leafCount, 1);
  assert.equal(new binding.NotesFrontier(31, 1).depth, 31);
});

test("a detached buffer is refused where packed bytes are read", () => {
  const detached = () => {
    const buffer = Buffer.from(new ArrayBuffer(32));
    structuredClone(buffer.buffer, { transfer: [buffer.buffer] });
    return buffer;
  };
  const refused = (error) => error.code === "InvalidArg" && /buffer is detached/.test(error.message);
  const frontier = new binding.NotesFrontier(4, 2);
  const tree = new binding.IndexedMerkleTree(4, "[]");
  for (const call of [
    () => binding.IndexedMerkleTree.fromPackedLeaves(4, detached()),
    () => tree.buildPendingCommitmentPacked(2, detached()),
    () => tree.buildBoundPendingCommitmentPacked(2, detached()),
    () => frontier.appendPacked(detached()),
    () => frontier.buildPendingCommitmentPacked(2, detached()),
    () => frontier.buildBoundPendingCommitmentPacked(2, detached()),
    () => binding.NotesFrontier.fromSnapshot(detached()),
    () => binding.bindCalldataPacked(detached()),
    () => binding.bls12381BindCalldataPacked(detached()),
  ]) {
    assert.throws(call, refused);
  }
  assert.equal(frontier.leafCount, 0);
  // An empty buffer that is not detached is an empty page.
  frontier.appendPacked(Buffer.alloc(0));
  frontier.appendPacked(Buffer.from(new SharedArrayBuffer(0)));
  assert.equal(binding.IndexedMerkleTree.fromPackedLeaves(4, Buffer.alloc(0)).leafCount, 0);
});
