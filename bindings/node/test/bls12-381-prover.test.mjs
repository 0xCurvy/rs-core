// Bls12381ResidentProver against the committed BLS12-381 fixture: every graph
// encoding and evaluator, a compiled SAGE program, a zkey manifest, and the
// thread, queue and close behaviour it shares with the BN254 prover.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after } from "node:test";
import { zstdDecompressSync } from "node:zlib";

import { bls12381, digest, fixturePublicSignals, multiplier, multiplierGraph, zkeyManifest } from "./support/fixtures.mjs";
import { verifyBls12381Proofs } from "./support/verify.mjs";

const binding = createRequire(import.meta.url)("../index.js");
const { Bls12381ResidentProver } = binding;

const directory = await mkdtemp(join(tmpdir(), "curvy-node-bls12-381-"));
after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));

const input = (x, y) => JSON.stringify({ x, y });
const committedInput = input(bls12381.committedInput.x, bls12381.committedInput.y);

function options(graph = "SIGNET v1", extra = {}) {
  return {
    zkeyPath: bls12381.zkeyPath,
    zkeySha256: bls12381.zkeySha256,
    witnessGraphPath: bls12381.graphs[graph].path,
    witnessGraphSha256: bls12381.graphs[graph].sha256,
    threads: 1,
    ...extra,
  };
}

/** The R1CS SHA-256 in the header of the committed fixture graph `name`: bytes 16 to 48 of the raw graph. */
function graphR1csSha256(name) {
  const bytes = readFileSync(bls12381.graphs[name].path);
  return (name.startsWith("zstd") ? zstdDecompressSync(bytes) : bytes).subarray(16, 48).toString("hex");
}

/** Every proof the suite makes, verified together in the last test. */
const proofs = [];

async function prove(prover, label, x = bls12381.committedInput.x, y = bls12381.committedInput.y) {
  const result = await prover.prove(input(x, y));
  const proof = JSON.parse(result.proofJson);
  const publicSignals = JSON.parse(result.publicSignalsJson);
  assert.deepEqual(publicSignals, fixturePublicSignals(x, y), label);
  assert.equal(proof.protocol, "groth16");
  assert.equal(proof.curve, "bls12381");
  assert.ok(result.witnessCalculationMs >= 0 && result.proofGenerationMs >= 0);
  proofs.push({ label, proof, publicSignals });
  return result;
}

test("exports the BLS12-381 counterparts of the prover", () => {
  assert.equal(typeof Bls12381ResidentProver, "function");
  assert.equal(typeof Bls12381ResidentProver.create, "function");
  assert.notEqual(Bls12381ResidentProver, binding.ResidentProver);
});

test("proves the committed fixture from every graph encoding and evaluator", async () => {
  for (const graph of Object.keys(bls12381.graphs)) {
    for (const useSage of [false, true]) {
      const label = `${graph}, ${useSage ? "SAGE" : "graph"}`;
      const prover = await Bls12381ResidentProver.create(options(graph, { useSage }));
      assert.ok(prover instanceof Bls12381ResidentProver, label);
      assert.equal(prover.numConstraints, 9, label);
      assert.equal(prover.numPublic, 3, label);
      assert.equal(prover.threads, 1, label);
      assert.equal(prover.mode, "resident", label);
      assert.equal(prover.profile, "HAWK", label);
      assert.equal(prover.witnessBackend, useSage ? "sage" : "graph", label);
      assert.equal(prover.verifyingKeyDigest, bls12381.verifyingKeyDigest, label);
      assert.equal(prover.r1csSha256, graphR1csSha256(graph), label);
      assert.ok(prover.artifactLoadMs >= 0 && prover.artifactInitializationMs >= 0, label);

      const result = await prove(prover, label);
      assert.deepEqual(JSON.parse(result.publicSignalsJson), bls12381.committedPublicSignals, label);
      await prove(prover, `${label}, x = 5 and y = 7`, "5", "7");
      await prover.close();
    }
  }
});

test("r1csSha256 is the R1CS hash in the witness graph's header, not a digest of the key", async () => {
  const named = new Set(Object.keys(bls12381.graphs).map(graphR1csSha256));
  assert.equal(named.size, 1, "every encoding of the graph names one R1CS");
  const [r1cs] = named;
  assert.match(r1cs, /^[0-9a-f]{64}$/);
  assert.notEqual(r1cs, bls12381.verifyingKeyDigest);
  assert.notEqual(r1cs, bls12381.zkeySha256);
  const prover = new Bls12381ResidentProver(options());
  assert.equal(prover.r1csSha256, r1cs);
  assert.notEqual(prover.r1csSha256, prover.verifyingKeyDigest);
  await prover.close();
});

test("the synchronous constructor loads the same prover", async () => {
  const prover = new Bls12381ResidentProver(options("SIGNET v2"));
  assert.ok(prover instanceof Bls12381ResidentProver);
  assert.equal(prover.verifyingKeyDigest, bls12381.verifyingKeyDigest);
  await prove(prover, "constructor");
  await prover.close();
});

test("proves from a compiled SAGE program without the source graph file", async () => {
  const program = Buffer.from(bls12381.sageProgramBase64, "base64");
  assert.equal(program.subarray(0, 8).toString(), "SAGEPB01");
  const sageProgramPath = join(directory, "fixture.sage");
  await writeFile(sageProgramPath, program);
  const cached = {
    ...options(),
    witnessGraphPath: undefined,
    sageProgramPath,
    sageProgramSha256: digest(program),
  };
  const prover = await Bls12381ResidentProver.create(cached);
  assert.equal(prover.witnessBackend, "sage");
  assert.equal(prover.numConstraints, 9);
  assert.equal(prover.r1csSha256, graphR1csSha256("SIGNET v1"));
  await prove(prover, "compiled SAGE");
  await prover.close();

  // The program pins the source graph it was compiled from, and its own bytes.
  await assert.rejects(
    Bls12381ResidentProver.create({ ...cached, witnessGraphSha256: bls12381.graphs["SIGNET v2"].sha256 }),
    /source hash mismatch/,
  );
  await assert.rejects(Bls12381ResidentProver.create({ ...cached, sageProgramSha256: "00".repeat(32) }), /SHA-256 mismatch/);
  await assert.rejects(Bls12381ResidentProver.create({ ...cached, sageProgramPath: undefined }), /together/);
  await assert.rejects(Bls12381ResidentProver.create({ ...cached, sageProgramSha256: undefined }), /together/);
  await assert.rejects(Bls12381ResidentProver.create({ ...options(), witnessGraphPath: undefined }), /witnessGraphPath is required/);
});

test("proves from a pinned zkey manifest, with either evaluator", async () => {
  const manifest = { zkeyManifestPath: bls12381.manifestPath, zkeyManifestSha256: bls12381.manifestSha256 };
  for (const useSage of [false, true]) {
    const label = `manifest, ${useSage ? "SAGE" : "graph"}`;
    const prover = await Bls12381ResidentProver.create(options("SIGNET v1", { ...manifest, useSage }));
    assert.equal(prover.verifyingKeyDigest, bls12381.verifyingKeyDigest, label);
    assert.equal(prover.witnessBackend, useSage ? "sage" : "graph", label);
    await prove(prover, label);
    await prover.close();
  }
  await assert.rejects(Bls12381ResidentProver.create(options("SIGNET v1", { zkeyManifestPath: manifest.zkeyManifestPath })), /together/);
  await assert.rejects(
    Bls12381ResidentProver.create(options("SIGNET v1", { ...manifest, zkeyManifestSha256: "00".repeat(32) })),
    /SHA-256 mismatch/,
  );
  // The manifest records the digest of the key it describes.
  await assert.rejects(
    Bls12381ResidentProver.create(options("SIGNET v1", { ...manifest, zkeySha256: "00".repeat(32) })),
    /authenticate zkey manifest/,
  );
});

test("threads, queue size and the batch profile are options of the prover", async () => {
  const threaded = await Bls12381ResidentProver.create(options("SIGNET v1", { threads: 3 }));
  assert.equal(threaded.threads, 3);
  await prove(threaded, "three threads");
  await threaded.close();

  const batch = await Bls12381ResidentProver.create(options("SIGNET v1", { batchProfile: true, maxPendingProofs: 64 }));
  await prove(batch, "batch profile");
  await batch.close();

  const defaults = options();
  delete defaults.threads;
  assert.equal(new Bls12381ResidentProver(defaults).threads, 1);
  for (const threads of [0, 65]) {
    assert.throws(() => new Bls12381ResidentProver(options("SIGNET v1", { threads })), /between 1 and 64/);
    await assert.rejects(Bls12381ResidentProver.create(options("SIGNET v1", { threads })), /between 1 and 64/);
  }
  for (const maxPendingProofs of [0, 65]) {
    assert.throws(() => new Bls12381ResidentProver(options("SIGNET v1", { maxPendingProofs })), /maxPendingProofs must be an integer between 1 and 64/);
  }
});

test("a BN254 zkey or graph is refused, and a BLS12-381 one by the BN254 prover", async () => {
  const graph = multiplierGraph();
  const graphPath = join(directory, "multiplier.graph");
  await writeFile(graphPath, graph);
  const bn254Key = { zkeyPath: multiplier.zkeyPath, zkeySha256: multiplier.zkeySha256 };
  const bn254Graph = { witnessGraphPath: graphPath, witnessGraphSha256: digest(graph) };
  const bls12381Key = { zkeyPath: bls12381.zkeyPath, zkeySha256: bls12381.zkeySha256 };
  const bls12381Graph = { witnessGraphPath: bls12381.graphs["SIGNET v1"].path, witnessGraphSha256: bls12381.graphs["SIGNET v1"].sha256 };

  for (const useSage of [false, true]) {
    const withKey = { ...bn254Key, ...bls12381Graph, useSage, threads: 1 };
    assert.throws(() => new Bls12381ResidentProver(withKey), /load zkey: invalid zkey/);
    await assert.rejects(Bls12381ResidentProver.create(withKey), /load zkey: invalid zkey/);

    const withGraph = { ...bls12381Key, ...bn254Graph, useSage, threads: 1 };
    assert.throws(() => new Bls12381ResidentProver(withGraph), /unsupported witness graph field identifier 1/);
    await assert.rejects(Bls12381ResidentProver.create(withGraph), /unsupported witness graph field identifier 1/);

    // The BN254 prover refuses the BLS12-381 key, and the BLS12-381 graph, alike.
    const reverseKey = { ...bls12381Key, ...bn254Graph, useSage, threads: 1 };
    assert.throws(() => new binding.ResidentProver(reverseKey), /load zkey: invalid zkey/);
    const reverseGraph = { ...bn254Key, ...bls12381Graph, useSage, threads: 1 };
    assert.throws(() => new binding.ResidentProver(reverseGraph), /unsupported witness graph field identifier 2/);
    await assert.rejects(binding.ResidentProver.create(reverseGraph), /unsupported witness graph field identifier 2/);
  }

  // A key read through a manifest is refused when it is parsed, even when the
  // manifest is its own: every digest then matches and only the curve is wrong.
  const manifestOf = async (name, key) => {
    const manifest = zkeyManifest(readFileSync(key.zkeyPath));
    const zkeyManifestPath = join(directory, `${name}.manifest`);
    await writeFile(zkeyManifestPath, manifest);
    return { ...key, zkeyManifestPath, zkeyManifestSha256: digest(manifest) };
  };
  const bn254Manifested = await manifestOf("bn254", bn254Key);
  const bls12381Manifested = await manifestOf("bls12381", bls12381Key);
  assert.deepEqual(zkeyManifest(readFileSync(bls12381.zkeyPath)), readFileSync(bls12381.manifestPath));
  assert.equal(bls12381Manifested.zkeyManifestSha256, bls12381.manifestSha256);
  // Each key loads through its own manifest into the prover of its own curve.
  assert.equal(new binding.ResidentProver({ ...bn254Manifested, ...bn254Graph, threads: 1 }).numConstraints, 1);
  assert.equal(new Bls12381ResidentProver({ ...bls12381Manifested, ...bls12381Graph, threads: 1 }).numConstraints, 9);
  const parsed = /load manifest-authenticated zkey: .*invalid zkey/;
  const notDigest = (error) => !/mismatch/.test(error.message);
  for (const useSage of [false, true]) {
    const other = { ...bn254Manifested, ...bls12381Graph, useSage, threads: 1 };
    assert.throws(() => new Bls12381ResidentProver(other), (error) => parsed.test(error.message) && notDigest(error));
    await assert.rejects(Bls12381ResidentProver.create(other), (error) => parsed.test(error.message) && notDigest(error));
    const reverse = { ...bls12381Manifested, ...bn254Graph, useSage, threads: 1 };
    assert.throws(() => new binding.ResidentProver(reverse), (error) => parsed.test(error.message) && notDigest(error));
    await assert.rejects(binding.ResidentProver.create(reverse), (error) => parsed.test(error.message) && notDigest(error));
  }

  // A compiled SAGE program is for one field too.
  const programs = [
    ["BLS12-381", bls12381.sageProgramBase64, bls12381.graphs["SIGNET v1"].sha256, bn254Key, binding.ResidentProver],
    ["BN254", multiplier.sageProgramBase64, bn254Graph.witnessGraphSha256, bls12381Key, Bls12381ResidentProver],
  ];
  for (const [field, base64, graphSha256, key, Prover] of programs) {
    const program = Buffer.from(base64, "base64");
    const sageProgramPath = join(directory, `${field}.sage`);
    await writeFile(sageProgramPath, program);
    await assert.rejects(
      Prover.create({ ...key, sageProgramPath, sageProgramSha256: digest(program), witnessGraphSha256: graphSha256 }),
      /invalid precompiled SAGE program/,
      `a ${field} program`,
    );
  }
});

test("artifact files over their byte limits are refused before authentication", async () => {
  const base = options();
  const zstdMagic = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
  for (const [field, pin, limit, prefix] of [
    ["witnessGraphPath", "witnessGraphSha256", 64 * 1024 * 1024, Buffer.from("SIGN")],
    ["witnessGraphPath", "witnessGraphSha256", 32 * 1024 * 1024, zstdMagic],
    ["sageProgramPath", "sageProgramSha256", 64 * 1024 * 1024, Buffer.alloc(4)],
    ["zkeyManifestPath", "zkeyManifestSha256", 4 * 1024 * 1024, Buffer.alloc(4)],
  ]) {
    const path = join(directory, "oversized.bin");
    const file = await open(path, "w");
    try {
      await file.write(prefix);
      await file.truncate(limit + 1);
    } finally {
      await file.close();
    }
    const oversized = { ...base, [field]: path, [pin]: "00".repeat(32) };
    const error = new RegExp(`exceeds ${limit} byte limit`);
    assert.throws(() => new Bls12381ResidentProver(oversized), error);
    await assert.rejects(Bls12381ResidentProver.create(oversized), error);
  }
  await rm(join(directory, "oversized.bin"));
});

test("the batch profile widens the artifact budget, and only when asked", async () => {
  const clientLimit = 64 * 1024 * 1024;
  const batchLimit = 96 * 1024 * 1024;
  const sized = async (bytes) => {
    const path = join(directory, `graph-${bytes}.bin`);
    const file = await open(path, "w");
    try {
      await file.write(Buffer.from("SIGN"));
      await file.truncate(bytes);
    } finally {
      await file.close();
    }
    return { ...options(), witnessGraphPath: path, witnessGraphSha256: "00".repeat(32) };
  };
  const overClient = await sized(clientLimit + 1);
  assert.throws(() => new Bls12381ResidentProver(overClient), /exceeds 67108864 byte limit/);
  assert.throws(() => new Bls12381ResidentProver({ ...overClient, batchProfile: false }), /exceeds 67108864 byte limit/);
  // Inside the batch budget the size check passes; the file then fails for what
  // it is, an unauthenticated graph.
  assert.throws(
    () => new Bls12381ResidentProver({ ...overClient, batchProfile: true }),
    (error) => !/byte limit/.test(error.message),
  );
  const overBatch = await sized(batchLimit + 1);
  assert.throws(() => new Bls12381ResidentProver({ ...overBatch, batchProfile: true }), /exceeds 100663296 byte limit/);
  await assert.rejects(Bls12381ResidentProver.create({ ...overBatch, batchProfile: true }), /exceeds 100663296 byte limit/);
  await rm(overClient.witnessGraphPath);
  await rm(overBatch.witnessGraphPath);
});

test("a wrong pin or a missing file is refused", async () => {
  await assert.rejects(Bls12381ResidentProver.create(options("SIGNET v1", { zkeySha256: "00".repeat(32) })), /SHA-256 mismatch/);
  await assert.rejects(Bls12381ResidentProver.create(options("SIGNET v1", { witnessGraphSha256: "00".repeat(32) })), /SHA-256/);
  await assert.rejects(Bls12381ResidentProver.create(options("SIGNET v1", { zkeyPath: join(directory, "absent.zkey") })), /open zkey/);
  await assert.rejects(Bls12381ResidentProver.create(options("SIGNET v1", { zkeyPath: directory })), /regular file|open zkey/);
  await assert.rejects(Bls12381ResidentProver.create(options("SIGNET v1", { witnessGraphPath: join(directory, "absent.graph") })), /read witness graph/);
});

test("witness errors redact invalid values and an unusable request is rejected, not thrown", async () => {
  const prover = new Bls12381ResidentProver(options());
  for (const bad of ['{"x":"PRIVATE_SENTINEL!","y":"11"}', '{"x":"3","x":"4","y":"11"}', "{"]) {
    await assert.rejects(prover.prove(bad), (error) => !error.message.includes("PRIVATE_SENTINEL"), bad);
  }
  await assert.rejects(
    prover.prove("x".repeat(16 * 1024 * 1024 + 1)),
    (error) => error.code === "InvalidArg" && /exceeds 16 MiB/.test(error.message),
  );
  await prove(prover, "after the refusals");
  await prover.close();
});

test("a bounded queue rejects overload and recovers", async () => {
  const prover = new Bls12381ResidentProver(options("SIGNET v1", { maxPendingProofs: 1 }));
  const results = await Promise.allSettled(Array.from({ length: 32 }, () => prover.prove(committedInput)));
  assert.equal(results[0].status, "fulfilled");
  const rejected = results.filter((result) => result.status === "rejected");
  assert.ok(rejected.length > 0);
  for (const { reason } of rejected) {
    assert.equal(reason.code, "QueueFull");
    assert.match(reason.message, /queue is full/);
  }
  for (const result of results) {
    if (result.status === "fulfilled") {
      assert.deepEqual(JSON.parse(result.value.publicSignalsJson), bls12381.committedPublicSignals);
    }
  }
  await assert.rejects(prover.prove("{"));

  const bytes = Buffer.from(committedInput);
  const pending = prover.prove(bytes);
  bytes.fill(0);
  assert.equal((await pending).publicSignalsJson, (await prover.prove(committedInput)).publicSignalsJson);
  await assert.rejects(prover.prove(Buffer.from([0x7b, 0xff])), /proof input is not UTF-8/);
  await assert.rejects(prover.prove(Buffer.alloc(16 * 1024 * 1024 + 1)), /proof input JSON exceeds 16 MiB/);
  for (let i = 0; i < 3; i++) await prove(prover, `after overload ${i}`);
  await prover.close();
});

test("close lets accepted proofs settle, then rejects new work", async () => {
  const prover = new Bls12381ResidentProver(options("SIGNET v1", { maxPendingProofs: 4 }));
  assert.equal(prover.closed, false);
  const accepted = [prover.prove(committedInput), prover.prove(input("5", "7")), prover.prove("{")];
  const closing = prover.close();
  assert.equal(prover.closed, true);
  await assert.rejects(prover.prove(committedInput), /prover is closed/);
  assert.equal(typeof prover.numConstraints, "number");

  // Accepted before close(): each settles exactly as it would have otherwise.
  const [first, second, invalid] = await Promise.allSettled(accepted);
  assert.deepEqual(JSON.parse(first.value.publicSignalsJson), bls12381.committedPublicSignals);
  assert.deepEqual(JSON.parse(second.value.publicSignalsJson), fixturePublicSignals("5", "7"));
  assert.equal(invalid.status, "rejected");
  assert.doesNotMatch(invalid.reason.message, /closed/);
  assert.equal(await closing, undefined);
  assert.equal(await prover.close(), undefined);
  assert.equal(prover.closed, true);
  proofs.push(
    { label: "accepted before close", proof: JSON.parse(first.value.proofJson), publicSignals: JSON.parse(first.value.publicSignalsJson) },
    { label: "second accepted before close", proof: JSON.parse(second.value.proofJson), publicSignals: JSON.parse(second.value.publicSignalsJson) },
  );
});

test("an idle prover closes immediately; proving fails but metadata stays readable", async () => {
  const prover = await Bls12381ResidentProver.create(options());
  const getters = [
    "artifactLoadMs", "artifactInitializationMs", "numConstraints", "numPublic", "threads",
    "mode", "profile", "witnessBackend", "verifyingKeyDigest", "r1csSha256",
  ];
  const before = Object.fromEntries(getters.map((getter) => [getter, prover[getter]]));
  await prover.close();
  await assert.rejects(
    prover.prove(committedInput),
    (error) => error.code === "Closing" && error.message === "prover is closed",
  );
  for (const getter of getters) assert.equal(prover[getter], before[getter], getter);
  await Promise.all([prover.close(), prover.close()]);
  assert.equal(prover.closed, true);
});

test("explicit resource management closes the prover", async () => {
  const awaited = new Bls12381ResidentProver(options());
  assert.equal(await awaited[Symbol.asyncDispose](), undefined);
  assert.equal(awaited.closed, true);

  const synchronous = new Bls12381ResidentProver(options());
  assert.equal(synchronous[Symbol.dispose](), undefined);
  assert.equal(synchronous.closed, true);
  await synchronous.close();
});

test("every proof verifies under the committed verification key", async (t) => {
  assert.ok(proofs.length >= 15, `${proofs.length} proofs were made`);
  t.diagnostic(`${proofs.length} proofs verified with ${await verifyBls12381Proofs(proofs)}`);
});
