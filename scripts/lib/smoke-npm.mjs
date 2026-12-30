// Publish gate for @0xcurvy/rs-core-wasm: prove the packed tarball actually
// loads from a real install before it reaches the registry.
//
// Usage: node scripts/lib/smoke-npm.mjs <dir-with-the-package-installed>
//
// The portable entries are instantiated for real, the portable core runs the
// BLS12-381 exports against the committed vectors, and the portable prover runs
// a complete self-verified Groth16 proof of the multiplier fixture from this
// checkout's crates/prover/testdata, from a raw and a compact zkey and from
// SIGNET version-1 and version-2 graphs. It then runs the proof suite
// (tools/browser/proof-suite.mjs) over every class the package ships: the BN254
// and BLS12-381 witness graphs, provers, resident provers and streaming
// provers, with each proof verified by snarkjs when it is installed. The
// threaded entries cannot be imported here at all - their Rayon snippet
// registers a worker message handler on `self` at module scope, which exists in
// browsers and workers but not in Node - so they are checked structurally
// instead. CI proves the identical threaded build in browsers
// (tools/browser/check.mjs threaded).

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { checkResidentProver, checkSuite } from "../../tools/browser/node-proof-check.mjs";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const projectDir = resolve(process.argv[2] ?? ".");
const require = createRequire(join(projectDir, "smoke-npm.mjs"));
const resolvePackage = (specifier) => pathToFileURL(require.resolve(specifier));
const readJson = async (file) => JSON.parse(await readFile(join(repoRoot, file), "utf8"));

// scripts/build.sh npm builds both core modules with --bls12-381 (npm_wasm_options):
// each core entry exports every name of crates/wasm/v4-exports.json.
const v4Names = await readJson("crates/wasm/v4-exports.json");

// The portable core runs the BLS12-381 exports on committed vectors: Poseidon,
// the calldata binding and hash note ownership.
async function checkBls12381Core(entry) {
  for (const name of v4Names) assert.equal(typeof entry[name], "function", `core is missing ${name}`);
  const testdata = "crates/core/testdata";
  const poseidon = await readJson(`${testdata}/poseidon_bls12_381_vectors.json`);
  for (const vector of poseidon) assert.equal(entry.bls12381Poseidon(vector.inputs), vector.output);
  const { calldata } = await readJson(`${testdata}/bls12_381_calldata_vectors.json`);
  for (const vector of calldata) {
    const binding = entry.bls12381BindCalldata(vector.words);
    assert.deepEqual([binding.commitment, binding.y, binding.x], [vector.commitment, vector.y, vector.x]);
    binding.free();
  }
  const ownership = await readJson(`${testdata}/v4_ownership.json`);
  for (const note of ownership.notes) {
    const sharedSecret = Uint8Array.from(Buffer.from(BigInt(note.sharedSecret).toString(16).padStart(64, "0"), "hex"));
    const delivered = entry.bls12381HashOwnershipDeliveredNote(note.pkHash, sharedSecret, note.amount, Number(note.token));
    assert.deepEqual([delivered.ownerHash, delivered.noteId], [note.ownerHash, note.noteId]);
  }
  return poseidon.length;
}

for (const [subpath, binary] of [
  ["core", "curvy_wasm_bg.wasm"],
  ["prover", "curvy_prover_bg.wasm"],
]) {
  const entry = await import(resolvePackage(`@0xcurvy/rs-core-wasm/${subpath}`));
  const bytes = await readFile(resolvePackage(`@0xcurvy/rs-core-wasm/${subpath}/${binary}`));
  await entry.default({ module_or_path: bytes });

  if (subpath === "core") {
    // Poseidon over a known pair (the circomlib vector) - a wrong or
    // half-linked binary fails here rather than in a consumer.
    const digest = entry.poseidon(["1", "2"]);
    const expected = "7853200120776062878684798364095072458815029376092732009249414926327459813530";
    if (digest !== expected) throw new Error(`core poseidon returned ${digest}, expected ${expected}`);
    const poseidonVectors = await checkBls12381Core(entry);
    console.log(`${subpath.padEnd(14)} instantiated, ${v4Names.length} v4 exports, run on the committed vectors (${poseidonVectors} Poseidon)`);
  } else {
    // scripts/build.sh npm builds both prover modules with --sparrow,
    // --compact-zkey and --bls12-381 (npm_wasm_options); change this together
    // with that build.
    const features = { compactZkey: true, signetV2: true, sparrow: true, bls12381: true };
    const proof = checkResidentProver(entry, features);
    console.log(`${subpath.padEnd(14)} proved publicSignals=${JSON.stringify(proof.publicSignals)} (self-verified), compact zkey ${proof.compactZkey}, SIGNET v2 ${proof.signetV2}`);
    const suite = await checkSuite(entry, features);
    console.log(`${subpath.padEnd(14)} suite: ${suite.checks} checks, ${JSON.stringify(suite.curves)}, ${suite.snarkjs ? `${suite.verified} proofs verified by snarkjs` : "snarkjs not installed, self-verification only"}`);
  }
}

for (const [subpath, binary] of [
  ["core-threads", "curvy_wasm_bg.wasm"],
  ["prover-threads", "curvy_prover_bg.wasm"],
]) {
  const glue = await readFile(resolvePackage(`@0xcurvy/rs-core-wasm/${subpath}`), "utf8");
  if (!glue.includes("export function initThreadPool")) {
    throw new Error(`${subpath} is missing initThreadPool`);
  }
  if (subpath === "core-threads") {
    for (const name of v4Names) {
      const declaration = /^[A-Z]/.test(name) ? `export class ${name} ` : `export function ${name}(`;
      if (!glue.includes(declaration)) throw new Error(`${subpath} is missing ${name}`);
    }
  }
  if (subpath === "prover-threads") {
    for (const name of ["WasmBls12381WitnessGraph", "WasmBls12381Prover", "WasmBls12381ResidentProver", "WasmBls12381StreamingProver"]) {
      if (!glue.includes(`export class ${name} `)) throw new Error(`${subpath} is missing ${name}`);
    }
  }
  await WebAssembly.compile(await readFile(resolvePackage(`@0xcurvy/rs-core-wasm/${subpath}/${binary}`)));
  console.log(`${subpath.padEnd(14)} compiled`);
}

console.log("npm package smoke test passed");
