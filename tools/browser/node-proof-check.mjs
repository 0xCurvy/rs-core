// Prove the fixtures through a wasm-bindgen prover package in Node.
//
// Usage: node tools/browser/node-proof-check.mjs [path/to/curvy_prover.js]
//        [--compact-zkey] [--signet-v2] [--sparrow] [--bls12-381]
//
// The default is the `scripts/build.sh wasm-nodejs` output. The options say what
// the module was built with, and the check then expects exactly that:
//
//   --compact-zkey  compact zkeys prove, and are otherwise refused
//   --signet-v2     SIGNET version-2 graphs, raw and zstd-compressed, prove, and
//                   are otherwise refused (`--sparrow` implies it)
//   --sparrow       the streaming provers exist and prove
//   --bls12-381     the BLS12-381 classes exist and prove
//
// `checkResidentProver` pins the BN254 fixture's digests and its verifying key
// against the snarkjs export, proves `a=3, b=11` to public signal `33` and shows
// that wrong pins, malformed input and a corrupted proving key are refused.
// `prove` only returns after the proof verifies against the key's own verifying
// key, so a returned bundle is a self-verified proof. `checkSuite` then runs
// proof-suite.mjs over every class the build exports (BN254 and, with
// `--bls12-381`, BLS12-381) and verifies each proof with snarkjs when it is
// installed (verify-proofs.mjs). scripts/lib/smoke-npm.mjs reuses both for the
// portable entry of the packed npm tarball.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { fixture } from './fixture.mjs';
import { MemoryCache, runSuite } from './proof-suite.mjs';
import { verifyProofs } from './verify-proofs.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const testdata = resolve(root, 'crates/prover/testdata');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
// Pinned by crates/prover/tests/prove_verify.rs.
const FIXTURE_VK_DIGEST = 'b550c07c390e3122b682edc04afb8c590bbc66172f19d1a42ac7051f15442838';
const INPUT = JSON.stringify({ a: '3', b: '11' });
// Pinned by crates/prover/testdata/README.md.
const COMPACT_ZKEY_SHA256 = fixture.compactZkeySha256;

// Re-derive the CVYVK digest (crates/prover/src/lib.rs `verifying_key_digest`)
// from the independent snarkjs export of the fixture's verifying key.
function snarkjsVerifyingKeyDigest(vk) {
  const fq = value => {
    let n = BigInt(value);
    const out = Buffer.alloc(32);
    for (let i = 31; i >= 0; i--, n >>= 8n) out[i] = Number(n & 0xffn);
    assert.equal(n, 0n, 'coordinate exceeds 32 bytes');
    return out;
  };
  const g1 = ([x, y, z]) => (assert.equal(z, '1', 'expected an affine G1 point'), Buffer.concat([fq(x), fq(y)]));
  const g2 = ([[x0, x1], [y0, y1], z]) => (assert.deepEqual(z, ['1', '0'], 'expected an affine G2 point'),
    Buffer.concat([fq(x0), fq(x1), fq(y0), fq(y1)]));
  const count = Buffer.alloc(4);
  count.writeUInt32LE(vk.IC.length);
  return sha256(Buffer.concat([Buffer.from('CVYVK\0\0\0', 'latin1'), g1(vk.vk_alpha_1), g2(vk.vk_beta_2),
    g2(vk.vk_gamma_2), g2(vk.vk_delta_2), count, ...vk.IC.map(g1)]));
}

export function checkResidentProver(wasm, { compactZkey = false, signetV2 = false } = {}) {
  assert.equal(typeof wasm.WasmResidentProver, 'function', 'package is missing WasmResidentProver');
  const zkey = readFileSync(resolve(testdata, 'multiplier.zkey'));
  const graph = Buffer.from(fixture.graph, 'base64');
  assert.equal(sha256(zkey), fixture.zkeySha256, 'multiplier.zkey does not match its pin');
  assert.equal(sha256(graph), fixture.graphSha256, 'fixture graph does not match its pin');
  const vk = JSON.parse(readFileSync(resolve(testdata, 'multiplier.vk.json'), 'utf8'));
  assert.equal(snarkjsVerifyingKeyDigest(vk), FIXTURE_VK_DIGEST, 'multiplier.vk.json does not match the pinned digest');

  const prover = new wasm.WasmResidentProver(zkey, fixture.zkeySha256, graph, fixture.graphSha256);
  let bundle;
  try {
    assert.equal(prover.numConstraints, 1);
    assert.equal(prover.numPublic, 1);
    assert.equal(prover.mode, 'resident');
    assert.equal(prover.verifyingKeyDigest, FIXTURE_VK_DIGEST, 'self-verification key differs from the snarkjs export');
    bundle = JSON.parse(prover.prove(INPUT));
    assert.equal(bundle.proof.protocol, 'groth16');
    assert.equal(bundle.proof.curve, 'bn128');
    for (const point of ['pi_a', 'pi_b', 'pi_c']) assert.ok(Array.isArray(bundle.proof[point]), `proof is missing ${point}`);
    assert.deepEqual(bundle.publicSignals, ['33']);
    assert.throws(() => prover.prove('{'), 'malformed input JSON was accepted');
  } finally { prover.free(); }

  assert.throws(() => new wasm.WasmResidentProver(zkey, '00'.repeat(32), graph, fixture.graphSha256).free(),
    'incorrect zkey pin was accepted');
  assert.throws(() => new wasm.WasmResidentProver(zkey, fixture.zkeySha256, graph, '00'.repeat(32)).free(),
    'incorrect graph pin was accepted');

  // Corrupt an interior H-query point (as prove_verify.rs does) and re-pin it,
  // so only parsing or self-verification can stop it. No proof may come back.
  const tampered = Buffer.from(zkey);
  tampered[1044 + 64] ^= 0x01;
  let tamperedProof;
  let tamperedError;
  try {
    const bad = new wasm.WasmResidentProver(tampered, sha256(tampered), graph, fixture.graphSha256);
    try { tamperedProof = bad.prove(INPUT); } finally { bad.free(); }
  } catch (error) { tamperedError = error; }
  assert.equal(tamperedProof, undefined, 'a corrupted proving key produced a proof');
  assert.ok(tamperedError, 'a corrupted proving key was not rejected');

  return { publicSignals: bundle.publicSignals, verifyingKeyDigest: FIXTURE_VK_DIGEST,
    selfVerified: true, corruptedKeyRejected: String(tamperedError.message ?? tamperedError),
    compactZkey: checkCompactZkey(wasm, graph, compactZkey),
    signetV2: checkSignetV2(wasm, zkey, signetV2) };
}

// The fixture's graph transcoded to SIGNET version 2 (`signet transcode
// --version 2 --envelope signet`, then also `--compress zstd`) proves the same
// statement through the resident prover in a build with `signet-v2`, and is
// refused for its body version otherwise.
function checkSignetV2(wasm, zkey, enabled) {
  for (const [form, base64, pin] of [
    ['raw', fixture.graphV2, fixture.graphV2Sha256],
    ['zstd', fixture.graphV2Zstd, fixture.graphV2ZstdSha256],
  ]) {
    const graph = Buffer.from(base64, 'base64');
    assert.equal(sha256(graph), pin, `the ${form} v2 fixture graph does not match its pin`);
    if (!enabled) {
      assert.throws(() => new wasm.WasmResidentProver(zkey, fixture.zkeySha256, graph, pin).free(),
        /format version 2/, `a build without signet-v2 accepted a ${form} v2 graph`);
      continue;
    }
    const prover = new wasm.WasmResidentProver(zkey, fixture.zkeySha256, graph, pin);
    try {
      assert.deepEqual(JSON.parse(prover.prove(INPUT)).publicSignals, ['33'], `${form} v2 graph`);
    } finally { prover.free(); }
  }
  return enabled ? 'proved' : 'refused';
}

// The same constructor takes the compact copy of the fixture under its own pin,
// in a build with `compact-zkey`, and loads the same key from it.
function checkCompactZkey(wasm, graph, enabled) {
  const compact = readFileSync(resolve(testdata, 'multiplier.czkey'));
  assert.equal(sha256(compact), COMPACT_ZKEY_SHA256, 'multiplier.czkey does not match its pin');
  if (!enabled) {
    assert.throws(() => new wasm.WasmResidentProver(compact, COMPACT_ZKEY_SHA256, graph, fixture.graphSha256).free(),
      'a build without compact-zkey accepted a compact zkey');
    return 'refused';
  }
  assert.throws(() => new wasm.WasmResidentProver(compact, fixture.zkeySha256, graph, fixture.graphSha256).free(),
    'a compact zkey was accepted under the raw zkey pin');
  const prover = new wasm.WasmResidentProver(compact, COMPACT_ZKEY_SHA256, graph, fixture.graphSha256);
  try {
    assert.equal(prover.verifyingKeyDigest, FIXTURE_VK_DIGEST, 'the compact zkey loaded a different key');
    assert.deepEqual(JSON.parse(prover.prove(INPUT)).publicSignals, ['33']);
  } finally { prover.free(); }
  return 'proved';
}

/** The files of crates/prover/testdata and an in-memory cache, for `runSuite`. */
export const nodeIo = {
  read: async path => new Uint8Array(readFileSync(resolve(testdata, path))),
  cache: () => new MemoryCache(),
};

/**
 * Run proof-suite.mjs over `wasm` and verify its proofs with snarkjs (see
 * verify-proofs.mjs). `features` are `runSuite`'s.
 */
export async function checkSuite(wasm, features) {
  const suite = await runSuite(wasm, nodeIo, features);
  if (!suite.proofs?.length) throw new Error('the proof suite recorded no proofs');
  const verification = await verifyProofs(suite.proofs);
  return { checks: suite.checks, curves: suite.curves, snarkjs: verification.snarkjs, verified: verification.verified };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2);
  const known = ['--compact-zkey', '--signet-v2', '--sparrow', '--bls12-381'];
  for (const option of args.filter(arg => arg.startsWith('--'))) assert.ok(known.includes(option), `unknown option ${option}`);
  const compactZkey = args.includes('--compact-zkey');
  const sparrow = args.includes('--sparrow');
  const signetV2 = args.includes('--signet-v2') || sparrow;
  const bls12381 = args.includes('--bls12-381');
  const path = args.find(arg => !arg.startsWith('--'));
  const entry = resolve(path ?? resolve(root, 'crates/prover/pkg-node/curvy_prover.js'));
  const wasm = createRequire(import.meta.url)(entry);
  const resident = checkResidentProver(wasm, { compactZkey, signetV2 });
  const suite = await checkSuite(wasm, { compactZkey, signetV2, sparrow, bls12381 });
  console.log(JSON.stringify({ package: entry, ...resident, suite }));
}
