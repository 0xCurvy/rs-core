// Verify proofs from proof-suite.mjs against each curve's snarkjs verification
// key with snarkjs, an implementation independent of the prover.
//
// snarkjs is found in the first `tools/*/node_modules` that has it
// (`npm ci --prefix tools/artifacts`). Without it `verifyProofs` returns
// `{ snarkjs: false, verified: 0 }` and the proofs stand on the prover's
// self-verification alone; CURVY_REQUIRE_SNARKJS=1 turns that into an error.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const testdata = resolve(root, 'crates/prover/testdata');
const VERIFICATION_KEYS = {
  bn254: 'multiplier.vk.json',
  'bls12-381': 'bls12-381/fixture.vk.json',
  'bls12-381-large': 'bls12-381/large.vk.json',
};

/** The snarkjs module of the first `tools/*` directory that installed it, or null. */
export function findSnarkjs() {
  const tools = resolve(root, 'tools');
  for (const entry of readdirSync(tools, { withFileTypes: true })) {
    const manifest = resolve(tools, entry.name, 'package.json');
    if (entry.isDirectory() && existsSync(resolve(tools, entry.name, 'node_modules/snarkjs')) && existsSync(manifest)) {
      return createRequire(manifest)('snarkjs');
    }
  }
  return null;
}

/**
 * Verify every proof of `proofs` (the `proofs` of `runSuite`) under the
 * verification key its `key` names (default: its `curve`) and, for each key
 * present, the snarkjs proof committed with its fixture. Throws on a proof that
 * does not verify, or on a missing snarkjs when it is required.
 */
export async function verifyProofs(proofs, { required = process.env.CURVY_REQUIRE_SNARKJS === '1' } = {}) {
  const snarkjs = findSnarkjs();
  if (!snarkjs) {
    if (required) throw new Error('snarkjs is required (CURVY_REQUIRE_SNARKJS=1): run npm ci --prefix tools/artifacts --ignore-scripts');
    console.error('snarkjs is not installed under tools/*/node_modules: proofs rely on the prover\'s self-verification');
    return { snarkjs: false, verified: 0 };
  }
  const keys = new Map();
  const key = (curve) => {
    if (!keys.has(curve)) keys.set(curve, JSON.parse(readFileSync(resolve(testdata, VERIFICATION_KEYS[curve]), 'utf8')));
    return keys.get(curve);
  };
  let verified = 0;
  const verify = async (name, label, proof, publicSignals) => {
    if (!(await snarkjs.groth16.verify(key(name), publicSignals, proof))) {
      throw new Error(`snarkjs did not verify the ${name} proof "${label}"`);
    }
    // The same proof must not verify for other public signals.
    const wrong = [...publicSignals];
    wrong[0] = String(BigInt(wrong[0]) + 1n);
    if (await snarkjs.groth16.verify(key(name), wrong, proof)) {
      throw new Error(`snarkjs verified the ${name} proof "${label}" for altered public signals`);
    }
    verified += 1;
  };
  try {
    const names = new Set(proofs.map((entry) => entry.key ?? entry.curve));
    const committed = { 'bls12-381': ['snarkjs-proof.json', 'snarkjs-public.json'],
      'bls12-381-large': ['large.snarkjs-proof.json', 'large.snarkjs-public.json'] };
    for (const [name, [proofFile, publicFile]] of Object.entries(committed)) {
      if (!names.has(name)) continue;
      const read = (file) => JSON.parse(readFileSync(resolve(testdata, 'bls12-381', file), 'utf8'));
      await verify(name, 'the committed snarkjs proof', read(proofFile), read(publicFile));
    }
    for (const { curve, key: name = curve, label, proof, publicSignals } of proofs) await verify(name, label, proof, publicSignals);
  } finally {
    await terminateCurves();
  }
  return { snarkjs: true, verified };
}

// snarkjs keeps its curve implementations' worker threads alive until they are
// terminated, which would stop the process from exiting. ffjavascript caches
// each curve it builds on `globalThis`.
async function terminateCurves() {
  for (const name of ['curve_bn128', 'curve_bls12381']) await globalThis[name]?.terminate();
}
