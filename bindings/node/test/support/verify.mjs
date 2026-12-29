// Verify BLS12-381 Groth16 proofs under the committed verification key.
//
// snarkjs is used when it resolves from an installed `tools/*/node_modules`
// (`npm ci --prefix tools/artifacts`). Without it the proofs are verified by
// the pure-JavaScript verifier in `groth16-bls12-381.mjs`, which checks the
// same pairing equation from the same JSON.
import assert from "node:assert/strict";

import { bls12381 } from "./fixtures.mjs";
import { R, verifyGroth16 } from "./groth16-bls12-381.mjs";

const toolsVerifier = new URL("../../../../tools/browser/verify-proofs.mjs", import.meta.url);

async function loadSnarkjsVerifier() {
  try {
    const verifier = await import(toolsVerifier);
    return verifier.findSnarkjs() ? verifier : null;
  } catch (error) {
    if (error?.code === "ERR_MODULE_NOT_FOUND") return null;
    throw error;
  }
}

/** Which verifier `verifyBls12381Proofs` uses here: "snarkjs" or "built-in". */
export async function verifierName() {
  return (await loadSnarkjsVerifier()) ? "snarkjs" : "built-in";
}

/** The installed snarkjs module, or null. Call `releaseSnarkjs` when done with it. */
export async function installedSnarkjs() {
  return (await loadSnarkjsVerifier())?.findSnarkjs() ?? null;
}

/** Stop the worker threads snarkjs starts for its curves, which would keep the process alive. */
export async function releaseSnarkjs() {
  for (const name of ["curve_bn128", "curve_bls12381"]) await globalThis[name]?.terminate();
}

/**
 * Verify each `{ label, proof, publicSignals }` (objects parsed from the prover's
 * JSON) under the fixture's verification key, and check that none verifies for
 * altered public signals. Returns the verifier's name. Throws on a proof that
 * does not verify.
 */
export async function verifyBls12381Proofs(entries) {
  const snarkjs = await loadSnarkjsVerifier();
  if (snarkjs) {
    const result = await snarkjs.verifyProofs(
      entries.map(({ label, proof, publicSignals }) => ({ curve: "bls12-381", label, proof, publicSignals })),
      { required: true },
    );
    // The committed snarkjs proof is verified along with the entries.
    assert.deepEqual(result, { snarkjs: true, verified: entries.length + 1 });
    return "snarkjs";
  }
  for (const { label, proof, publicSignals } of entries) {
    assert.equal(verifyGroth16(bls12381.verificationKey, publicSignals, proof), true, `${label} verifies`);
    const altered = [...publicSignals];
    altered[0] = String((BigInt(altered[0]) + 1n) % R);
    assert.equal(verifyGroth16(bls12381.verificationKey, altered, proof), false, `${label} fails for altered signals`);
  }
  return "built-in";
}
