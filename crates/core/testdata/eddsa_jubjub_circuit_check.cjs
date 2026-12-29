// Runs EdDSA-Poseidon test-circuit cases through circom's wasm witness calculator.
//
//   node eddsa_jubjub_circuit_check.cjs <circuit-js-dir> <cases.json> [<stack-dir>]
//
// <circuit-js-dir> is the `eddsa_t_js` directory that
//   circom circuits/test/eddsa_t.circom --wasm --prime bls12381 -l circuits/lib -l params/bls12381
// writes for the curvy-bls12-381-stack circuit (EdDSAPoseidonVerifier with a subgroup check on the public key).
// <cases.json> is an array of {name, expect: "accept" | "reject", input: {publicKey, S, R8, message}} with
// decimal strings. A case is accepted when witness generation finishes and refused when a circuit assertion fails.
// With <stack-dir>, the stack's TypeScript verifySignature must give the same verdict for every case.
//
// Prints one JSON line per case and a summary; exits 1 when any verdict differs from `expect`.
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { pathToFileURL } = require("node:url");

async function main() {
  const [circuitDir, casesPath, stackDir] = process.argv.slice(2);
  if (!circuitDir || !casesPath) {
    console.error("usage: node eddsa_jubjub_circuit_check.cjs <circuit-js-dir> <cases.json> [<stack-dir>]");
    process.exit(2);
  }
  const builder = require(resolve(circuitDir, "witness_calculator.js"));
  const wasm = readFileSync(resolve(circuitDir, "eddsa_t.wasm"));
  const cases = JSON.parse(readFileSync(casesPath, "utf8"));

  let verifySignature = null;
  if (stackDir) {
    ({ verifySignature } = await import(pathToFileURL(resolve(stackDir, "ts/src/eddsa.ts")).href));
  }

  let mismatches = 0;
  let accepted = 0;
  let refused = 0;
  for (const { name, expect, input } of cases) {
    let verdict = "accept";
    let detail = "";
    // A calculator keeps the messages of its failed runs, so each case gets a new one.
    const calculator = await builder(wasm);
    try {
      await calculator.calculateWitness(input, 0);
    } catch (error) {
      if (!/Assert Failed/.test(String(error))) throw error;
      verdict = "reject";
      detail = String(error)
        .split("\n")
        .filter((line) => line.startsWith("Error in template"))
        .map((line) => line.replace("Error in template ", ""))
        .join(" <- ");
    }
    let ts = null;
    if (verifySignature) {
      const point = (p) => p.map(BigInt);
      ts = verifySignature(BigInt(input.message), { R8: point(input.R8), S: BigInt(input.S) }, point(input.publicKey))
        ? "accept"
        : "reject";
    }
    const ok = verdict === expect && (ts === null || ts === verdict);
    if (!ok) mismatches++;
    if (verdict === "accept") accepted++;
    else refused++;
    console.log(JSON.stringify({ name, expect, circuit: verdict, typescript: ts, ok, detail: detail.trim() }));
  }
  console.log(JSON.stringify({ cases: cases.length, accepted, refused, mismatches }));
  process.exit(mismatches === 0 ? 0 : 1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
