// Records what circom's WASM witness calculator computes for every graph
// operation on edge values, over both fields, into `bn254.txt` and
// `bls12-381.txt`. Needs circom 2.2.3 on PATH.
//
//   node generate.mjs <empty scratch directory>

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const scratch = resolve(process.argv[2]);

// Graph operation name and the circom expression over `a` and `b` it stands for.
const OPERATIONS = [
  ["mul", "a * b"],
  ["add", "a + b"],
  ["sub", "a - b"],
  ["eq", "a == b"],
  ["neq", "a != b"],
  ["lt", "a < b"],
  ["gt", "a > b"],
  ["leq", "a <= b"],
  ["geq", "a >= b"],
  ["lor", "a || b"],
  ["shl", "a << b"],
  ["shr", "a >> b"],
  ["band", "a & b"],
  ["neg", "-a"],
  ["inv", "1 / a"],
  ["div", "a / b"],
  ["mod", "a % b"],
  ["pow", "a ** b"],
  ["land", "a && b"],
  ["idiv", "a \\ b"],
  ["bxor", "a ^ b"],
  ["bor", "a | b"],
];

const FIELDS = [
  ["bn254", "bn128", 21888242871839275222246405745257275088548364400416034343698204186575808495617n],
  ["bls12-381", "bls12381", 52435875175126190479447740508185965837690552500527637822603658699938581184513n],
];

const operands = (p) => [
  0n, 1n, 2n, 3n, 253n, 254n, 255n, 256n,
  p - 1n, p - 2n, p - 254n, p - 255n, p - 256n,
  (p - 1n) / 2n, (p + 1n) / 2n, (1n << 200n) + 12345n,
];

async function calculator(prime, name, expression) {
  const directory = join(scratch, prime, name);
  mkdirSync(directory, { recursive: true });
  const source = join(directory, "op.circom");
  writeFileSync(
    source,
    `pragma circom 2.2.3;
template Op() {
    signal input a;
    signal input b;
    signal output out;
    out <-- ${expression};
}
component main = Op();
`,
  );
  execFileSync("circom", [source, "--wasm", "--prime", prime, "-o", directory], { stdio: "pipe" });
  const build = require(join(directory, "op_js", "witness_calculator.js"));
  return build(readFileSync(join(directory, "op_js", "op.wasm")));
}

for (const [file, prime, p] of FIELDS) {
  const values = operands(p);
  const lines = [values.map((value) => value.toString(16)).join(" ")];
  for (const [name, expression] of OPERATIONS) {
    const witness = await calculator(prime, name, expression);
    const results = [];
    for (const a of values) {
      for (const b of values) {
        try {
          // Signal 1 is the output.
          results.push((await witness.calculateWitness({ a, b }, false))[1].toString(16));
        } catch {
          results.push("trap");
        }
      }
    }
    lines.push(`${name} ${results.join(" ")}`);
  }
  writeFileSync(join(here, `${file}.txt`), `${lines.join("\n")}\n`);
}
