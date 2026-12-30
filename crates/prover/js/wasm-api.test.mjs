// The prover classes of a built Node module: parameter checks, circuit inputs as
// bytes and error codes. Skipped unless the module is built:
//
//   scripts/build.sh wasm-nodejs --sparrow --bls12-381 --compact-zkey
//
// CURVY_PROVER_WASM_NODE names another `pkg-node` directory.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const packageDir = resolve(
  process.env.CURVY_PROVER_WASM_NODE ?? fileURLToPath(new URL("../pkg-node", import.meta.url)),
);
const entry = resolve(packageDir, "curvy_prover.js");
const wasm = existsSync(entry) ? createRequire(import.meta.url)(entry) : null;
const skip = !wasm?.WasmBls12381StreamingProver && "no Node module with SPARROW and BLS12-381";

const file = (name) => new Uint8Array(readFileSync(new URL(`../testdata/${name}`, import.meta.url)));
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const utf8 = (text) => new TextEncoder().encode(text);

const INPUT = '{"x":"3","y":"11"}';

function fixture() {
  const zkey = file("bls12-381/fixture.zkey");
  const graph = file("bls12-381/fixture.graph.v1.bin");
  return { zkey, graph, zkeyPin: sha256(zkey), graphPin: sha256(graph) };
}

function throwsCode(call, code, message) {
  assert.throws(call, (error) => {
    assert.ok(error instanceof Error, `${error} is not an Error`);
    assert.equal(error.code, code, error.message);
    if (message) assert.match(error.message, message);
    return true;
  });
}

function streaming() {
  const { zkey, graph, zkeyPin, graphPin } = fixture();
  return { zkey, prover: new wasm.WasmBls12381StreamingProver(graph, graphPin, zkeyPin, false) };
}

// Proves with the whole-file two-pass protocol.
function streamProof(prover, zkey, input) {
  if (!prover.zkeyAuthenticated) {
    prover.authenticateZkeyChunk(zkey);
    prover.finishZkeyAuthentication();
  }
  prover.beginProof(input);
  const view = new DataView(zkey.buffer, zkey.byteOffset, zkey.byteLength);
  prover.beginZkey(zkey.subarray(0, 12));
  let offset = 12;
  for (let section = view.getUint32(8, true); section > 0; section -= 1) {
    const length = Number(view.getBigUint64(offset + 4, true));
    prover.beginZkeySection(zkey.subarray(offset, offset + 12));
    prover.pushZkeySectionChunk(zkey.subarray(offset + 12, offset + 12 + length));
    prover.endZkeySection();
    offset += 12 + length;
  }
  return JSON.parse(prover.finishProof());
}

test("the circuit input is a string or its UTF-8 bytes", { skip }, () => {
  const { zkey, graph, zkeyPin, graphPin } = fixture();
  const witness = new wasm.WasmBls12381WitnessGraph(graph, graphPin, false);
  const resident = new wasm.WasmBls12381ResidentProver(zkey, zkeyPin, graph, graphPin);
  const bytes = utf8(INPUT);
  const before = bytes.slice();

  assert.equal(witness.calculate(bytes), witness.calculate(INPUT));
  const assignment = JSON.parse(witness.calculate(INPUT));
  assert.equal(assignment[0], "1");
  const packed = witness.calculatePacked(bytes);
  assert.equal(packed.length, 32 * assignment.length);
  assert.deepEqual(
    assignment.map((_, index) =>
      BigInt(`0x${Buffer.from(packed.subarray(32 * index, 32 * (index + 1))).toString("hex")}`).toString(),
    ),
    assignment,
  );

  const proved = JSON.parse(resident.prove(bytes));
  assert.deepEqual(proved.publicSignals, JSON.parse(resident.prove(INPUT)).publicSignals);
  const session = streaming();
  const streamed = streamProof(session.prover, session.zkey, bytes);
  assert.deepEqual(streamed.publicSignals, proved.publicSignals);
  assert.equal(streamed.verifyingKeyDigest, resident.verifyingKeyDigest);
  assert.equal(session.prover.verifyingKeyDigest, resident.verifyingKeyDigest);
  assert.deepEqual(bytes, before, "the caller's array is unchanged");
});

test("any other circuit input is an Error", { skip }, () => {
  const { graph, graphPin } = fixture();
  const witness = new wasm.WasmBls12381WitnessGraph(graph, graphPin, false);
  const detached = utf8(INPUT);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  for (const input of [12345, null, undefined, {}, [123, 125], new String(INPUT)]) {
    throwsCode(() => witness.calculate(input), "invalid-argument", /string or a Uint8Array/);
  }
  throwsCode(() => witness.calculate(detached), "invalid-argument", /detached/);
  throwsCode(() => witness.calculate(Uint8Array.of(0x7b, 0xff, 0x7d)), "invalid-input", /UTF-8/);
  // The module still allocates.
  assert.equal(witness.calculate(INPUT), witness.calculate(utf8(INPUT)));
});

test("parameters of the wrong type are refused", { skip }, () => {
  const { zkey, graph, zkeyPin, graphPin } = fixture();
  const argument = (call) => throwsCode(call, "invalid-argument");
  const detached = zkey.slice();
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  for (const Prover of [wasm.WasmProver, wasm.WasmBls12381Prover]) {
    argument(() => new Prover(zkey, 12345));
    argument(() => new Prover("not bytes", zkeyPin));
    argument(() => new Prover({ length: 8_000_000 }, zkeyPin));
    argument(() => new Prover(detached, zkeyPin));
  }
  for (const Graph of [wasm.WasmWitnessGraph, wasm.WasmBls12381WitnessGraph]) {
    argument(() => new Graph(graph, graphPin, "false"));
    argument(() => new Graph(graph, 1, false));
    argument(() => new Graph([1, 2, 3], graphPin, false));
  }
  for (const Resident of [wasm.WasmResidentProver, wasm.WasmBls12381ResidentProver]) {
    argument(() => new Resident(zkey, zkeyPin, graph, {}));
    argument(() => new Resident("zkey", zkeyPin, graph, graphPin));
  }
  for (const Streaming of [wasm.WasmStreamingProver, wasm.WasmBls12381StreamingProver]) {
    argument(() => new Streaming(graph, graphPin, zkeyPin, "false"));
    argument(() => new Streaming("graph", graphPin, zkeyPin, false));
  }
  const { prover } = streaming();
  argument(() => prover.authenticateZkeyChunk("bytes"));
  argument(() => prover.pushZkeySectionChunk({ length: 4 }));
});

test("errors carry a code, and a missing input its signal", { skip }, () => {
  const { zkey, graph, zkeyPin, graphPin } = fixture();
  const resident = new wasm.WasmBls12381ResidentProver(zkey, zkeyPin, graph, graphPin);
  assert.throws(
    () => resident.prove('{"x":"3"}'),
    (error) => error.code === "missing-input" && /^0x[0-9a-f]{16}$/.test(error.signal),
  );
  throwsCode(() => resident.prove('{"x":"3","y":"11","z":"1"}'), "invalid-input");
  throwsCode(() => resident.prove("{"), "invalid-input");
  throwsCode(() => new wasm.WasmBls12381Prover(zkey, "00".repeat(32)), "artifact-mismatch");
  const broken = zkey.slice(0, -1);
  throwsCode(() => new wasm.WasmBls12381Prover(broken, sha256(broken)), "invalid-key");
  throwsCode(() => new wasm.WasmBls12381WitnessGraph(zkey, zkeyPin, false), "invalid-graph");
  const prover = new wasm.WasmBls12381Prover(zkey, zkeyPin);
  throwsCode(() => prover.prove(new Uint8Array(8)), "invalid-witness");
  const session = streaming();
  throwsCode(() => session.prover.finishProof(), "invalid-state");
  throwsCode(() => session.prover.beginProof(INPUT), "invalid-state");
});
