// The BLS12-381 calldata binding against the vectors committed with curvy-core
// (`bls12_381_calldata_vectors.json`, computed from the definitions by a
// standalone Python model), and the refusals at its boundary.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import test from "node:test";

import { BLS12_381_MODULUS, BN254_MODULUS, coreTestdata, packFields, readJson } from "./support/fixtures.mjs";

const binding = createRequire(import.meta.url)("../index.js");

const vectors = readJson(resolve(coreTestdata, "bls12_381_calldata_vectors.json"));

const invalidArg = (pattern) => (error) => error.code === "InvalidArg" && pattern.test(error.message);
const modulus = String(BLS12_381_MODULUS);

test("exports the BLS12-381 calldata binding and no BLS12-381 tree", () => {
  for (const name of ["bls12381BindCalldata", "bls12381BindCalldataPacked"]) {
    assert.equal(typeof binding[name], "function", name);
  }
  assert.equal(binding.Bls12381IndexedMerkleTree, undefined);
  assert.equal(binding.Bls12381NotesFrontier, undefined);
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

test("decimal words are canonical and below the modulus, never reduced", () => {
  const refused = [
    ["the modulus", modulus, /greater than or equal to the field modulus/],
    ["the modulus plus one", String(BLS12_381_MODULUS + 1n), /greater than or equal to the field modulus/],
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
    assert.throws(() => binding.bls12381BindCalldata(JSON.stringify([value])), invalidArg(pattern), name);
  }
  // A JSON number or a non-array is the wrong shape, not a decimal.
  for (const json of ["[1]", '{"0":"1"}', '"1"', "[null]", "not json"]) {
    assert.throws(() => binding.bls12381BindCalldata(json), invalidArg(/JSON array of decimal strings/), json);
  }
  const largest = String(BLS12_381_MODULUS - 1n);
  assert.equal(binding.bls12381BindCalldata(JSON.stringify([largest])).y, largest);
});

test("packed words are 32-byte canonical values below the modulus", () => {
  for (const bad of [BLS12_381_MODULUS, BLS12_381_MODULUS + 1n, 2n ** 256n - 1n]) {
    assert.throws(() => binding.bls12381BindCalldataPacked(packFields([bad])), invalidArg(/packed element 0 is not canonical/), String(bad));
  }
  for (const length of [1, 31, 33, 63, 65]) {
    assert.throws(() => binding.bls12381BindCalldataPacked(Buffer.alloc(length)), invalidArg(/not a multiple of 32/), `${length} bytes`);
  }
  assert.throws(() => binding.bls12381BindCalldataPacked(Buffer.alloc(0)), invalidArg(/at least one word/));
});

test("the two fields accept their own ranges", () => {
  // The BN254 modulus is a BLS12-381 field element and the BN254 export refuses
  // it.
  const bn254Modulus = String(BN254_MODULUS);
  assert.equal(binding.bls12381BindCalldata(JSON.stringify([bn254Modulus])).y, bn254Modulus);
  assert.throws(() => binding.bindCalldata(JSON.stringify([bn254Modulus])), /modulus/);
});
