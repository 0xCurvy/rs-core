// The built-in BLS12-381 Groth16 verifier, against the proof snarkjs 0.7.6 wrote
// for the committed fixture and, when snarkjs is installed, against snarkjs.
import assert from "node:assert/strict";
import test from "node:test";

import { bls12381 } from "./support/fixtures.mjs";
import {
  P,
  R,
  addG1,
  addG2,
  encodeG1,
  encodeG2,
  gtEqual,
  gtIsOne,
  gtSquare,
  isInG1Subgroup,
  isInG2Subgroup,
  multiplyG1,
  negateG1,
  pairing,
  parseG1,
  parseG2,
  verifyGroth16,
} from "./support/groth16-bls12-381.mjs";
import { installedSnarkjs, releaseSnarkjs } from "./support/verify.mjs";

const { verificationKey, committedProof, committedPublicSignals } = bls12381;

/** `(0, 2)`: a point of order 3 on `y^2 = x^3 + 4`, outside the prime-order subgroup of G1. */
const G1_ORDER_3 = [0n, 2n];
/** A point of order 13 on G2's curve over Fp2, outside the prime-order subgroup of G2. */
const G2_ORDER_13 = [
  [
    654115172167254854880473703159767667527617411892918912559301152249096661892739681268701363762275051956933516574914n,
    485422368195650500462972961942167597699590819421220355190285928174498946144358229269821563230511911861027655320740n,
  ],
  [
    1188576806010981486325958446263868805230438274223762793252722025859445139800677423434742712951019900016742740918515n,
    1257277469873155300280613159670550602126596554644374181941954712969117070093954708625959051399974512293142570421278n,
  ],
];

test("accepts the committed snarkjs proof and rejects altered signals and proofs", () => {
  assert.equal(verifyGroth16(verificationKey, committedPublicSignals, committedProof), true);

  for (const index of committedPublicSignals.keys()) {
    const altered = [...committedPublicSignals];
    altered[index] = String(BigInt(altered[index]) + 1n);
    assert.equal(verifyGroth16(verificationKey, altered, committedProof), false, `signal ${index}`);
  }

  // Another valid G1 point in the place of A, and a swapped C.
  const alpha = verificationKey.vk_alpha_1;
  assert.equal(verifyGroth16(verificationKey, committedPublicSignals, { ...committedProof, pi_a: alpha }), false);
  assert.equal(
    verifyGroth16(verificationKey, committedPublicSignals, { ...committedProof, pi_c: committedProof.pi_a }),
    false,
  );
});

test("refuses artifacts that are not well-formed BLS12-381 Groth16 data", () => {
  const refuse = (vk, signals, proof, pattern) =>
    assert.throws(() => verifyGroth16(vk, signals, proof), pattern);
  refuse(verificationKey, committedPublicSignals.slice(1), committedProof, /signal count/);
  refuse(verificationKey, [...committedPublicSignals.slice(0, 2), String(R)], committedProof, /scalar modulus/);
  refuse(verificationKey, [...committedPublicSignals.slice(0, 2), "011"], committedProof, /canonical decimal/);
  refuse({ ...verificationKey, curve: "bn128" }, committedPublicSignals, committedProof, /BLS12-381 Groth16 key/);
  refuse(verificationKey, committedPublicSignals, { ...committedProof, curve: "bn128" }, /BLS12-381 Groth16 proof/);
  const [x, y, z] = committedProof.pi_a;
  refuse(
    verificationKey,
    committedPublicSignals,
    { ...committedProof, pi_a: [x, String((BigInt(y) + 1n) % P), z] },
    /not on the curve/,
  );
  refuse(
    verificationKey,
    committedPublicSignals,
    { ...committedProof, pi_a: [String(P), y, z] },
    /below the base modulus/,
  );
  // A G2 point whose y has been moved off the curve.
  const [bx, [by0, by1], bz] = committedProof.pi_b;
  refuse(
    verificationKey,
    committedPublicSignals,
    { ...committedProof, pi_b: [bx, [String((BigInt(by0) + 1n) % P), by1], bz] },
    /G2 point is not on the curve/,
  );
});

test("refuses a proof point outside the prime-order subgroup, in each position", () => {
  const [a, b, c] = [parseG1(committedProof.pi_a), parseG2(committedProof.pi_b), parseG1(committedProof.pi_c)];
  // The torsion points are on their curves; only the subgroup check can refuse them.
  assert.equal(isInG1Subgroup(G1_ORDER_3), false);
  assert.equal(isInG2Subgroup(G2_ORDER_13), false);
  assert.deepEqual(parseG1(encodeG1(G1_ORDER_3)), G1_ORDER_3);
  assert.deepEqual(parseG2(encodeG2(G2_ORDER_13)), G2_ORDER_13);

  const shifted = {
    pi_a: encodeG1(addG1(a, G1_ORDER_3)),
    pi_b: encodeG2(addG2(b, G2_ORDER_13)),
    pi_c: encodeG1(addG1(c, G1_ORDER_3)),
  };
  assert.equal(isInG1Subgroup(parseG1(shifted.pi_a)), false);
  assert.equal(isInG2Subgroup(parseG2(shifted.pi_b)), false);
  assert.equal(isInG1Subgroup(parseG1(shifted.pi_c)), false);
  for (const [position, point] of Object.entries(shifted)) {
    assert.throws(
      () => verifyGroth16(verificationKey, committedPublicSignals, { ...committedProof, [position]: point }),
      /outside the prime-order subgroup/,
      position,
    );
  }
  // Each of the three together with the proof's other points, which are valid.
  assert.equal(verifyGroth16(verificationKey, committedPublicSignals, committedProof), true);
});

/** Where a point is read: the proof's three and the key's seven. */
const positions = [
  ["pi_a", "G1", (vk, proof, point) => [vk, { ...proof, pi_a: point }]],
  ["pi_b", "G2", (vk, proof, point) => [vk, { ...proof, pi_b: point }]],
  ["pi_c", "G1", (vk, proof, point) => [vk, { ...proof, pi_c: point }]],
  ["vk_alpha_1", "G1", (vk, proof, point) => [{ ...vk, vk_alpha_1: point }, proof]],
  ["vk_beta_2", "G2", (vk, proof, point) => [{ ...vk, vk_beta_2: point }, proof]],
  ["vk_gamma_2", "G2", (vk, proof, point) => [{ ...vk, vk_gamma_2: point }, proof]],
  ["vk_delta_2", "G2", (vk, proof, point) => [{ ...vk, vk_delta_2: point }, proof]],
  ...verificationKey.IC.map((_, index) => [
    `IC[${index}]`,
    "G1",
    (vk, proof, point) => [{ ...vk, IC: vk.IC.map((entry, at) => (at === index ? point : entry)) }, proof],
  ]),
];

test("refuses the point at infinity in every position", () => {
  const infinities = {
    G1: [encodeG1(null), ["0", "0", "0"], ["0", "0", "1"]],
    G2: [encodeG2(null), [["0", "0"], ["0", "0"], ["0", "0"]], [["0", "0"], ["0", "0"], ["1", "0"]]],
  };
  assert.equal(positions.length, 7 + verificationKey.IC.length);
  for (const [position, group, place] of positions) {
    for (const infinity of infinities[group]) {
      const [vk, proof] = place(verificationKey, committedProof, infinity);
      assert.throws(
        () => verifyGroth16(vk, committedPublicSignals, proof),
        new RegExp(`expected an affine ${group} point|${group} point is not on the curve`),
        `${position} = ${JSON.stringify(infinity)}`,
      );
    }
  }
});

test("a point is affine: its last coordinate is exactly 1", () => {
  const lastCoordinates = {
    G1: ["0", "2", "00", "-1", "1.0", 1, null],
    G2: [["0", "0"], ["2", "0"], ["1", "1"], ["0", "1"], ["01", "0"], ["1"], "1"],
  };
  const read = { pi_a: committedProof.pi_a, pi_b: committedProof.pi_b, pi_c: committedProof.pi_c };
  for (const [position, group, place] of positions) {
    const point = position.startsWith("pi_")
      ? read[position]
      : position.startsWith("IC")
        ? verificationKey.IC[Number(position.slice(3, -1))]
        : verificationKey[position];
    for (const last of lastCoordinates[group]) {
      const [vk, proof] = place(verificationKey, committedProof, [...point.slice(0, 2), last]);
      assert.throws(
        () => verifyGroth16(vk, committedPublicSignals, proof),
        new RegExp(`expected an affine ${group} point`),
        `${position} with last coordinate ${JSON.stringify(last)}`,
      );
    }
    // A coordinate pair alone is not a point either.
    const [vk, proof] = place(verificationKey, committedProof, point.slice(0, 2));
    assert.throws(() => verifyGroth16(vk, committedPublicSignals, proof), new RegExp(`expected an affine ${group} point`), position);
  }
});

test("refuses a key whose public-input commitment is the identity", () => {
  // IC[0] = -(sum of signal_i * IC[i]) makes the commitment the identity.
  const terms = committedPublicSignals.map((signal, index) =>
    multiplyG1(parseG1(verificationKey.IC[index + 1]), BigInt(signal)),
  );
  assert.ok(terms.every((term) => term !== null));
  const initial = negateG1(terms.reduce(addG1));
  const vk = { ...verificationKey, IC: [encodeG1(initial), ...verificationKey.IC.slice(1)] };
  assert.throws(
    () => verifyGroth16(vk, committedPublicSignals, committedProof),
    /public-input commitment is the identity/,
  );
  // The same key is fine for other signals.
  const other = [...committedPublicSignals];
  other[1] = "41";
  assert.equal(verifyGroth16(vk, other, committedProof), false);
});

test("the pairing is bilinear and non-degenerate on the key's points", () => {
  const alpha = parseG1(verificationKey.vk_alpha_1);
  const beta = parseG2(verificationKey.vk_beta_2);
  const base = pairing(alpha, beta);
  assert.equal(gtIsOne(base), false);
  assert.equal(gtIsOne(gtSquare(base)), false);
  assert.equal(gtEqual(pairing(multiplyG1(alpha, 2n), beta), gtSquare(base)), true);
  assert.equal(gtEqual(pairing(multiplyG1(alpha, 3n), beta), gtSquare(base)), false);
  // The key's points lie in the prime-order subgroups.
  assert.equal(isInG1Subgroup(alpha), true);
  assert.equal(isInG2Subgroup(beta), true);
});

test("the built-in verifier agrees with snarkjs when it is installed", async (t) => {
  const snarkjs = await installedSnarkjs();
  if (!snarkjs) return t.skip("snarkjs is not installed under tools/*/node_modules");
  try {
    const altered = [...committedPublicSignals];
    altered[1] = "41";
    for (const [signals, proof] of [
      [committedPublicSignals, committedProof],
      [altered, committedProof],
      [committedPublicSignals, { ...committedProof, pi_c: committedProof.pi_a }],
    ]) {
      assert.equal(
        verifyGroth16(verificationKey, signals, proof),
        await snarkjs.groth16.verify(verificationKey, signals, proof),
      );
    }
  } finally {
    await releaseSnarkjs();
  }
});
