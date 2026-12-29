// Groth16 verification over BLS12-381 for snarkjs JSON artifacts, in BigInt
// arithmetic with no dependency. It is the verifier the suite falls back to when
// snarkjs is not installed, and it is independent of the prover: the verifying
// key, proof and public signals are the JSON snarkjs reads.
//
// The pairing is the ate pairing with G2 untwisted into Fp12 and the final
// exponentiation computed directly. Verifying one proof takes under a second.
//
// Field tower: Fp2 = Fp[u]/(u^2 + 1), Fp6 = Fp2[v]/(v^3 - xi), Fp12 = Fp6[w]/(w^2 - v)
// with xi = 1 + u, so w^6 = xi. G1 is y^2 = x^3 + 4 over Fp and G2 is
// y^2 = x^3 + 4*xi over Fp2.

/** The base-field modulus. */
export const P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
/** The scalar-field modulus, the order of G1, G2 and GT. */
export const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
/** The absolute value of the curve parameter x (which is negative). */
const X_ABS = 0xd201000000010000n;

const mod = (a) => {
  const r = a % P;
  return r < 0n ? r + P : r;
};

function invertFp(a) {
  let [lm, hm] = [1n, 0n];
  let [low, high] = [mod(a), P];
  if (low === 0n) throw new Error("inverse of zero");
  while (low > 1n) {
    const q = high / low;
    [lm, hm] = [hm - lm * q, lm];
    [low, high] = [high - low * q, low];
  }
  return mod(lm);
}

const fp = {
  zero: 0n,
  one: 1n,
  add: (a, b) => mod(a + b),
  sub: (a, b) => mod(a - b),
  neg: (a) => mod(-a),
  mul: (a, b) => mod(a * b),
  sqr: (a) => mod(a * a),
  inv: invertFp,
  eq: (a, b) => a === b,
  isZero: (a) => a === 0n,
};

const fp2 = {
  zero: [0n, 0n],
  one: [1n, 0n],
  add: (a, b) => [mod(a[0] + b[0]), mod(a[1] + b[1])],
  sub: (a, b) => [mod(a[0] - b[0]), mod(a[1] - b[1])],
  neg: (a) => [mod(-a[0]), mod(-a[1])],
  mul(a, b) {
    const t0 = a[0] * b[0];
    const t1 = a[1] * b[1];
    return [mod(t0 - t1), mod((a[0] + a[1]) * (b[0] + b[1]) - t0 - t1)];
  },
  sqr: (a) => fp2.mul(a, a),
  inv(a) {
    const norm = invertFp(a[0] * a[0] + a[1] * a[1]);
    return [mod(a[0] * norm), mod(-a[1] * norm)];
  },
  /** Multiplication by xi = 1 + u. */
  mulXi: (a) => [mod(a[0] - a[1]), mod(a[0] + a[1])],
  eq: (a, b) => a[0] === b[0] && a[1] === b[1],
  isZero: (a) => a[0] === 0n && a[1] === 0n,
};

const fp6 = {
  zero: [fp2.zero, fp2.zero, fp2.zero],
  one: [fp2.one, fp2.zero, fp2.zero],
  add: (a, b) => a.map((value, index) => fp2.add(value, b[index])),
  sub: (a, b) => a.map((value, index) => fp2.sub(value, b[index])),
  neg: (a) => a.map(fp2.neg),
  mul(a, b) {
    const [a0, a1, a2] = a;
    const [b0, b1, b2] = b;
    return [
      fp2.add(fp2.mul(a0, b0), fp2.mulXi(fp2.add(fp2.mul(a1, b2), fp2.mul(a2, b1)))),
      fp2.add(fp2.add(fp2.mul(a0, b1), fp2.mul(a1, b0)), fp2.mulXi(fp2.mul(a2, b2))),
      fp2.add(fp2.add(fp2.mul(a0, b2), fp2.mul(a1, b1)), fp2.mul(a2, b0)),
    ];
  },
  /** Multiplication by v. */
  mulV: ([c0, c1, c2]) => [fp2.mulXi(c2), c0, c1],
  inv([c0, c1, c2]) {
    const t0 = fp2.sub(fp2.sqr(c0), fp2.mulXi(fp2.mul(c1, c2)));
    const t1 = fp2.sub(fp2.mulXi(fp2.sqr(c2)), fp2.mul(c0, c1));
    const t2 = fp2.sub(fp2.sqr(c1), fp2.mul(c0, c2));
    const determinant = fp2.add(
      fp2.mul(c0, t0),
      fp2.mulXi(fp2.add(fp2.mul(c2, t1), fp2.mul(c1, t2))),
    );
    const scale = fp2.inv(determinant);
    return [fp2.mul(t0, scale), fp2.mul(t1, scale), fp2.mul(t2, scale)];
  },
};

const fp12 = {
  one: [fp6.one, fp6.zero],
  mul([a0, a1], [b0, b1]) {
    const t0 = fp6.mul(a0, b0);
    const t1 = fp6.mul(a1, b1);
    const cross = fp6.sub(fp6.sub(fp6.mul(fp6.add(a0, a1), fp6.add(b0, b1)), t0), t1);
    return [fp6.add(t0, fp6.mulV(t1)), cross];
  },
  inv([a0, a1]) {
    const norm = fp6.inv(fp6.sub(fp6.mul(a0, a0), fp6.mulV(fp6.mul(a1, a1))));
    return [fp6.mul(a0, norm), fp6.neg(fp6.mul(a1, norm))];
  },
  /** The conjugate over Fp6, which is the Frobenius map of power 6. */
  conjugate: ([a0, a1]) => [a0, fp6.neg(a1)],
  pow(base, exponent) {
    let result = fp12.one;
    for (const bit of exponent.toString(2)) {
      result = fp12.mul(result, result);
      if (bit === "1") result = fp12.mul(result, base);
    }
    return result;
  },
  eq: (a, b) => JSON.stringify(a, bigintReplacer) === JSON.stringify(b, bigintReplacer),
};

const bigintReplacer = (_, value) => (typeof value === "bigint" ? value.toString() : value);

/** Jacobian arithmetic on y^2 = x^3 + b over the field `F`. */
function curve(F, b) {
  const double = (value) => F.add(value, value);
  const infinity = [F.one, F.one, F.zero];
  const dbl = ([x, y, z]) => {
    if (F.isZero(z)) return [x, y, z];
    const a = F.sqr(x);
    const bb = F.sqr(y);
    const c = F.sqr(bb);
    const d = double(F.sub(F.sub(F.sqr(F.add(x, bb)), a), c));
    const e = F.add(double(a), a);
    const x3 = F.sub(F.sqr(e), double(d));
    const y3 = F.sub(F.mul(e, F.sub(d, x3)), double(double(double(c))));
    return [x3, y3, double(F.mul(y, z))];
  };
  const add = (p, q) => {
    if (F.isZero(p[2])) return q;
    if (F.isZero(q[2])) return p;
    const [x1, y1, z1] = p;
    const [x2, y2, z2] = q;
    const z1z1 = F.sqr(z1);
    const z2z2 = F.sqr(z2);
    const u1 = F.mul(x1, z2z2);
    const u2 = F.mul(x2, z1z1);
    const s1 = F.mul(F.mul(y1, z2), z2z2);
    const s2 = F.mul(F.mul(y2, z1), z1z1);
    const h = F.sub(u2, u1);
    if (F.isZero(h)) return F.eq(s1, s2) ? dbl(p) : infinity;
    const i = F.sqr(double(h));
    const j = F.mul(h, i);
    const r = double(F.sub(s2, s1));
    const v = F.mul(u1, i);
    const x3 = F.sub(F.sub(F.sqr(r), j), double(v));
    const y3 = F.sub(F.mul(r, F.sub(v, x3)), double(F.mul(s1, j)));
    const z3 = F.mul(F.sub(F.sub(F.sqr(F.add(z1, z2)), z1z1), z2z2), h);
    return [x3, y3, z3];
  };
  return {
    fromAffine: ([x, y]) => [x, y, F.one],
    toAffine([x, y, z]) {
      if (F.isZero(z)) return null;
      const zInverse = F.inv(z);
      const zSquared = F.sqr(zInverse);
      return [F.mul(x, zSquared), F.mul(y, F.mul(zSquared, zInverse))];
    },
    add,
    multiply(point, scalar) {
      let result = infinity;
      let addend = point;
      for (let k = scalar; k > 0n; k >>= 1n) {
        if (k & 1n) result = add(result, addend);
        addend = dbl(addend);
      }
      return result;
    },
    isOnCurve: ([x, y]) => F.eq(F.sqr(y), F.add(F.mul(F.sqr(x), x), b)),
    /** True for the identity, whose order divides R. */
    isInSubgroup(point) {
      return F.isZero(this.multiply(this.fromAffine(point), R)[2]);
    },
    negate: ([x, y]) => [x, F.neg(y)],
  };
}

const g1 = curve(fp, 4n);
const g2 = curve(fp2, fp2.mulXi([4n, 0n]));

const XI_INVERSE = fp2.inv([1n, 1n]);

/**
 * The line through `t` with slope `lambda` (both in G2's coordinates), evaluated
 * at the G1 point `p`, as an element of Fp12 after untwisting:
 * `y_p - lambda * x_p / w + (lambda * x_t - y_t) / w^3`.
 */
function line(lambda, t, [xp, yp]) {
  const constant = [[yp, 0n], fp2.zero, fp2.zero];
  const xCoefficient = fp2.neg(fp2.mul(fp2.mul(lambda, XI_INVERSE), [xp, 0n]));
  const yCoefficient = fp2.mul(fp2.sub(fp2.mul(lambda, t[0]), t[1]), XI_INVERSE);
  return [constant, [fp2.zero, yCoefficient, xCoefficient]];
}

/** The Miller function of |x| at `q` (in G2), evaluated at `p` (in G1). */
function millerLoop(p, q) {
  let f = fp12.one;
  let t = q;
  const bits = X_ABS.toString(2);
  for (let index = 1; index < bits.length; index++) {
    const lambdaDouble = fp2.mul(
      fp2.add(fp2.add(fp2.sqr(t[0]), fp2.sqr(t[0])), fp2.sqr(t[0])),
      fp2.inv(fp2.add(t[1], t[1])),
    );
    f = fp12.mul(fp12.mul(f, f), line(lambdaDouble, t, p));
    const x3 = fp2.sub(fp2.sqr(lambdaDouble), fp2.add(t[0], t[0]));
    t = [x3, fp2.sub(fp2.mul(lambdaDouble, fp2.sub(t[0], x3)), t[1])];
    if (bits[index] === "1") {
      const lambdaAdd = fp2.mul(fp2.sub(q[1], t[1]), fp2.inv(fp2.sub(q[0], t[0])));
      f = fp12.mul(f, line(lambdaAdd, t, p));
      const sumX = fp2.sub(fp2.sub(fp2.sqr(lambdaAdd), t[0]), q[0]);
      t = [sumX, fp2.sub(fp2.mul(lambdaAdd, fp2.sub(t[0], sumX)), t[1])];
    }
  }
  return f;
}

const HARD_EXPONENT = (() => {
  const numerator = P ** 4n - P ** 2n + 1n;
  if (numerator % R !== 0n) throw new Error("r does not divide the cyclotomic polynomial");
  return numerator / R;
})();

/** `f ^ ((p^12 - 1) / r)`: the easy part `(p^6 - 1)(p^2 + 1)`, then the hard part. */
function finalExponentiation(f) {
  const easy = fp12.mul(fp12.conjugate(f), fp12.inv(f));
  return fp12.pow(fp12.pow(easy, P * P + 1n), HARD_EXPONENT);
}

/** The product of the pairings of `pairs`, `[[g1Affine, g2Affine], ...]`. */
export function pairingProduct(pairs) {
  let f = fp12.one;
  for (const [p, q] of pairs) f = fp12.mul(f, millerLoop(p, q));
  return finalExponentiation(f);
}

/** The pairing of one G1 point with one G2 point; an element of GT. */
export const pairing = (p, q) => pairingProduct([[p, q]]);

/** Whether two elements of GT are equal. */
export const gtEqual = (a, b) => fp12.eq(a, b);

/** Whether `value` is the identity of GT. */
export const gtIsOne = (value) => fp12.eq(value, fp12.one);

/** The square of an element of GT. */
export const gtSquare = (value) => fp12.mul(value, value);

const decimal = (text) => {
  if (typeof text !== "string" || !/^(0|[1-9][0-9]*)$/.test(text)) {
    throw new Error("expected a canonical decimal string");
  }
  return BigInt(text);
};

const baseElement = (text) => {
  const value = decimal(text);
  if (value >= P) throw new Error("coordinate is not below the base modulus");
  return value;
};

/** A snarkjs G1 point `[x, y, "1"]`, checked to be on the curve. */
export function parseG1(point) {
  if (!Array.isArray(point) || point.length !== 3 || point[2] !== "1") {
    throw new Error("expected an affine G1 point");
  }
  const affine = [baseElement(point[0]), baseElement(point[1])];
  if (!g1.isOnCurve(affine)) throw new Error("G1 point is not on the curve");
  return affine;
}

/** A snarkjs G2 point `[[x0, x1], [y0, y1], ["1", "0"]]`, checked to be on the curve. */
export function parseG2(point) {
  if (!Array.isArray(point) || point.length !== 3 || point[2][0] !== "1" || point[2][1] !== "0") {
    throw new Error("expected an affine G2 point");
  }
  const pair = (value) => [baseElement(value[0]), baseElement(value[1])];
  const affine = [pair(point[0]), pair(point[1])];
  if (!g2.isOnCurve(affine)) throw new Error("G2 point is not on the curve");
  return affine;
}

/** Multiply an affine G1 point by `scalar`; `null` is the identity. */
export function multiplyG1(point, scalar) {
  return g1.toAffine(g1.multiply(g1.fromAffine(point), scalar));
}

export const isInG1Subgroup = (point) => g1.isInSubgroup(point);
export const isInG2Subgroup = (point) => g2.isInSubgroup(point);

/** The sum of two affine G1 points; `null` is the identity. */
export const addG1 = (p, q) => g1.toAffine(g1.add(g1.fromAffine(p), g1.fromAffine(q)));
/** The sum of two affine G2 points; `null` is the identity. */
export const addG2 = (p, q) => g2.toAffine(g2.add(g2.fromAffine(p), g2.fromAffine(q)));
/** The negation of an affine G1 point. */
export const negateG1 = (point) => g1.negate(point);

/** The snarkjs JSON of an affine G1 point; the identity is `["0", "1", "0"]`. */
export const encodeG1 = (point) => (point === null ? ["0", "1", "0"] : [String(point[0]), String(point[1]), "1"]);
/** The snarkjs JSON of an affine G2 point; the identity is `[["0", "0"], ["1", "0"], ["0", "0"]]`. */
export const encodeG2 = (point) =>
  point === null
    ? [["0", "0"], ["1", "0"], ["0", "0"]]
    : [point[0].map(String), point[1].map(String), ["1", "0"]];

/**
 * Verify a snarkjs Groth16 proof over BLS12-381.
 *
 * `vk` is `snarkjs zkey export verificationkey`, `publicSignals` the array
 * `snarkjs groth16 prove` writes and `proof` its proof object. Returns false for a
 * proof that does not satisfy the verification equation; throws for artifacts that
 * are not well-formed BLS12-381 Groth16 data: a point off the curve or outside the
 * prime-order subgroups, a public signal that is not canonical, or a signal count
 * that does not match the key.
 */
export function verifyGroth16(vk, publicSignals, proof) {
  if (vk.protocol !== "groth16" || vk.curve !== "bls12381") throw new Error("not a BLS12-381 Groth16 key");
  if (proof.protocol !== "groth16" || proof.curve !== "bls12381") throw new Error("not a BLS12-381 Groth16 proof");
  const ic = vk.IC.map(parseG1);
  if (publicSignals.length !== vk.nPublic || ic.length !== vk.nPublic + 1) {
    throw new Error("public signal count does not match the verification key");
  }
  const a = parseG1(proof.pi_a);
  const b = parseG2(proof.pi_b);
  const c = parseG1(proof.pi_c);
  if (!isInG1Subgroup(a) || !isInG2Subgroup(b) || !isInG1Subgroup(c)) {
    throw new Error("proof point is outside the prime-order subgroup");
  }
  let accumulator = g1.fromAffine(ic[0]);
  publicSignals.forEach((signal, index) => {
    const scalar = decimal(signal);
    if (scalar >= R) throw new Error("public signal is not below the scalar modulus");
    accumulator = g1.add(accumulator, g1.multiply(g1.fromAffine(ic[index + 1]), scalar));
  });
  const input = g1.toAffine(accumulator);
  if (input === null) throw new Error("the public-input commitment is the identity");
  const alpha = parseG1(vk.vk_alpha_1);
  const result = pairingProduct([
    [a, b],
    [g1.negate(alpha), parseG2(vk.vk_beta_2)],
    [g1.negate(input), parseG2(vk.vk_gamma_2)],
    [g1.negate(c), parseG2(vk.vk_delta_2)],
  ]);
  return gtIsOne(result);
}
