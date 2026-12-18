// Writes eddsa_jubjub_vectors.json: EdDSA-Poseidon over Jubjub vectors for tests/eddsa_jubjub.rs.
//
//   node eddsa_jubjub_vectors.mjs <stack-dir> <out.json>
//
// <stack-dir> is a checkout of the curvy-bls12-381-stack repository (read only; its node_modules must exist).
// Inputs and how they are used:
//   vectors/eddsa_ts.json                the stack's 8 seed signatures, copied as they are;
//   six extra (seed, message) pairs      signed here with the stack's ts/src/eddsa.ts, each verified with its
//                                        verifySignature before it is written;
//   vectors/frost_signatures.json and    group signatures, copied as they are, with the stack's
//   vectors/frost_curvy_signatures.json  expectCircuit verdict as `verifies`;
//   six (secret scalar, message) pairs   signed here with the nonce construction of the scalar-backed signer
//                                        (HMAC-SHA512 from node:crypto, then the stack's jubjub.ts and poseidon.ts).
// Point encodings come from @noble/curves (ts/src/jubjub.ts `encode`, Zcash 32-byte form). `signature` is the
// 64-byte form: the R8 encoding followed by S as 32 little-endian bytes.
//
// The stack's xcheck binary (`xcheck eddsa params/bls12381/poseidon.json <file>`) recomputes the public key, R8 and
// S of every seedSignatures entry with arkworks, light-poseidon and RustCrypto BLAKE2b.
import { createHmac } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [stackDir, outPath] = process.argv.slice(2);
if (!stackDir || !outPath) {
  console.error("usage: node eddsa_jubjub_vectors.mjs <stack-dir> <out.json>");
  process.exit(2);
}
const root = resolve(stackDir);
const load = (path) => import(pathToFileURL(`${root}/${path}`).href);
const { encode, mulBase, FIELD, ORDER } = await load("ts/src/jubjub.ts");
const { derivePublicKey, deriveSecretScalar, poseidon, signMessage, verifySignature } = await load("ts/src/eddsa.ts");
const readJson = (path) => JSON.parse(readFileSync(`${root}/${path}`, "utf8"));

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const point = ([x, y]) => ({ x: x.toString(), y: y.toString(), encoding: hex(encode([x, y])) });
const sLe = (s) => {
  const out = new Uint8Array(32);
  let v = s;
  for (let i = 0; i < 32; i++, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
};
const signatureBytes = (r8, s) => hex([...encode(r8), ...sLe(s)]);

const seedEntry = (source, seedHex, message, expected) => {
  const seed = Uint8Array.from(Buffer.from(seedHex, "hex"));
  const publicKey = derivePublicKey(seed);
  const { R8, S } = signMessage(seed, message);
  if (!verifySignature(message, { R8, S }, publicKey)) throw new Error(`signature for ${seedHex} does not verify`);
  if (expected) {
    const same =
      expected.publicKey.every((v, i) => BigInt(v) === publicKey[i]) &&
      expected.R8.every((v, i) => BigInt(v) === R8[i]) &&
      BigInt(expected.S) === S;
    if (!same) throw new Error(`${source}: stored signature differs from the recomputed one`);
  }
  return {
    source,
    seed: seedHex,
    message: message.toString(),
    publicKey: point(publicKey),
    R8: point(R8),
    S: S.toString(),
    signature: signatureBytes(R8, S),
  };
};

const seedSignatures = readJson("vectors/eddsa_ts.json").map((v) =>
  seedEntry("vectors/eddsa_ts.json", v.seed, BigInt(v.message), v),
);

const rep = (byte) => byte.repeat(32);
const counting = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, "0")).join("");
const extra = [
  [rep("00"), 0n],
  [rep("ff"), FIELD - 1n],
  [`${rep("00").slice(2)}01`, 1n],
  [counting, 1n << 254n],
  [rep("a5"), FIELD - 1n],
  [`80${rep("00").slice(2)}`, 1n << 64n],
];
for (const [seed, message] of extra) seedSignatures.push(seedEntry("extra", seed, message));

const groupSignatures = [];
for (const file of ["vectors/frost_signatures.json", "vectors/frost_curvy_signatures.json"]) {
  for (const v of readJson(file)) {
    const r8 = v.R8.map(BigInt);
    const s = BigInt(v.S);
    const publicKey = v.publicKey.map(BigInt);
    const verifies = verifySignature(BigInt(v.message), { R8: r8, S: s }, publicKey);
    if (verifies !== (v.expectCircuit === "accept")) throw new Error(`${file}: verdict differs from expectCircuit`);
    groupSignatures.push({
      source: file,
      scheme: v.scheme,
      keys: v.keys,
      message: v.message,
      publicKey: point(publicKey),
      R8: point(r8),
      S: s.toString(),
      verifies,
      signature: signatureBytes(r8, s),
    });
  }
}

// Scalar-backed signer: n = LE(HMAC-SHA512(LE32(s), LABEL ‖ LE32(A.x) ‖ LE32(A.y) ‖ LE32(M) ‖ BE4(counter))) mod l for
// the first counter whose digest is below the largest multiple of l that fits in 512 bits and whose residue is not 0.
const LABEL = Buffer.from("CURVY_JUBJUB_SCALAR_NONCE_V1");
const NONCE_LIMIT = ((1n << 512n) / ORDER) * ORDER;
const le = (bytes) => BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);
const le32 = (v) => Buffer.from(sLe(v));
const scalarEntry = (secret, message) => {
  const A = mulBase(secret);
  for (let counter = 0; ; counter++) {
    const ctr = Buffer.alloc(4);
    ctr.writeUInt32BE(counter);
    const mac = createHmac("sha512", le32(secret))
      .update(LABEL)
      .update(le32(A[0]))
      .update(le32(A[1]))
      .update(le32(message))
      .update(ctr)
      .digest();
    const n = le(mac);
    if (n >= NONCE_LIMIT || n % ORDER === 0n) continue;
    const r = n % ORDER;
    const R8 = mulBase(r);
    const challenge = (8n * poseidon.hash([R8[0], R8[1], A[0], A[1], message])) % ORDER;
    const S = (r + challenge * secret) % ORDER;
    if (!verifySignature(message, { R8, S }, A)) throw new Error(`scalar signature for ${secret} does not verify`);
    return {
      secret: secret.toString(),
      message: message.toString(),
      publicKey: point(A),
      nonceCounter: counter,
      nonceHmacSha512: hex(mac),
      nonce: r.toString(),
      R8: point(R8),
      challenge: challenge.toString(),
      S: S.toString(),
      signature: signatureBytes(R8, S),
    };
  }
};
const seedOne = Uint8Array.from(Buffer.from(seedSignatures[0].seed, "hex"));
const scalarSignatures = [
  [1n, 0n],
  [2n, 1n],
  [ORDER - 1n, FIELD - 1n],
  [123456789012345678901234567890123456789n, 424242n],
  [deriveSecretScalar(seedOne), 1n << 254n],
  [ORDER >> 1n, (FIELD - 1n) >> 1n],
].map(([secret, message]) => scalarEntry(secret, message));

const out = {
  scheme: "curvy.eddsa.jubjub.v1",
  field: FIELD.toString(),
  order: ORDER.toString(),
  seedSignatures,
  scalarSignatures,
  groupSignatures,
};
writeFileSync(outPath, `${JSON.stringify(out, null, 2)}\n`);
console.log(
  JSON.stringify({
    seedSignatures: seedSignatures.length,
    scalarSignatures: scalarSignatures.length,
    groupSignatures: groupSignatures.length,
  }),
);
