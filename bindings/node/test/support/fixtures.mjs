// Shared test inputs: the committed prover fixtures, a BN254 multiplier graph
// and the byte helpers the suites use.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const repository = resolve(here, "../../../..");
const proverTestdata = resolve(repository, "crates/prover/testdata");
export const coreTestdata = resolve(repository, "crates/core/testdata");

/** The BN254 multiplier key, `c <== a * b`. */
export const multiplier = {
  zkeyPath: resolve(proverTestdata, "multiplier.zkey"),
  zkeySha256: "320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f",
  /** `derive_sage_cache` output (`SAGEPC01`) for `multiplierGraph()`, `client` limits. */
  sageProgramBase64:
    "U0FHRVBDMDEBAAAAbAAAAIEcAj2XphAPvRxzqyNKoDX6R7rfXcVa9FwjJpHXCW0YAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAQAAAACAAAAAwAAAAQAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAEAAAAAAAAAAAAAAAEAAAABAAAAAwAAAAAAAAAAAAAAAQAAAAIAAAACAAAAAwAAAAMAAAABAAAAjOwBhkzcY68BAAAAAQAAAKXxAYZM32OvAgAAAAEAAAA=",
};

const fixtureDirectory = resolve(proverTestdata, "bls12-381");

/**
 * The committed BLS12-381 fixture of `testdata/bls12-381/fixture.circom`: public
 * input `y`, private input `x`, public signals `[out, sum, y]` with `out` the
 * eighth iterate of `acc -> acc^2 + y` from `x` and `sum = x * y + 7`. The pins
 * are the SHA-256 digests the fixture README lists.
 */
export const bls12381 = {
  zkeyPath: resolve(fixtureDirectory, "fixture.zkey"),
  zkeySha256: "d68b16b09429c080600b98c00227476021b6fc1f6fa33d0c16baa1709dd51503",
  graphs: {
    "SIGNET v1": {
      path: resolve(fixtureDirectory, "fixture.graph.v1.bin"),
      sha256: "64b3aa3ffdfd48b8010418bdf151ad73d2a26313aa7f4526e03d03642210f6c5",
    },
    "SIGNET v2": {
      path: resolve(fixtureDirectory, "fixture.graph.v2.bin"),
      sha256: "03e1172abc10244307673b7c26fcd42c61f29f620a7c448529d46c24ab5fa531",
    },
    "zstd SIGNET v2": {
      path: resolve(fixtureDirectory, "fixture.graph.v2.zst"),
      sha256: "184036a2422466a2b37405cb5dc58e36318c921a0619fab0a7103365cf0ee899",
    },
  },
  manifestPath: resolve(fixtureDirectory, "fixture.manifest"),
  manifestSha256: "ad93ae8d6f3c3f465cc2f9a5c0331295e25f9f34519058989c7f02ecfd904b05",
  /** `SHA-256` of the key's verifying key, computed from `fixture.vk.json` independently of the prover. */
  verifyingKeyDigest: "b9a201f161c8c400a6a155c98728b83d0196702ba74ef4569a76057ef0ded688",
  verificationKey: readJson(resolve(fixtureDirectory, "fixture.vk.json")),
  committedProof: readJson(resolve(fixtureDirectory, "snarkjs-proof.json")),
  committedPublicSignals: readJson(resolve(fixtureDirectory, "snarkjs-public.json")),
  /** The input `snarkjs-proof.json` was proved for. */
  committedInput: { x: "3", y: "11" },
  /**
   * `derive_sage_cache` output (`SAGEPB01`) for `SIGNET v1`, `client` limits:
   * the program is bound to that graph's digest.
   */
  sageProgramBase64:
    "U0FHRVBCMDEBAAAAbAAAAGSzqj/9/Ui4AQQYvfFRrXPSomMTqn9FJuA9A2QiEPbFka8hEpx3nGnTLbkUWGL9M/7gUjdj6a1J12aUCoXmyRoWAAAAAgAAAAwAAAACAAAABQAAAAwAAAAEAAAAAAAAAAAAAAAAAAAAAQAAAAEAAAAAAAAAAAAAAAEAAAADAAAAAAAAAAEAAAAAAAAABAAAAAAAAAACAAAAAAAAAAIAAAACAAAAAwAAAAMAAAADAAAAAQAAAAMAAAADAgAAAwAAAAMAAAADAAAAAwAAAAMAAAABAAAAAwAAAAMCAAADAAAAAwAAAAMAAAADAAAAAwAAAAEAAAADAAAAAwIAAAMAAAADAAAAAwAAAAMAAAADAAAAAQAAAAMAAAADAgAAAwAAAAMAAAADAAAAAwAAAAMAAAABAAAAAwAAAAMCAAADAAAAAwAAAAMAAAADAAAAAwAAAAEAAAADAAAAAwIAAAMAAAADAAAAAwAAAAMAAAADAAAAAQAAAAMAAAADAgAAAwAAAAMAAAADAAAAAwAAAAMAAAABAAAAAwAAAAMCAAACAAAAAQAAAAEAAAADAAAAAQAAAAAAAAAAAAAAAwIAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAADAAAAAwAAAAQAAAAFAAAABQAAAAcAAAAGAAAACQAAAAcAAAALAAAACAAAAA0AAAAJAAAADwAAAAoAAAARAAAACwAAABMAAAABAAAAFQAAAAIAAAAHFwKGTPVjrwQAAAABAAAAVBUChkz0Y68DAAAAAQAAAA==",
};

/** The BLS12-381 scalar modulus. */
export const BLS12_381_MODULUS = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
/** The BN254 scalar modulus. */
export const BN254_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** The fixture's public signals `[out, sum, y]` for private `x` and public `y`, computed from the circuit's definition. */
export function fixturePublicSignals(x, y) {
  let accumulator = BigInt(x);
  for (let round = 0; round < 8; round++) {
    accumulator = (accumulator * accumulator + BigInt(y)) % BLS12_381_MODULUS;
  }
  return [accumulator, (BigInt(x) * BigInt(y) + 7n) % BLS12_381_MODULUS, BigInt(y)].map(String);
}

export function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

export function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * The `CVYZKM01` chunk manifest of `zkey`: the key's SHA-256 and the SHA-256 of
 * each consecutive `chunkBytes` chunk. The committed `fixture.manifest` is this
 * encoding of `fixture.zkey` at 64 KiB.
 */
export function zkeyManifest(zkey, chunkBytes = 64 * 1024) {
  const header = Buffer.alloc(60);
  header.write("CVYZKM01", 0, "latin1");
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(chunkBytes, 12);
  header.writeBigUInt64LE(BigInt(zkey.length), 16);
  createHash("sha256").update(zkey).digest().copy(header, 24);
  const chunks = [];
  for (let offset = 0; offset < zkey.length; offset += chunkBytes) {
    chunks.push(createHash("sha256").update(zkey.subarray(offset, offset + chunkBytes)).digest());
  }
  header.writeUInt32LE(chunks.length, 56);
  return Buffer.concat([header, ...chunks]);
}

/** Concatenated canonical 32-byte big-endian field elements. */
export function packFields(values) {
  return Buffer.concat(values.map((value) => Buffer.from(BigInt(value).toString(16).padStart(64, "0"), "hex")));
}

/** `c <== a * b` over BN254 as a `CVYWIT01` graph: `a` and `b` input, signals `[1, c, a, b]`. */
export function multiplierGraph() {
  const chunks = [];
  const pushU16 = (value) => {
    const bytes = Buffer.alloc(2);
    bytes.writeUInt16LE(value);
    chunks.push(bytes);
  };
  const pushU32 = (value) => {
    const bytes = Buffer.alloc(4);
    bytes.writeUInt32LE(value);
    chunks.push(bytes);
  };
  const pushU64 = (value) => {
    const bytes = Buffer.alloc(8);
    bytes.writeBigUInt64LE(value);
    chunks.push(bytes);
  };

  chunks.push(Buffer.from("CVYWIT01"));
  pushU16(1);
  pushU16(1);
  pushU32(64);
  chunks.push(Buffer.alloc(32));
  pushU32(4);
  pushU32(4);
  pushU32(2);
  pushU32(3);

  for (let input = 0; input <= 2; input++) {
    chunks.push(Buffer.from([0]));
    pushU32(input);
  }
  chunks.push(Buffer.from([2, 0]));
  pushU32(1);
  pushU32(2);

  for (const signal of [0, 3, 1, 2]) pushU32(signal);
  for (const [name, signal] of [
    ["a", 1],
    ["b", 2],
  ]) {
    pushU64(fnv1a(name));
    pushU32(signal);
    pushU32(1);
  }
  return Buffer.concat(chunks);
}

function fnv1a(value) {
  let hash = 0xcbf29ce484222325n;
  for (const byte of Buffer.from(value)) {
    hash = BigInt.asUintN(64, (hash ^ BigInt(byte)) * 0x100000001b3n);
  }
  return hash;
}
