// Checks that the BLS12-381 signing exports of the core WASM module leave no
// secret in linear memory.
// Run: node scripts/lib/wasm-secrets.cjs path/to/curvy_wasm.js [--trials N]
// (a scripts/build.sh wasm-nodejs --bls12-381 build)
//
// Each trial draws a random seed or scalar, calls one export in a fresh instance
// of the module, frees the signer it made, and searches the whole linear memory
// for the key, the values derived from it (secret scalar, its 64-byte hash, nonce
// prefix, nonce, HMAC digest and key blocks) and their reversed, hexadecimal and
// decimal forms. One signer per class is also left unfreed: its key must be found,
// or the search does not work. The derived values are checked through the public
// API: the secret scalar against the public key, the nonce against the
// signature's R8.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");

const args = process.argv.slice(2);
const trialsAt = args.indexOf("--trials");
const trials = trialsAt < 0 ? 3 : Number(args.splice(trialsAt, 2)[1]);
assert.ok(Number.isInteger(trials) && trials > 0, "--trials takes a positive integer");
assert.equal(args.length, 1, "usage: wasm-secrets.cjs path/to/curvy_wasm.js [--trials N]");
const moduleFile = path.resolve(args[0]);
// The generated glue keeps the instance private; this copy also exports its memory.
const glue = `${fs.readFileSync(moduleFile, "utf8")}\nexports.__memory = () => wasm.memory;\n`;

function freshModule() {
  const instance = new Module(moduleFile);
  instance.filename = moduleFile;
  instance.paths = Module._nodeModulePaths(path.dirname(moduleFile));
  instance._compile(glue, moduleFile);
  return instance.exports;
}

const ORDER = 6554484396890773809930967563523245729705921265872317281365359162392183254199n;
const NONCE_LIMIT = ((1n << 512n) / ORDER) * ORDER;
const MESSAGE = "123456789";

const fromLe = (bytes) => BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);
const toLe32 = (value) => Buffer.from(value.toString(16).padStart(64, "0"), "hex").reverse();
const blake2b = (...parts) => crypto.createHash("blake2b512").update(Buffer.concat(parts)).digest();
const taggedHash = (tag, data) => blake2b(Buffer.from([tag.length]), Buffer.from(tag), data);

function randomKey() {
  const bytes = crypto.randomBytes(32);
  bytes[31] &= 0x03; // below 2^250, so the key is also a canonical scalar
  bytes[0] |= 1;
  return bytes;
}

// The secrets of one key when it signs MESSAGE.
function secretsOf(kind, key, api) {
  const message = toLe32(BigInt(MESSAGE));
  if (kind === "seed") {
    const scalarHash = taggedHash("curvy.eddsa.jubjub.v1.scalar", key);
    const noncePrefix = taggedHash("curvy.eddsa.jubjub.v1.prefix", key);
    const secretScalar = toLe32(fromLe(scalarHash) % ORDER);
    const nonce = toLe32(fromLe(blake2b(noncePrefix, message)) % ORDER);
    const hex = key.toString("hex");
    assert.deepEqual(api.bls12381PubFromScalar(fromLe(secretScalar).toString()), api.bls12381PubFromPrivateKey(hex));
    assert.deepEqual(api.bls12381PubFromScalar(fromLe(nonce).toString()), r8Of(api.bls12381Sign(MESSAGE, hex)));
    return { key, scalarHash, noncePrefix, secretScalar, nonce };
  }
  const decimal = fromLe(key).toString();
  const publicKey = api.bls12381PubFromScalar(decimal).map((coordinate) => toLe32(BigInt(coordinate)));
  let hmacDigest;
  for (let counter = 0; ; counter++) {
    const suffix = Buffer.alloc(4);
    suffix.writeUInt32BE(counter);
    hmacDigest = crypto.createHmac("sha512", key)
      .update(Buffer.concat([Buffer.from("CURVY_JUBJUB_SCALAR_NONCE_V1"), ...publicKey, message, suffix])).digest();
    if (fromLe(hmacDigest) < NONCE_LIMIT) break;
  }
  const nonce = toLe32(fromLe(hmacDigest) % ORDER);
  assert.deepEqual(api.bls12381PubFromScalar(fromLe(nonce).toString()), r8Of(api.bls12381SignWithScalar(MESSAGE, decimal)));
  const hmacInnerKey = Buffer.from(key.map((byte) => byte ^ 0x36));
  const hmacOuterKey = Buffer.from(key.map((byte) => byte ^ 0x5c));
  return { key, hmacDigest, hmacInnerKey, hmacOuterKey, nonce };
}

// [R8.x, R8.y] of a signature, whichever shape the export returns.
const r8Of = (signature) => [...signature].slice(0, 2);

const forms = (secret) => {
  const reversed = Buffer.from(secret).reverse();
  return {
    bytes: Buffer.from(secret), reversed,
    hex: Buffer.from(Buffer.from(secret).toString("hex")), "reversed hex": Buffer.from(reversed.toString("hex")),
    decimal: Buffer.from(fromLe(secret).toString()),
  };
};

function found(memory, secrets) {
  const hits = [];
  for (const [name, secret] of Object.entries(secrets)) {
    for (const [form, pattern] of Object.entries(forms(secret))) {
      if (memory.includes(pattern)) hits.push(`${name} (${form})`);
    }
  }
  return hits;
}

const signer = (name, steps) => [`${name} new, ${steps.join(", ")}`, (api, key) => {
  const input = new Uint8Array(key);
  const instance = new api[name](input);
  for (const step of steps) step === "sign" ? instance.sign(MESSAGE) : instance[step]();
}];
const lifecycles = [["free"], ["publicKey", "free"], ["sign", "free"], ["publicKey", "sign", "free"]];
const calls = {
  seed: [
    ["bls12381PubFromPrivateKey", (api, key) => api.bls12381PubFromPrivateKey(key.toString("hex"))],
    ["bls12381Sign", (api, key) => api.bls12381Sign(MESSAGE, key.toString("hex"))],
    ...lifecycles.map((steps) => signer("Bls12381SeedSigner", steps)),
  ],
  scalar: [
    ["bls12381PubFromScalar", (api, key) => api.bls12381PubFromScalar(fromLe(key).toString())],
    ["bls12381SignWithScalar", (api, key) => api.bls12381SignWithScalar(MESSAGE, fromLe(key).toString())],
    ...lifecycles.map((steps) => signer("Bls12381ScalarSigner", steps)),
  ],
};

const leaks = new Map();
let searches = 0;
for (const [kind, cases] of Object.entries(calls)) {
  const [liveName, live] = signer(kind === "seed" ? "Bls12381SeedSigner" : "Bls12381ScalarSigner", ["sign"]);
  for (let trial = 0; trial < trials; trial++) {
    const key = randomKey();
    const secrets = secretsOf(kind, key, freshModule());
    const search = (run) => {
      const api = freshModule();
      run(api, key);
      searches++;
      return found(Buffer.from(api.__memory().buffer), secrets);
    };
    assert.ok(search(live).includes("key (bytes)"), `${liveName}: the search does not find the key of a live signer`);
    for (const [name, run] of cases) {
      for (const hit of search(run)) leaks.set(`${name}: ${hit}`, (leaks.get(`${name}: ${hit}`) ?? 0) + 1);
    }
  }
}
if (leaks.size) {
  for (const [leak, count] of leaks) console.error(`left in memory in ${count} of ${trials} trials: ${leak}`);
  process.exit(1);
}
console.log(`no secret left in WASM memory: ${searches} searches, ${trials} keys per export`);
