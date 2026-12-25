// Writes crates/core/testdata/account_secret_vectors.json to stdout.
//
// Every derived value comes from WebCrypto (HKDF-SHA-256, AES-KW, ML-KEM-1024),
// never from curvy-core. The BIP-39 pairs are the 256-bit English entries of the
// official test vectors file, passed as the first argument. Needs Node.js 24.7
// or later for ML-KEM in WebCrypto.
//
// Run: node scripts/lib/account-secret-vectors.mjs <python-mnemonic vectors.json> \
//        > crates/core/testdata/account_secret_vectors.json

import { readFileSync } from "node:fs";

const { subtle } = globalThis.crypto;
const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => {
  if (!/^[0-9a-f]{64}$/.test(text)) throw new Error(`not 32 bytes of lowercase hex: ${text}`);
  return new Uint8Array(Buffer.from(text, "hex"));
};

const LABELS = {
  prfInputDerive: "curvy/account/v1/prf/derive",
  prfInputWrap: "curvy/account/v1/prf/wrap",
  hkdfSalt: "curvy/account/v1",
  accountSecret: "account-secret",
  passkeyWrapKey: "passkey-wrap-key",
  accountCheckId: "account-check-id",
  mlkem1024ViewKey: "mlkem1024-view-key",
};

// info = label, or label ‖ 0x00 ‖ parameters.
function info(label, parameters) {
  if (!parameters) return utf8(label);
  return new Uint8Array([...utf8(label), 0, ...parameters]);
}

const be32 = (n) => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
};

async function hkdf(ikm, infoBytes, bytes = 32) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: utf8(LABELS.hkdfSalt), info: infoBytes },
    key,
    bytes * 8,
  );
  return new Uint8Array(bits);
}

// SHA-256 of the ML-KEM-1024 encapsulation key WebCrypto derives from a 64-byte seed.
async function mlkem1024EncapsulationKeyHash(seed) {
  const decapsulation = await subtle.importKey("raw-seed", seed, { name: "ML-KEM-1024" }, true, [
    "decapsulateBits",
  ]);
  const encapsulation = await subtle.getPublicKey(decapsulation, ["encapsulateBits"]);
  const raw = new Uint8Array(await subtle.exportKey("raw-public", encapsulation));
  if (raw.length !== 1568) throw new Error(`ML-KEM-1024 encapsulation key is ${raw.length} bytes`);
  return hex(new Uint8Array(await subtle.digest("SHA-256", raw)));
}

async function aesKw(kek, keyData) {
  const wrapping = await subtle.importKey("raw", kek, "AES-KW", false, ["wrapKey"]);
  // An HMAC key takes key data of any length.
  const toWrap = await subtle.importKey("raw", keyData, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  return new Uint8Array(await subtle.wrapKey("raw", toWrap, wrapping, "AES-KW"));
}

const vectorsPath = process.argv[2];
if (!vectorsPath) throw new Error("usage: account-secret-vectors.mjs <vectors.json>");
const official = JSON.parse(readFileSync(vectorsPath, "utf8"));
const bip39 = official.english
  .filter(([entropy]) => entropy.length === 64)
  .map(([entropy, mnemonic]) => ({ entropy, mnemonic }));
if (bip39.length !== 8) throw new Error(`expected 8 256-bit English vectors, got ${bip39.length}`);

// RFC 3394 4.6: 256-bit KEK wrapping 256 bits of key data.
const rfc3394 = {
  kek: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  keyData: "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
  ciphertext: "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
};
const rfc3394Check = hex(await aesKw(unhex(rfc3394.kek), unhex(rfc3394.keyData)));
if (rfc3394Check !== rfc3394.ciphertext) throw new Error(`WebCrypto AES-KW disagrees with RFC 3394: ${rfc3394Check}`);

const prfOutputs = [
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5ac3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
];
const wrappedSecrets = [
  "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
  "0000000000000000000000000000000000000000000000000000000000000001",
  "9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
];

const passkey = [];
for (const [i, prfOutput] of prfOutputs.entries()) {
  const prf = unhex(prfOutput);
  const wrapKey = await hkdf(prf, info(LABELS.passkeyWrapKey));
  const wrapped = unhex(wrappedSecrets[i]);
  const checkId = await hkdf(wrapped, info(LABELS.accountCheckId));
  passkey.push({
    prfOutput,
    secret: hex(await hkdf(prf, info(LABELS.accountSecret))),
    wrapKey: hex(wrapKey),
    wrappedSecret: wrappedSecrets[i],
    blob: `01${hex(await aesKw(wrapKey, new Uint8Array([...checkId, ...wrapped])))}`,
  });
}

const checkSecrets = [
  ...new Set([...passkey.map((v) => v.secret), ...bip39.map((v) => v.entropy), ...wrappedSecrets]),
].filter((secret) => !/^0+$/.test(secret));
const accountCheck = [];
for (const secret of checkSecrets) {
  accountCheck.push({ secret, accountCheckId: hex(await hkdf(unhex(secret), info(LABELS.accountCheckId))) });
}

const mlkem1024ViewKey = [];
for (const secret of [passkey[0].secret, bip39[1].entropy, wrappedSecrets[0]]) {
  for (const keyVersion of [0, 1, 0xffffffff]) {
    const seed = await hkdf(unhex(secret), info(LABELS.mlkem1024ViewKey, be32(keyVersion)), 64);
    mlkem1024ViewKey.push({
      secret,
      keyVersion,
      seed: hex(seed),
      encapsulationKeySha256: await mlkem1024EncapsulationKeyHash(seed),
    });
  }
}

const out = {
  _comment:
    "Account secret vectors. bip39: the 256-bit English entropy/mnemonic pairs of the official BIP-39 test vectors (trezor/python-mnemonic vectors.json), seed column omitted; the first encodes the all-zero secret, which the crate refuses. rfc3394: RFC 3394 4.6. passkey, accountCheck and mlkem1024ViewKey: HKDF-SHA-256 (salt labels.hkdfSalt; info = label, or label 0x00 be32(keyVersion)), AES-256-KW (blob = 0x01 and the wrap of accountCheckId and secret) and ML-KEM-1024 key generation from the 64-byte seed, computed with WebCrypto by scripts/lib/account-secret-vectors.mjs. All byte strings are unprefixed lowercase hex.",
  labels: LABELS,
  bip39,
  rfc3394,
  passkey,
  accountCheck,
  mlkem1024ViewKey,
};
console.log(JSON.stringify(out, null, 1));
