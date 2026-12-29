// Writes crates/core/testdata/mlkem1024_delivery_vectors.json to stdout.
//
// Every value comes from WebCrypto (ML-KEM-1024, HKDF-SHA-256) and node:crypto
// (SHA3-256), never from curvy-core. Ciphertexts and shared secrets come from
// WebCrypto encapsulation, so each run writes different ones; all values within
// one run agree with each other. Needs Node.js 24.7 or later for ML-KEM in
// WebCrypto.
//
// Run: node scripts/lib/mlkem1024-delivery-vectors.mjs \
//        > crates/core/testdata/mlkem1024_delivery_vectors.json

import { createHash } from "node:crypto";

const { subtle } = globalThis.crypto;
const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const concat = (...parts) => new Uint8Array(parts.flatMap((part) => [...part]));

const LABELS = {
  deliverySalt: "curvy/mlkem1024/delivery/v1",
  paymentSecret: "curvy/mlkem1024/delivery/v1/payment-secret",
  scanTag: "scan-tag",
  outputKeys: "output-keys",
  outputKeystream: "output-keystream",
  portalOwnerBlinding: "portal-owner-blinding",
};

const MLKEM = { name: "ML-KEM-1024" };
const SCAN_TAG_LEN = 8;
const NOTE_SECRET_LEN = 30;
const PORTAL_OWNER_BLINDING_LEN = 32;

const be32 = (n) => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
};

// info = label, or label ‖ 0x00 ‖ parameters.
function info(label, parameters) {
  if (!parameters) return utf8(label);
  return concat(utf8(label), [0], parameters);
}

async function hkdf(ikm, infoBytes, bytes) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: utf8(LABELS.deliverySalt), info: infoBytes },
    key,
    bytes * 8,
  );
  return new Uint8Array(bits);
}

const sha3 = (...parts) => {
  const hash = createHash("sha3-256");
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};

// A 30-byte value left-padded with two zero bytes.
const pad32 = (bytes30) => concat([0, 0], bytes30);
// The top two bits cleared: a 254-bit big-endian integer.
const clear254 = (bytes32) => concat([bytes32[0] & 0x3f], bytes32.slice(1));

async function viewKey(seedHex) {
  const decapsulation = await subtle.importKey("raw-seed", unhex(seedHex), MLKEM, true, [
    "decapsulateBits",
  ]);
  const encapsulation = await subtle.getPublicKey(decapsulation, ["encapsulateBits"]);
  const viewPublicKey = new Uint8Array(await subtle.exportKey("raw-public", encapsulation));
  if (viewPublicKey.length !== 1568) throw new Error(`view public key is ${viewPublicKey.length} bytes`);
  return { seedHex, decapsulation, encapsulation, viewPublicKey, viewPublicKeyHash: sha3(viewPublicKey) };
}

async function encapsulate(key) {
  const { ciphertext, sharedKey } = await subtle.encapsulateBits(MLKEM, key.encapsulation);
  const kemCiphertext = new Uint8Array(ciphertext);
  const sharedSecret = new Uint8Array(sharedKey);
  const check = new Uint8Array(await subtle.decapsulateBits(MLKEM, key.decapsulation, kemCiphertext));
  if (hex(check) !== hex(sharedSecret)) throw new Error("WebCrypto decapsulation disagrees with encapsulation");
  return { kemCiphertext, sharedSecret };
}

async function derive(key, { kemCiphertext, sharedSecret }) {
  const paymentSecret = sha3(
    be32(1),
    sharedSecret,
    utf8(LABELS.paymentSecret),
    key.viewPublicKeyHash,
    sha3(kemCiphertext),
  );
  const scanTag = await hkdf(sharedSecret, info(LABELS.scanTag, key.viewPublicKeyHash), SCAN_TAG_LEN);
  return { paymentSecret, scanTag };
}

function amountBytes(amount) {
  if (amount < 0n || amount >= 1n << 96n) throw new Error(`amount out of range: ${amount}`);
  const out = new Uint8Array(12);
  for (let i = 11, rest = amount; i >= 0; i--, rest >>= 8n) out[i] = Number(rest & 0xffn);
  return out;
}

async function output(paymentSecret, outputIndex, { amount, tokenId }) {
  const keys = await hkdf(paymentSecret, info(LABELS.outputKeys, be32(outputIndex)), 32 + NOTE_SECRET_LEN);
  const outputPayloadKey = keys.slice(0, 32);
  const noteSecret = pad32(keys.slice(32));
  const keystream = await hkdf(outputPayloadKey, info(LABELS.outputKeystream), 16);
  const plain = concat(amountBytes(amount), be32(tokenId));
  const compactOutput = plain.map((byte, i) => byte ^ keystream[i]);
  return {
    amount: amount.toString(),
    tokenId,
    outputPayloadKey: hex(outputPayloadKey),
    noteSecret: hex(noteSecret),
    keystream: hex(keystream),
    compactOutput: hex(compactOutput),
  };
}

async function payment(keys, recipient, outputs) {
  const key = keys[recipient];
  const kem = await encapsulate(key);
  const { paymentSecret, scanTag } = await derive(key, kem);
  const opened = [];
  for (const [outputIndex, value] of outputs.entries()) opened.push(await output(paymentSecret, outputIndex, value));
  const announcement = concat(kem.kemCiphertext, scanTag, ...opened.map((o) => unhex(o.compactOutput)));
  return {
    recipient,
    kemCiphertext: hex(kem.kemCiphertext),
    sharedSecret: hex(kem.sharedSecret),
    scanTag: hex(scanTag),
    paymentSecret: hex(paymentSecret),
    outputs: opened,
    announcement: hex(announcement),
  };
}

async function portalRecord(keys, recipient) {
  const key = keys[recipient];
  const kem = await encapsulate(key);
  const { paymentSecret, scanTag } = await derive(key, kem);
  const blinding = await hkdf(paymentSecret, info(LABELS.portalOwnerBlinding), PORTAL_OWNER_BLINDING_LEN);
  return {
    recipient,
    kemCiphertext: hex(kem.kemCiphertext),
    sharedSecret: hex(kem.sharedSecret),
    scanTag: hex(scanTag),
    paymentSecret: hex(paymentSecret),
    portalOwnerBlinding: hex(clear254(blinding)),
    portalRecord: hex(concat(kem.kemCiphertext, scanTag)),
  };
}

function flip(hexBytes, index, mask) {
  const bytes = unhex(hexBytes);
  bytes[index] ^= mask;
  return hex(bytes);
}

const seeds = [
  hex(Uint8Array.from({ length: 64 }, (_, i) => i)),
  "ff".repeat(64),
  "5a".repeat(32) + "c3".repeat(32),
];
const keys = [];
for (const seed of seeds) keys.push(await viewKey(seed));

const MAX_AMOUNT = (1n << 96n) - 1n;
const payments = [
  await payment(keys, 0, [{ amount: 1_000_000n, tokenId: 1 }]),
  await payment(keys, 0, [
    { amount: 0n, tokenId: 0 },
    { amount: MAX_AMOUNT, tokenId: 0xffffffff },
  ]),
  await payment(keys, 0, [
    { amount: 1n, tokenId: 7 },
    { amount: 25_000_000_000_000_000_000n, tokenId: 2 },
    { amount: 123_456_789n, tokenId: 3 },
  ]),
  await payment(keys, 0, [
    { amount: 10n, tokenId: 1 },
    { amount: 20n, tokenId: 1 },
    { amount: 30n, tokenId: 1 },
    { amount: 40n, tokenId: 1 },
  ]),
  await payment(keys, 1, [{ amount: 5n, tokenId: 9 }]),
  await payment(keys, 2, [{ amount: 77n, tokenId: 4 }, { amount: 88n, tokenId: 5 }]),
];
const portalRecords = [await portalRecord(keys, 0), await portalRecord(keys, 0), await portalRecord(keys, 1)];

const CT = 1568;
const randomAnnouncement = new Uint8Array(CT + SCAN_TAG_LEN + 16);
globalThis.crypto.getRandomValues(randomAnnouncement);
const rejectedAnnouncements = [
  { case: "payment to another view key", scanner: 0, announcement: payments[4].announcement },
  { case: "payment to another view key", scanner: 1, announcement: payments[0].announcement },
  { case: "kem ciphertext bit flipped", scanner: 0, announcement: flip(payments[0].announcement, 100, 0x01) },
  { case: "kem ciphertext last byte flipped", scanner: 0, announcement: flip(payments[2].announcement, CT - 1, 0x80) },
  { case: "scan tag bit flipped", scanner: 0, announcement: flip(payments[0].announcement, CT, 0x80) },
  { case: "random bytes", scanner: 0, announcement: hex(randomAnnouncement) },
];

const randomPortalRecord = new Uint8Array(CT + SCAN_TAG_LEN);
globalThis.crypto.getRandomValues(randomPortalRecord);
const rejectedPortalRecords = [
  { case: "portal record to another view key", scanner: 0, portalRecord: portalRecords[2].portalRecord },
  { case: "kem ciphertext bit flipped", scanner: 0, portalRecord: flip(portalRecords[0].portalRecord, 7, 0x10) },
  { case: "scan tag bit flipped", scanner: 0, portalRecord: flip(portalRecords[0].portalRecord, CT + 7, 0x01) },
  { case: "random bytes", scanner: 0, portalRecord: hex(randomPortalRecord) },
];

// Output 1 of payments[1] with the top byte of its amount flipped: the scan
// still accepts the announcement and opens a different amount.
const altered = payments[1];
const alteredOutputs = [
  {
    case: "output byte flipped",
    scanner: 0,
    announcement: flip(altered.announcement, CT + SCAN_TAG_LEN + 16, 0x01),
    outputs: [
      { amount: altered.outputs[0].amount, tokenId: altered.outputs[0].tokenId },
      { amount: (BigInt(altered.outputs[1].amount) ^ (1n << 88n)).toString(), tokenId: altered.outputs[1].tokenId },
    ],
  },
];

const out = {
  _comment:
    "ML-KEM-1024 delivery vectors. viewKeys: ML-KEM-1024 key generation from the 64-byte seed (d || z) and SHA3-256 of the view public key. payments and portalRecords: WebCrypto encapsulation; paymentSecret = SHA3-256(be32(1) || sharedSecret || labels.paymentSecret || viewPublicKeyHash || SHA3-256(kemCiphertext)); scanTag, output keys, keystreams and portalOwnerBlinding are HKDF-SHA-256 with salt labels.deliverySalt and info = label, or label 0x00 parameters. noteSecret is a 30-byte HKDF output left-padded with two zero bytes; portalOwnerBlinding is a 32-byte HKDF output with its top two bits cleared. Computed with WebCrypto and node:crypto by scripts/lib/mlkem1024-delivery-vectors.mjs. Byte strings are unprefixed lowercase hex; amounts are decimal strings.",
  labels: LABELS,
  viewKeys: keys.map((key) => ({
    viewKeySeed: key.seedHex,
    viewPublicKey: hex(key.viewPublicKey),
    viewPublicKeyHash: hex(key.viewPublicKeyHash),
  })),
  payments,
  portalRecords,
  rejectedAnnouncements,
  rejectedPortalRecords,
  alteredOutputs,
};
console.log(JSON.stringify(out, null, 1));
