// Writes crates/core/testdata/mlkem1024_channel_vectors.json to stdout.
//
// Every value comes from WebCrypto (ML-KEM-1024, HKDF-SHA-256) and node:crypto
// (SHA3-256), never from curvy-core. Channel keys start from the payment
// secrets and view key seeds of the committed
// crates/core/testdata/mlkem1024_delivery_vectors.json. Re-key ciphertexts and
// shared secrets come from WebCrypto encapsulation, so each run writes
// different ones; all values within one run agree with each other. Needs
// Node.js 24.7 or later for ML-KEM in WebCrypto.
//
// Run: node scripts/lib/mlkem1024-channel-vectors.mjs \
//        > crates/core/testdata/mlkem1024_channel_vectors.json

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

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
  channelKey: "channel-key",
  channelRekey: "channel-rekey",
  selfChannelKey: "self-channel-key",
  channelLookupTag: "channel-lookup-tag",
  channelOutputKeys: "channel-output-keys",
};

const MLKEM = { name: "ML-KEM-1024" };
const LOOKUP_TAG_LEN = 8;
const SCAN_TAG_LEN = 8;
const NOTE_SECRET_LEN = 30;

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

const pad32 = (bytes30) => concat([0, 0], bytes30);

function amountBytes(amount) {
  if (amount < 0n || amount >= 1n << 96n) throw new Error(`amount out of range: ${amount}`);
  const out = new Uint8Array(12);
  for (let i = 11, rest = amount; i >= 0; i--, rest >>= 8n) out[i] = Number(rest & 0xffn);
  return out;
}

async function seal(outputKeys, { amount, tokenId }) {
  const outputPayloadKey = outputKeys.slice(0, 32);
  const noteSecret = pad32(outputKeys.slice(32));
  const keystream = await hkdf(outputPayloadKey, info(LABELS.outputKeystream), 16);
  const plain = concat(amountBytes(amount), be32(tokenId));
  return {
    amount: amount.toString(),
    tokenId,
    outputPayloadKey: hex(outputPayloadKey),
    noteSecret: hex(noteSecret),
    keystream: hex(keystream),
    output: hex(plain.map((byte, i) => byte ^ keystream[i])),
  };
}

const channelKeyOf = (paymentSecret) => hkdf(paymentSecret, info(LABELS.channelKey), 32);
const lookupTag = (channelKey, index) => hkdf(channelKey, info(LABELS.channelLookupTag, be32(index)), LOOKUP_TAG_LEN);
const rekeyed = (paymentSecret, channelKey) => hkdf(concat(paymentSecret, channelKey), info(LABELS.channelRekey), 32);

async function taggedOutput(channelKey, paymentIndex, value) {
  const keys = await hkdf(
    channelKey,
    info(LABELS.channelOutputKeys, be32(paymentIndex)),
    32 + NOTE_SECRET_LEN,
  );
  const sealed = await seal(keys, value);
  const tag = await lookupTag(channelKey, paymentIndex);
  return { paymentIndex, lookupTag: hex(tag), ...sealed, taggedOutput: hex(concat(tag, unhex(sealed.output))) };
}

const delivery = JSON.parse(
  readFileSync(new URL("../../crates/core/testdata/mlkem1024_delivery_vectors.json", import.meta.url), "utf8"),
);

// Channels opened by the delivery vectors' payments.
const channels = [];
for (const [payment, vector] of delivery.payments.entries()) {
  channels.push({ payment, channelKey: hex(await channelKeyOf(unhex(vector.paymentSecret))) });
}

// Self channels of the delivery vectors' view keys.
const selfChannels = [];
for (const [viewKey, vector] of delivery.viewKeys.entries()) {
  selfChannels.push({
    viewKey,
    selfChannelKey: hex(await hkdf(unhex(vector.viewKeySeed), info(LABELS.selfChannelKey), 32)),
  });
}

const channelKey0 = unhex(channels[0].channelKey);
const lookupTags = [];
for (const paymentIndex of [0, 1, 2, 255, 256, 0xffffffff]) {
  lookupTags.push({ channel: 0, paymentIndex, lookupTag: hex(await lookupTag(channelKey0, paymentIndex)) });
}

const MAX_AMOUNT = (1n << 96n) - 1n;
const taggedOutputs = [];
for (const [paymentIndex, value] of [
  { amount: 1_000_000n, tokenId: 1 },
  { amount: 0n, tokenId: 0 },
  { amount: MAX_AMOUNT, tokenId: 0xffffffff },
  { amount: 25_000_000_000_000_000_000n, tokenId: 2 },
].entries()) {
  taggedOutputs.push({ channel: 0, ...(await taggedOutput(channelKey0, paymentIndex, value)) });
}
taggedOutputs.push({
  channel: 5,
  ...(await taggedOutput(unhex(channels[5].channelKey), 0xffffffff, { amount: 7n, tokenId: 3 })),
});
const selfTaggedOutputs = [
  { viewKey: 0, ...(await taggedOutput(unhex(selfChannels[0].selfChannelKey), 0, { amount: 42n, tokenId: 1 })) },
];

async function viewPublicKey(seedHex) {
  const decapsulation = await subtle.importKey("raw-seed", unhex(seedHex), MLKEM, true, ["decapsulateBits"]);
  const encapsulation = await subtle.getPublicKey(decapsulation, ["encapsulateBits"]);
  const raw = new Uint8Array(await subtle.exportKey("raw-public", encapsulation));
  if (hex(raw) !== delivery.viewKeys.find((key) => key.viewKeySeed === seedHex).viewPublicKey) {
    throw new Error("WebCrypto view public key disagrees with the delivery vectors");
  }
  return { decapsulation, encapsulation, viewPublicKeyHash: sha3(raw) };
}

// A re-key on channel 0 (to view key 0) at `paymentIndex`, encapsulated to
// view key `recipient`.
async function rekey(recipient, paymentIndex, outputs) {
  const key = await viewPublicKey(delivery.viewKeys[recipient].viewKeySeed);
  const { ciphertext, sharedKey } = await subtle.encapsulateBits(MLKEM, key.encapsulation);
  const kemCiphertext = new Uint8Array(ciphertext);
  const sharedSecret = new Uint8Array(sharedKey);
  const check = new Uint8Array(await subtle.decapsulateBits(MLKEM, key.decapsulation, kemCiphertext));
  if (hex(check) !== hex(sharedSecret)) throw new Error("WebCrypto decapsulation disagrees with encapsulation");
  const paymentSecret = sha3(
    be32(1),
    sharedSecret,
    utf8(LABELS.paymentSecret),
    key.viewPublicKeyHash,
    sha3(kemCiphertext),
  );
  const scanTag = await hkdf(sharedSecret, info(LABELS.scanTag, key.viewPublicKeyHash), SCAN_TAG_LEN);
  const opened = [];
  for (const [outputIndex, value] of outputs.entries()) {
    const keys = await hkdf(paymentSecret, info(LABELS.outputKeys, be32(outputIndex)), 32 + NOTE_SECRET_LEN);
    opened.push(await seal(keys, value));
  }
  const tag = await lookupTag(channelKey0, paymentIndex);
  const newChannelKey = await rekeyed(paymentSecret, channelKey0);
  return {
    channel: 0,
    recipient,
    paymentIndex,
    lookupTag: hex(tag),
    kemCiphertext: hex(kemCiphertext),
    sharedSecret: hex(sharedSecret),
    paymentSecret: hex(paymentSecret),
    scanTag: hex(scanTag),
    outputs: opened,
    rekey: hex(concat(tag, kemCiphertext, scanTag, ...opened.map((o) => unhex(o.output)))),
    newChannelKey: hex(newChannelKey),
    firstContactChannelKey: hex(await channelKeyOf(paymentSecret)),
    nextTaggedOutput: await taggedOutput(newChannelKey, 0, { amount: 77n, tokenId: 1 }),
  };
}

const rekeys = [
  await rekey(0, 4, [{ amount: 40n, tokenId: 1 }]),
  await rekey(0, 5, [
    { amount: 1n, tokenId: 9 },
    { amount: MAX_AMOUNT, tokenId: 2 },
  ]),
];
// A re-key on channel 0 whose announcement is to view key 1: its lookup tag
// matches, its decapsulation under view key 0 does not.
const rejectedRekeys = [
  { case: "announcement to another view key", viewKey: 0, paymentIndex: 6, rekey: (await rekey(1, 6, [{ amount: 3n, tokenId: 3 }])).rekey },
  { case: "another payment index", viewKey: 0, paymentIndex: 5, rekey: rekeys[0].rekey },
];

const out = {
  _comment:
    "ML-KEM-1024 channel vectors. channels: channelKey = HKDF(paymentSecret, labels.channelKey) for each payment of mlkem1024_delivery_vectors.json; selfChannels: HKDF(viewKeySeed, labels.selfChannelKey) for each of its view keys. lookupTag = HKDF(channelKey, labels.channelLookupTag 0x00 be32(paymentIndex)), 8 bytes; tagged output keys = HKDF(channelKey, labels.channelOutputKeys 0x00 be32(paymentIndex)): output payload key (32 bytes), then note secret (30 bytes, left-padded with two zero bytes); keystream = HKDF(outputPayloadKey, labels.outputKeystream), 16 bytes; taggedOutput = lookupTag || (amount (12 bytes) || tokenId (4 bytes)) XOR keystream. rekeys: channel 0 at paymentIndex, WebCrypto encapsulation; paymentSecret, scanTag and outputs as in the delivery vectors; rekey = lookupTag || kemCiphertext || scanTag || outputs; newChannelKey = HKDF(paymentSecret || channelKey, labels.channelRekey). Every HKDF is HKDF-SHA-256 with salt labels.deliverySalt. Computed with WebCrypto and node:crypto by scripts/lib/mlkem1024-channel-vectors.mjs. Byte strings are unprefixed lowercase hex; amounts are decimal strings.",
  labels: LABELS,
  channels,
  selfChannels,
  lookupTags,
  taggedOutputs,
  selfTaggedOutputs,
  rekeys,
  rejectedRekeys,
};
console.log(JSON.stringify(out, null, 1));
