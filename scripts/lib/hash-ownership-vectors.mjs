// Writes crates/core/testdata/hash_ownership_vectors.json to stdout.
//
// Every value comes from WebCrypto (SHA-256, HKDF-SHA-256), BigInt arithmetic
// and circomlibjs's reference Poseidon over BN254, never from curvy-core. The
// first argument is a directory holding circomlibjs 0.1.7. Delivered notes
// take their note secrets, amounts and token ids from the committed
// crates/core/testdata/mlkem1024_delivery_vectors.json.
//
// Run: node scripts/lib/hash-ownership-vectors.mjs <circomlibjs dir> \
//        > crates/core/testdata/hash_ownership_vectors.json

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const { subtle } = globalThis.crypto;
const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const toBigInt = (bytes) => BigInt(`0x${hex(bytes) || "0"}`);
const be32Hex = (value) => value.toString(16).padStart(64, "0");

const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const LABELS = {
  accountSalt: "curvy/account/v1",
  spendSecret: "spend-secret",
  spendSecretDomain: "curvy.owner.sk.v1",
  nullifierKeyDomain: "curvy.owner.nk.v1",
  ownerDomain: "curvy.note.owner.v1",
  noteIdDomain: "curvy.note.id.v1",
  nullifierDomain: "curvy.note.nullifier.v1",
};

const circomlibDir = process.argv[2];
if (!circomlibDir) throw new Error("usage: hash-ownership-vectors.mjs <circomlibjs dir>");
const circomlib = await import(pathToFileURL(join(circomlibDir, "main.js")).href);
const reference = await circomlib.buildPoseidonReference();
const optimized = await circomlib.buildPoseidonOpt();
const poseidon = (inputs) => {
  const value = reference.F.toObject(reference(inputs));
  const check = optimized.F.toObject(optimized(inputs));
  if (value !== check) throw new Error("circomlibjs reference and optimized Poseidon disagree");
  return value;
};
const canonical = poseidon([1n, 2n]);
if (canonical !== 7853200120776062878684798364095072458815029376092732009249414926327459813530n) {
  throw new Error(`circomlibjs Poseidon([1, 2]) is ${canonical}`);
}

async function hkdf(ikm, label, bytes) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: utf8(LABELS.accountSalt), info: utf8(label) },
    key,
    bytes * 8,
  );
  return new Uint8Array(bits);
}

async function domainTag(label) {
  return toBigInt(new Uint8Array(await subtle.digest("SHA-256", utf8(label)))) % R;
}

const tags = {
  spendSecret: await domainTag(LABELS.spendSecretDomain),
  nullifierKey: await domainTag(LABELS.nullifierKeyDomain),
  owner: await domainTag(LABELS.ownerDomain),
  noteId: await domainTag(LABELS.noteIdDomain),
  nullifier: await domainTag(LABELS.nullifierDomain),
};

const keys = (spendSecret) => ({
  pkHash: poseidon([tags.spendSecret, spendSecret]),
  nullifierKey: poseidon([tags.nullifierKey, spendSecret]),
});

// Account secrets: counting bytes, all ones, and the first official BIP-39
// entropy of the account secret vectors.
const accountSecrets = [
  hex(Uint8Array.from({ length: 32 }, (_, i) => i)),
  "ff".repeat(32),
  "0000000000000000000000000000000000000000000000000000000000000000",
];
const spendSecrets = [];
for (const accountSecret of accountSecrets) {
  const derived = await hkdf(unhex(accountSecret), LABELS.spendSecret, 32);
  // The top two bits cleared: a 254-bit integer, which r may still be below.
  derived[0] &= 0x3f;
  const sk = toBigInt(derived) % R;
  const { pkHash, nullifierKey } = keys(sk);
  spendSecrets.push({
    accountSecret,
    spendSecret: hex(derived),
    sk: be32Hex(sk),
    pkHash: pkHash.toString(),
    nullifierKey: be32Hex(nullifierKey),
  });
}

// Spend secrets imported as canonical field elements, including the extremes.
const importedSpendSecrets = [0n, 1n, R - 1n, (1n << 240n) - 1n].map((value) => {
  const { pkHash, nullifierKey } = keys(value);
  return { spendSecret: be32Hex(value), pkHash: pkHash.toString(), nullifierKey: be32Hex(nullifierKey) };
});
const rejectedFieldElements = [be32Hex(R), be32Hex(R + 1n), "ff".repeat(32)];

// Delivered notes: every output of the committed delivery vectors, owned by
// the first derived spend secret, with the token id as the token.
const delivery = JSON.parse(
  readFileSync(new URL("../../crates/core/testdata/mlkem1024_delivery_vectors.json", import.meta.url), "utf8"),
);
const owner = spendSecrets[0];
const nullifierKey = BigInt(`0x${owner.nullifierKey}`);
const deliveredNotes = [];
for (const payment of delivery.payments) {
  for (const output of payment.outputs) {
    const sharedSecret = toBigInt(unhex(output.noteSecret));
    if (sharedSecret >= 1n << 240n) throw new Error("note secret above 240 bits");
    const token = BigInt(output.tokenId);
    const ownerHash = poseidon([tags.owner, BigInt(owner.pkHash), sharedSecret]);
    const noteId = poseidon([tags.noteId, ownerHash, BigInt(output.amount), token]);
    deliveredNotes.push({
      pkHash: owner.pkHash,
      noteSecret: output.noteSecret,
      amount: output.amount,
      token: token.toString(),
      sharedSecret: sharedSecret.toString(),
      ownerHash: ownerHash.toString(),
      noteId: noteId.toString(),
      nullifier: poseidon([tags.nullifier, nullifierKey, noteId]).toString(),
    });
  }
}

// Field-level owner hashes and note ids at the edges of the field.
const notes = [
  { pkHash: 0n, sharedSecret: 0n, amount: 0n, token: 0n },
  { pkHash: R - 1n, sharedSecret: R - 1n, amount: R - 1n, token: R - 1n },
  { pkHash: BigInt(owner.pkHash), sharedSecret: 12345n, amount: (1n << 96n) - 1n, token: 1n },
].map(({ pkHash, sharedSecret, amount, token }) => {
  const ownerHash = poseidon([tags.owner, pkHash, sharedSecret]);
  return {
    pkHash: pkHash.toString(),
    sharedSecret: sharedSecret.toString(),
    amount: amount.toString(),
    token: token.toString(),
    ownerHash: ownerHash.toString(),
    noteId: poseidon([tags.noteId, ownerHash, amount, token]).toString(),
  };
});

const nullifiers = importedSpendSecrets.map((key, i) => {
  const noteId = BigInt(notes[i % notes.length].noteId);
  const nk = BigInt(`0x${key.nullifierKey}`);
  return {
    nullifierKey: key.nullifierKey,
    noteId: noteId.toString(),
    nullifier: poseidon([tags.nullifier, nk, noteId]).toString(),
  };
});

const out = {
  _comment:
    "Hash note ownership vectors. domainTags: SHA-256(label) mod r over BN254, decimal. spendSecrets: spendSecret = HKDF-SHA-256(accountSecret, salt labels.accountSalt, info labels.spendSecret, 32 bytes) with its top two bits cleared, sk = spendSecret mod r. pkHash = Poseidon(SK_DOMAIN, sk), nullifierKey = Poseidon(NK_DOMAIN, sk), ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret), noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token), nullifier = Poseidon(NULLIFIER_DOMAIN, nk, noteId), with circomlibjs 0.1.7 Poseidon (reference and optimized agree). deliveredNotes read sharedSecret from the note secrets of mlkem1024_delivery_vectors.json. Computed with WebCrypto, BigInt and circomlibjs by scripts/lib/hash-ownership-vectors.mjs. Field elements are decimal strings, except spendSecret, sk and nullifierKey, which are 32-byte big-endian hex; byte strings are unprefixed lowercase hex.",
  labels: LABELS,
  domainTags: Object.fromEntries(Object.entries(tags).map(([name, value]) => [name, value.toString()])),
  spendSecrets,
  importedSpendSecrets,
  rejectedFieldElements,
  notes,
  nullifiers,
  deliveredNotes,
};
console.log(JSON.stringify(out, null, 1));
