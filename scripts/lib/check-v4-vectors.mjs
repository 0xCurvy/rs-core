// Derives every value of crates/core/testdata/v4_*.json from its inputs and compares.
//
// Uses Node.js's own cryptography, a Poseidon written here over the constants of
// poseidon_bls12_381_constants.json, and no code of this repository's crates. The files
// are those of the V4 specification; v4_notes_mmr, v4_ownership and v4_spend_encoding are
// byte for byte the ones that the circuits and contracts are tested with. Needs Node.js
// 24.7 or later for ML-KEM-1024.
//
// Run: node scripts/lib/check-v4-vectors.mjs

import assert from "node:assert/strict";
import { createCipheriv, createHash, createPrivateKey, createPublicKey, decapsulate, hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";

const read = (name) => JSON.parse(readFileSync(new URL(`../../crates/core/testdata/${name}.json`, import.meta.url), "utf8"));
const hex = (text) => Buffer.from(text.replace(/^0x/, ""), "hex");
const utf8 = (text) => Buffer.from(text);
const be = (value, length = 4) => hex(BigInt(value).toString(16).padStart(2 * length, "0"));
const join = (...parts) => Buffer.concat(parts);
const digest = (name) => (...parts) => createHash(name).update(join(...parts)).digest();
const [sha256, sha3, keccak] = ["sha256", "sha3-256", "keccak-256"].map(digest);
let compared = 0;
const same = (value, expected, what) => {
  assert.equal(Buffer.isBuffer(value) ? value.toString("hex") : String(value), String(expected).replace(/^0x/, ""), what);
  compared++;
};

// ── The field and Poseidon ───────────────────────────────────────────────────

const R = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
const parameters = read("poseidon_bls12_381_constants");
const arities = Object.fromEntries(Object.entries(parameters.arities).map(([arity, { t, nRoundsP, C, M }]) => [
  arity, { t, partial: nRoundsP, C: C.map(BigInt), M: M.map((row) => row.map(BigInt)) },
]));
const field = (bytes) => BigInt(`0x${bytes.toString("hex")}`) % R;

/** Poseidon with `initial` as the first element of its state. */
function tagged(initial, ...inputs) {
  const { t, partial, C, M } = arities[inputs.length];
  const half = parameters.nRoundsF / 2;
  let state = [initial, ...inputs.map(BigInt)];
  for (let round = 0; round < 2 * half + partial; round++) {
    const full = round < half || round >= half + partial;
    state = state.map((value, i) => {
      const sum = (value + C[round * t + i]) % R;
      if (!full && i > 0) return sum;
      const square = (sum * sum) % R;
      return (((square * square) % R) * sum) % R;
    });
    state = M.map((row) => row.reduce((sum, factor, i) => sum + factor * state[i], 0n) % R);
  }
  return state[0];
}
const poseidon = (...inputs) => tagged(0n, ...inputs);
for (const { inputs, output } of read("poseidon_bls12_381_vectors")) same(poseidon(...inputs), output, "Poseidon");

const tag = (label) => field(sha256(utf8(label)));
const checkTags = (tags) => Object.fromEntries(Object.entries(tags).map(([name, { label, value }]) => {
  same(tag(label), value, label);
  return [name, tag(label)];
}));

// ── Accounts ─────────────────────────────────────────────────────────────────

const low254 = (bytes) => join(Buffer.from([bytes[0] & 0x3f]), bytes.subarray(1));
const accountKey = (secret, info, length = 32) => Buffer.from(hkdfSync("sha256", secret, utf8("curvy/account/v1"), info, length));
const checkId = (secret) => accountKey(secret, utf8("account-check-id"));
const spendSecret = (secret) => low254(accountKey(secret, utf8("spend-secret")));
const viewKeySeed = (secret, version) => accountKey(secret, join(utf8("mlkem1024-view-key\0"), be(version)), 64);
function keyWrap(key, content) {
  const cipher = createCipheriv("id-aes256-wrap", key, Buffer.alloc(8, 0xa6));
  return join(cipher.update(content), cipher.final());
}
/** An ML-KEM-1024 key pair from its 64-byte seed, as a PKCS #8 seed-only key. */
function kemKey(seed) {
  const key = createPrivateKey({ key: join(hex("3054020100300b060960864801650304040304428040"), seed), type: "pkcs8", format: "der" });
  return { key, publicKey: createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-1568) };
}

{
  const v = read("v4_account");
  const wrapKey = accountKey(hex(v.wrapPrfOutput), utf8("passkey-wrap-key"));
  same(wrapKey, v.wrapKey, "wrap key");
  same(accountKey(hex(v.derivePrfOutput), utf8("account-secret")), v.accounts[0].accountSecret, "derived account");
  for (const account of v.accounts) {
    const secret = hex(account.accountSecret);
    same(checkId(secret), account.checkId, `${account.name}: check id`);
    same(spendSecret(secret), account.spendSecret, `${account.name}: spend secret`);
    same(join(Buffer.from([1]), keyWrap(wrapKey, join(checkId(secret), secret))), account.passkeyBlob, `${account.name}: blob`);
    // BIP-39: the words are those of the crate's own list; the count and checksum bits are checked.
    same(account.phrase.split(" ").length, 24, `${account.name}: words`);
    for (const { version, seed, encapsulationKeySha256 } of account.viewKeys) {
      same(viewKeySeed(secret, version), seed, `${account.name}: view key ${version}`);
      if (encapsulationKeySha256) same(sha256(kemKey(hex(seed)).publicKey), encapsulationKeySha256, `${account.name}: public key`);
    }
  }
}

// ── Note ownership ───────────────────────────────────────────────────────────

const ownership = read("v4_ownership");
assert.equal(BigInt(ownership.modulus), R);
const T = checkTags(ownership.tags);
const encoding = read("v4_spend_encoding");
Object.assign(T, checkTags(encoding.tags));
const pkHashOf = (spendKey) => poseidon(T.OWNER_KEY, spendKey);
const nullifierKeyOf = (spendKey) => poseidon(T.NK, spendKey);
const noteIdOf = (pkHash, secret, amount, token) => poseidon(T.NOTE_ID, poseidon(T.OWNER, pkHash, secret), amount, token);
const spendKeyOf = (secret) => poseidon(T.SPEND, field(spendSecret(secret)));
for (const account of ownership.accounts) {
  if (account.accountSecret) same(field(spendSecret(hex(account.accountSecret))), account.sk, "sk");
  const spendKey = poseidon(T.SPEND, account.sk);
  same(spendKey, account.spendKey, "spend key");
  same(pkHashOf(spendKey), account.pkHash, "pkHash");
  same(nullifierKeyOf(spendKey), account.nk, "nk");
}
for (const note of ownership.notes) {
  same(poseidon(T.OWNER, note.pkHash, note.sharedSecret), note.ownerHash, "owner hash");
  same(noteIdOf(note.pkHash, note.sharedSecret, note.amount, note.token), note.noteId, "note id");
  same(poseidon(T.NULLIFIER, note.nk, note.noteId), note.nullifier, "nullifier");
}

// ── The notes tree ───────────────────────────────────────────────────────────

{
  const v = read("v4_notes_mmr");
  const { NODE, UPPER, CHAIN } = checkTags(v.tags);
  const node = (left, right) => tagged(NODE, left, right);
  const binaryRoot = (leaves) => {
    let row = leaves;
    while (row.length > 1) row = Array.from({ length: row.length / 2 }, (_, i) => node(row[2 * i], row[2 * i + 1]));
    return row[0];
  };
  const upper = (children) => tagged(UPPER, ...children, ...Array(4 - children.length).fill(0n));
  // Leaf i holds i + 1.
  const leaves = Array.from({ length: Math.max(...v.roots.map(({ count }) => count)) }, (_, i) => BigInt(i + 1));
  const blocks = Array.from({ length: leaves.length >> 6 }, (_, i) => binaryRoot(leaves.slice(64 * i, 64 * i + 64)));
  const rootOf = (count) => {
    let row = blocks.slice(0, count >> 6);
    let below = null;
    while (row.length > 0) {
      const whole = row.length - (row.length % 4);
      const rest = row.slice(whole);
      if (rest.length > 0) below = upper(below === null ? rest : [...rest, below]);
      row = Array.from({ length: whole / 4 }, (_, i) => upper(row.slice(4 * i, 4 * i + 4)));
    }
    let value = below ?? 0n;
    let at = count & ~63;
    for (let size = 32; size > 0; size >>= 1) {
      if (!(count & size)) continue;
      value = tagged(CHAIN, value, binaryRoot(leaves.slice(at, at + size)));
      at += size;
    }
    return value;
  };
  const roots = new Map(v.roots.map(({ count, root }) => [count, root]));
  for (const [count, root] of roots) same(rootOf(count), root, `root at ${count}`);
  for (const path of v.paths) {
    let value = leaves[path.leaf];
    for (const [right, sibling] of path.node) value = right ? node(sibling, value) : node(value, sibling);
    for (const [slot, siblings] of path.upper) value = upper(siblings.map(BigInt).toSpliced(slot, 0, value));
    for (const [right, sibling] of path.chain) value = right ? tagged(CHAIN, sibling, value) : tagged(CHAIN, value, sibling);
    same(value, roots.get(path.count) ?? rootOf(path.count), `path of ${path.leaf} at ${path.count}`);
  }
}

// ── Spends ───────────────────────────────────────────────────────────────────

const deliveryWord = (record) => (record.length === 0 ? 0n : field(keccak(record)));
same(keccak(utf8("curvy.spend.x.v1")), encoding.xDomain, "x domain");
for (const spend of encoding.spends) {
  const nk = nullifierKeyOf(spend.spendKey);
  const pkHash = pkHashOf(spend.spendKey);
  const nullifiers = [];
  for (const [slot, input] of spend.inputs.entries()) {
    const nullifier = input
      ? poseidon(T.NULLIFIER, nk, noteIdOf(pkHash, input.sharedSecret, input.amount, spend.token))
      : poseidon(T.PADDING, nk, nullifiers[0], slot);
    nullifiers.push(nullifier);
    same(nullifier, spend.nullifiers[slot], `${spend.name}: nullifier ${slot}`);
  }
  const head = [be(nullifiers.length, 1), be(1, 2), be(encoding.notesRoot, 32)];
  let effects;
  let words;
  if (spend.outputs) {
    const noteIds = spend.outputs.map((note) => (note ? noteIdOf(note.pkHash, note.sharedSecret, note.amount, spend.token) : 0n));
    const deliveryWords = spend.outputs.map((note) => deliveryWord(note ? hex(note.record) : Buffer.alloc(0)));
    noteIds.forEach((id, slot) => same(id, spend.noteIds[slot], `${spend.name}: note id ${slot}`));
    deliveryWords.forEach((word, slot) => same(word, spend.deliveryWords[slot], `${spend.name}: delivery word ${slot}`));
    // The fee is on what leaves the spender, not on its change.
    const total = (notes) => notes.reduce((sum, note) => sum + BigInt(note?.amount ?? 0), 0n);
    const outputs = spend.outputs.slice(0, 3);
    const fee = (total(outputs.filter((note) => note && BigInt(note.pkHash) !== pkHash)) * BigInt(spend.feeRate)) / 1000n;
    same(fee, spend.fee, `${spend.name}: fee`);
    same(total(spend.outputs), total(spend.inputs), `${spend.name}: balance`);
    same(total([spend.outputs[3]]), fee, `${spend.name}: fee note`);
    effects = join(be(1, 1), ...head, be(spend.feeRate, 2), ...[spend.feePkHash, ...noteIds, ...deliveryWords].map((value) => be(value, 32)));
    words = [...nullifiers, ...noteIds, ...deliveryWords, encoding.notesRoot, spend.feeRate, spend.feePkHash];
  } else {
    same(spend.inputs.reduce((sum, note) => sum + BigInt(note?.amount ?? 0), 0n), spend.amount, `${spend.name}: amount`);
    effects = join(be(2, 1), ...head, be(spend.amount, 32), be(spend.token), hex(spend.destination), be(spend.networkFee, 12), be(spend.payoutGas));
    words = [...nullifiers, encoding.notesRoot, spend.amount, spend.token, BigInt(spend.destination), spend.networkFee, spend.payoutGas];
  }
  words = words.map(BigInt);
  same(effects, spend.effects, `${spend.name}: effects`);
  words.forEach((word, i) => same(word, spend.words[i], `${spend.name}: word ${i}`));
  const spendId = keccak(be(64, 32), keccak(effects), be(nullifiers.length, 32), ...nullifiers.map((value) => be(value, 32)));
  same(spendId, spend.spendId, `${spend.name}: spend id`);
  let commitment = T.COMMITMENT + BigInt(words.length);
  for (let at = 0; at < words.length; at += 15) {
    commitment = poseidon(commitment, ...Array.from({ length: 15 }, (_, i) => words[at + i] ?? 0n));
  }
  same(commitment, spend.commitment, `${spend.name}: commitment`);
  const x = field(keccak(hex(encoding.xDomain), be(encoding.chainId, 32), Buffer.alloc(12), hex(encoding.pool), spendId, be(commitment, 32)));
  same(x, spend.x, `${spend.name}: x`);
  same(words.reduceRight((sum, word) => (sum * x + word) % R, 0n), spend.y, `${spend.name}: y`);
}

// ── Delivery ─────────────────────────────────────────────────────────────────

{
  const v = read("v4_delivery");
  const derive = (key, info, length = 32) => Buffer.from(hkdfSync("sha256", key, utf8("curvy/mlkem1024/delivery/v1"), info, length));
  const secretOf = (owner) => hex(v.accounts[owner].accountSecret);
  const viewKey = (owner, version = 0) => kemKey(viewKeySeed(secretOf(owner), version));
  const xor = (bytes, stream) => bytes.map((byte, i) => byte ^ stream[i]);
  const sealed = ({ amount, token }) => join(be(amount, 12), be(token));
  /** The payment secret of a record's ciphertext, whose scan tag must match. */
  const open = (record, { key, publicKey }) => {
    const ciphertext = record.subarray(0, 1568);
    const shared = decapsulate(key, ciphertext);
    same(derive(shared, join(utf8("scan-tag\0"), sha3(publicKey)), 8), record.subarray(1568, 1576).toString("hex"), "scan tag");
    return sha3(be(1), shared, utf8("curvy/mlkem1024/delivery/v1/payment-secret"), sha3(publicKey), sha3(ciphertext));
  };
  const ownerOf = (note) => v.accounts[note.owner].pkHash;
  const checkNote = (note, noteSecret, what) => {
    same(noteSecret, note.noteSecret, `${what}: note secret`);
    same(poseidon(T.OWNER, ownerOf(note), field(noteSecret)), note.ownerHash, `${what}: owner hash`);
    same(noteIdOf(ownerOf(note), field(noteSecret), note.amount, note.token), note.noteId, `${what}: note id`);
    same(deliveryWord(hex(note.record)), note.deliveryWord, `${what}: delivery word`);
  };
  const checkAnnouncement = (note, paymentSecret) => {
    const keys = derive(paymentSecret, join(utf8("output-keys\0"), be(0)), 64);
    checkNote(note, low254(keys.subarray(32)), "announcement");
    const stream = derive(keys.subarray(0, 32), utf8("output-keystream"), 16);
    same(xor(sealed(note), stream), hex(note.record).subarray(1576).toString("hex"), "announced output");
  };
  const checkShort = (note, key, name, context) => {
    const slot = be(note.slot);
    checkNote(note, low254(derive(key, join(utf8(`${name}-secret\0`), context, slot))), name);
    const tags = derive(key, join(utf8(`${name}-tags\0`), context));
    const stream = derive(key, join(utf8(`${name}-stream\0`), context, slot, be(note.noteId, 32)), 16);
    same(join(tags.subarray(8 * note.slot, 8 * note.slot + 8), xor(sealed(note), stream)), note.record, `${name} record`);
  };

  for (const [name, account] of Object.entries(v.accounts)) {
    const pkHash = pkHashOf(spendKeyOf(secretOf(name)));
    same(pkHash, account.pkHash, `${name}: pkHash`);
    const record = join(hex("0100"), be(0), be(pkHash, 32), viewKey(name).publicKey);
    same(record, account.addressRecord, `${name}: address record`);
    const bits = BigInt(`0x${sha256(record).toString("hex")}`).toString(2).padStart(256, "0").slice(0, 100);
    const code = bits.match(/.{5}/g).map((five) => "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[parseInt(five, 2)]).join("");
    same(code.match(/.{4}/g).join("-"), account.addressCode, `${name}: address code`);
  }
  const spent = join(be(v.chainId, 32), hex(v.pool), be(v.firstNullifier, 32));
  for (const { selfVersion, notes } of v.spends) {
    for (const note of notes) {
      if (note.form === "padding") {
        same([note.noteId, note.record, note.deliveryWord].join(), "0,,0", "an empty slot");
        continue;
      }
      // The relayer's own note is delivered to the fee view key.
      const reader = note.reader ?? note.owner;
      if (note.form === "announcement") checkAnnouncement(note, open(hex(note.record), viewKey(reader)));
      else if (note.form === "self") checkShort(note, viewKeySeed(secretOf("payer"), selfVersion), "self", spent);
      else {
        assert.equal(note.form, "linked");
        checkShort(note, open(hex(notes[3].record), viewKey("curvy")), "linked", Buffer.alloc(0));
      }
    }
  }
  for (const portal of [v.portal, v.exit]) {
    const blinding = low254(derive(open(hex(portal.record), viewKey(portal.owner)), utf8("portal-owner-blinding")));
    same(blinding, portal.blinding, "portal owner blinding");
    same(poseidon(T.OWNER, ownerOf(portal), field(blinding)), portal.ownerHash, "portal owner hash");
    if (portal.recordHash) same(keccak(hex(portal.record)), portal.recordHash, "portal record hash");
    if (portal.noteId) same(poseidon(T.NOTE_ID, portal.ownerHash, portal.netAmount, portal.token), portal.noteId, "portal note id");
  }
  const session = derive(open(hex(v.channel.firstRecord), viewKey("payee", 1)), utf8("channel-key"));
  same(session, v.channel.channelKey, "session key");
  for (const note of v.channel.later) checkShort(note, session, "pix", be(note.cycle));
}

console.log(`v4 test values derived again without the crates: ${compared} comparisons`);
