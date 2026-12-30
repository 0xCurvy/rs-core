// Checks that no export of the core WASM module leaves a secret in linear memory.
// Run: node scripts/lib/wasm-secrets.cjs path/to/curvy_wasm.js [--trials N]
// (a scripts/build.sh wasm-nodejs --bls12-381 build)
//
// Each case runs in a fresh instance of the module with random secrets: it makes the
// objects it needs, calls the exports it covers, frees every object, and searches the
// whole linear memory. The search looks for the secrets of the case and the values
// derived from them, in the forms a copy can have: bytes, reversed bytes, hexadecimal,
// decimal, and the Montgomery form of a field element. Half of a value counts as found.
// The search is checked against objects that are not freed.
//
// Every export is covered by a case or named in NO_SECRET. A new one fails the check
// until it is.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");

const args = process.argv.slice(2);
const trialsAt = args.indexOf("--trials");
const trials = trialsAt < 0 ? 2 : Number(args.splice(trialsAt, 2)[1]);
assert.ok(Number.isInteger(trials) && trials > 0, "--trials takes a positive integer");
assert.equal(args.length, 1, "usage: wasm-secrets.cjs path/to/curvy_wasm.js [--trials N]");
const moduleFile = path.resolve(args[0]);
// The generated glue keeps the instance private; this copy also exports its memory.
const glue = `${fs.readFileSync(moduleFile, "utf8")}\nexports.__memory = () => Buffer.from(wasm.memory.buffer);\n`;

function freshModule() {
  const instance = new Module(moduleFile);
  instance.filename = moduleFile;
  instance.paths = Module._nodeModulePaths(path.dirname(moduleFile));
  instance._compile(glue, moduleFile);
  return instance.exports;
}

const BLS = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
const BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const BABYJUBJUB = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;

const u8 = (bytes) => new Uint8Array(bytes);
const big = (bytes) => BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
const be32 = (value) => Buffer.from(BigInt(value).toString(16).padStart(64, "0"), "hex");
const reversed = (bytes) => Buffer.from(bytes).reverse();
const hkdf = (secret, info, length) => Buffer.from(crypto.hkdfSync("sha256", secret, "curvy/account/v1", info, length));
/** 32 random bytes below 2^250, a canonical element of every field here. */
const randomSecret = () => {
  const bytes = crypto.randomBytes(32);
  bytes[0] &= 0x03;
  bytes[0] |= 0x01;
  return bytes;
};

// Every way that `secret` can be written in memory.
function patterns(name, secret, field) {
  const bytes = Buffer.from(secret);
  const forms = { bytes, reversed: reversed(bytes), hex: Buffer.from(bytes.toString("hex")) };
  if (field) {
    forms.decimal = Buffer.from(big(bytes).toString());
    forms.Montgomery = reversed(be32((big(bytes) << 256n) % field));
  }
  return Object.entries(forms).flatMap(([form, pattern]) => {
    const half = pattern.length >> 1;
    return [pattern.subarray(0, half), pattern.subarray(half)].map((part) => ({ name: `${name} (${form})`, part }));
  });
}

const found = (memory, needles) => [...new Set(needles.filter(({ part }) => memory.includes(part)).map(({ name }) => name))];

const helper = freshModule();
const tags = helper.bls12381HashOwnershipDomainTags();
const POOL = u8(Buffer.alloc(20, 7));
const TOKEN = 1;

/** The secrets of one trial and the public values that the cases use. */
function makeSecrets() {
  const account = crypto.randomBytes(32);
  const prf = crypto.randomBytes(32);
  const seed = hkdf(account, Buffer.concat([Buffer.from("mlkem1024-view-key\0"), Buffer.alloc(4)]), 64);
  const spendSecret = hkdf(account, "spend-secret", 32);
  spendSecret[0] &= 0x3f;
  const spendKey = be32(helper.bls12381Poseidon([tags.spend, big(spendSecret).toString()]));
  const nullifierKey = be32(helper.bls12381Poseidon([tags.nullifierKey, big(spendKey).toString()]));

  const live = freshModule();
  const own = live.AccountSecret.fromDeviceCopy(u8(account));
  const phrase = own.phrase();
  const pkHash = live.Bls12381SpendKey.fromAccountSecret(own).pkHash();
  const record = live.bls12381AccountAddressRecord(own, 0);
  const blob = own.wrapForPasskey(u8(prf));
  // The expanded ML-KEM private key: the 2 KiB before the implicit rejection value.
  const viewer = freshModule();
  const viewKey = viewer.MlKem1024ViewKey.fromViewKeySeed(u8(seed));
  const memory = viewer.__memory();
  const rejection = memory.lastIndexOf(seed.subarray(32));
  assert.ok(rejection > 2048, "a live view key holds its implicit rejection value");
  const expanded = Buffer.from(memory.subarray(rejection - 2048, rejection));
  const viewPublicKey = viewKey.viewPublicKey();

  const noteSecret = randomSecret();
  const noteId = be32(live.bls12381HashOwnershipDeliveredNote(pkHash, u8(noteSecret), "1000", TOKEN).noteId);
  const tree = new live.Bls12381NotesMmr();
  tree.append(u8(noteId));
  const payment = helper.mlkem1024SendPayment(viewPublicKey, { amount: "1000", tokenId: TOKEN });
  const portal = helper.mlkem1024SendPortalRecord(viewPublicKey);
  const context = { service: "service", action: "login", id: "1", expiresAt: 1, parameters: [] };
  const asked = helper.mlkem1024AccountChallenge(viewPublicKey, context);

  const accountNeedles = [
    ...patterns("account secret", account), ...patterns("passkey output", prf),
    { name: "phrase (start)", part: Buffer.from(phrase.split(" ").slice(0, 8).join(" ")) },
    { name: "phrase (end)", part: Buffer.from(phrase.split(" ").slice(-8).join(" ")) },
    ...patterns("spend secret", spendSecret, BLS), ...patterns("spend key", spendKey, BLS), ...patterns("nullifier key", nullifierKey, BLS),
    ...patterns("view key seed d", seed.subarray(0, 32)), ...patterns("view key seed z", seed.subarray(32)),
    ...Array.from({ length: 64 }, (_, i) => ({ name: "expanded view key", part: expanded.subarray(32 * i, 32 * i + 32) })),
  ];
  const noteNeedles = [
    ...patterns("note secret", noteSecret, BLS), ...patterns("received note secret", payment.noteSecret, BLS),
    ...patterns("payment secret", payment.paymentSecret), ...patterns("portal blinding", portal.portalOwnerBlinding, BLS),
    ...patterns("challenge answer", asked.answer),
  ];

  // BN254: a signing key, a viewing key and a shared secret.
  const [k, v, shared] = [randomSecret(), randomSecret(), randomSecret()];
  const meta = helper.get_meta(k.toString("hex"), v.toString("hex"));
  const sent = helper.send(meta[2], meta[3]);
  const scalarOfSeed = eddsaScalar(k);
  const bnNeedles = [
    ...patterns("k", k, BN254), ...patterns("v", v, BN254), ...patterns("shared secret", shared, BN254),
    ...patterns("secret scalar", scalarOfSeed),
  ];
  return {
    account, prf, seed, phrase, pkHash, record, blob, viewPublicKey, noteSecret, noteId, payment, portal, context, asked,
    path: tree.path(0, 1), root: tree.rootAt(1), k, v, shared, meta, sent, needles: [...accountNeedles, ...noteNeedles, ...bnNeedles],
  };
}

/** The Baby Jubjub secret scalar of an EdDSA seed, big-endian. */
function eddsaScalar(seed) {
  const h = crypto.createHash("blake2b512").update(seed).digest();
  h[0] &= 0xf8;
  h[31] = (h[31] & 0x7f) | 0x40;
  return be32((big(reversed(h.subarray(0, 32))) >> 3n) % BABYJUBJUB);
}

// Each case: the exports it covers, and the calls. `own` registers an object to free.
// `leaves` adds what a call returned to the search.
const account = (api, s, own) => own(api.AccountSecret.fromDeviceCopy(u8(s.account)));
const viewKey = (api, s, own) => own(api.MlKem1024ViewKey.fromViewKeySeed(u8(s.seed)));
const spendKey = (api, s, own) => own(api.Bls12381SpendKey.fromAccountSecret(account(api, s, own)));
const builder = (api, s, own) => own(new api.Bls12381SpendBuilder(spendKey(api, s, own), 1, POOL, 1, 2, TOKEN, s.root));
const funded = (api, s, own) => {
  const spend = builder(api, s, own);
  spend.addInput(u8(s.noteSecret), "1000", s.path);
  return spend;
};
const paid = (api, s, own) => {
  const spend = funded(api, s, own);
  spend.pay(0, s.record, "1000");
  return spend;
};
const proofJson = JSON.stringify({
  pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bls12381",
});
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const decimal = (bytes) => big(bytes).toString();
const littleEndian = (bytes) => u8(reversed(bytes));

const CASES = {
  // Accounts
  "AccountSecret.fromDeviceCopy AccountSecret.free": account,
  "AccountSecret.fromHostRandom": (api, s, own) => own(api.AccountSecret.fromHostRandom(u8(s.account), "host").secret),
  "AccountSecret.generate": (api, s, own, leaves) => leaves("generated account", own(api.AccountSecret.generate().secret).exportForDeviceCopy()),
  "AccountSecret.fromPhrase": (api, s, own) => own(api.AccountSecret.fromPhrase(s.phrase)),
  "AccountSecret.fromPasskeyPrf": (api, s, own, leaves) => leaves("derived account", own(api.AccountSecret.fromPasskeyPrf(u8(s.prf))).exportForDeviceCopy()),
  "AccountSecret.fromPasskeyPrf with another check id": (api, s) => assert.throws(() => api.AccountSecret.fromPasskeyPrf(u8(s.prf), u8(s.account))),
  "AccountSecret.unwrapWithPasskey": (api, s, own) => own(api.AccountSecret.unwrapWithPasskey(u8(s.prf), s.blob)),
  "AccountSecret.unwrapWithPasskey of another passkey": (api, s) => assert.throws(() => api.AccountSecret.unwrapWithPasskey(u8(s.shared), s.blob)),
  "AccountSecret.wrapForPasskey": (api, s, own) => account(api, s, own).wrapForPasskey(u8(s.prf)),
  "AccountSecret.exportForDeviceCopy": (api, s, own) => account(api, s, own).exportForDeviceCopy(),
  "AccountSecret.phrase": (api, s, own) => account(api, s, own).phrase(),
  "AccountSecret.accountCheckId": (api, s, own) => account(api, s, own).accountCheckId(),
  "AccountSecret.mlkem1024ViewKeySeed": (api, s, own) => account(api, s, own).mlkem1024ViewKeySeed(0),
  bls12381AccountAddressRecord: (api, s, own) => api.bls12381AccountAddressRecord(account(api, s, own), 0),
  // View keys
  "MlKem1024ViewKey.fromViewKeySeed MlKem1024ViewKey.free": viewKey,
  "MlKem1024ViewKey.fromAccountSecret": (api, s, own) => own(api.MlKem1024ViewKey.fromAccountSecret(account(api, s, own), 0)),
  "MlKem1024ViewKey.setScanMode MlKem1024ViewKey.scanMode": (api, s, own) => {
    const key = viewKey(api, s, own);
    key.setScanMode("fast");
    key.scanMode();
  },
  "MlKem1024ViewKey.setScanMode back": (api, s, own) => {
    const key = viewKey(api, s, own);
    key.setScanMode("fast");
    key.setScanMode("conformant");
  },
  "MlKem1024ViewKey.viewPublicKey": (api, s, own) => viewKey(api, s, own).viewPublicKey(),
  "MlKem1024ViewKey.viewPublicKeyHash": (api, s, own) => viewKey(api, s, own).viewPublicKeyHash(),
  "MlKem1024ViewKey.answerAccountChallenge": (api, s, own) => viewKey(api, s, own).answerAccountChallenge(s.asked.challenge, s.context),
  "MlKem1024ViewKey.selfRecords": (api, s, own, leaves) => leaves("self note secret", own(viewKey(api, s, own).selfRecords(1, POOL, s.noteId)).noteSecret(0), BLS),
  "MlKem1024ViewKey.selfRecordTags": (api, s, own) => viewKey(api, s, own).selfRecordTags(1, POOL, s.noteId),
  ...Object.fromEntries(["conformant", "fast"].flatMap((mode) => [
    [`MlKem1024ViewKey.scanAnnouncement ${mode}`, (key, s) => key.scanAnnouncement(s.payment.announcement)],
    [`MlKem1024ViewKey.scanAnnouncements ${mode}`, (key, s) => key.scanAnnouncements([s.payment.announcement, u8(crypto.randomBytes(1592))])],
    [`MlKem1024ViewKey.scanPortalRecord ${mode}`, (key, s) => key.scanPortalRecord(s.portal.portalRecord)],
    [`MlKem1024ViewKey.scanPortalRecords ${mode}`, (key, s) => key.scanPortalRecords([s.portal.portalRecord, u8(crypto.randomBytes(1576))])],
  ].map(([name, scan]) => [name, (api, s, own) => {
    const key = viewKey(api, s, own);
    key.setScanMode(mode);
    assert.ok(scan(key, s), `${name} opens`);
  }]))),
  // Payers and short records
  mlkem1024SendPayment: (api, s, own, leaves) => {
    const sent = api.mlkem1024SendPayment(s.viewPublicKey, { amount: "5", tokenId: TOKEN });
    leaves("sent note secret", sent.noteSecret, BLS);
    leaves("sent payment secret", sent.paymentSecret);
  },
  mlkem1024SendPortalRecord: (api, s, own, leaves) => leaves("sent blinding", api.mlkem1024SendPortalRecord(s.viewPublicKey).portalOwnerBlinding, BLS),
  mlkem1024AccountChallenge: (api, s, own, leaves) => leaves("expected answer", api.mlkem1024AccountChallenge(s.viewPublicKey, s.context).answer),
  mlkem1024VerifyAccountAnswer: (api, s) => api.mlkem1024VerifyAccountAnswer(s.asked.answer, s.asked.answer),
  mlkem1024SessionKey: (api, s, own, leaves) => leaves("session key", api.mlkem1024SessionKey(s.payment.paymentSecret)),
  "MlKem1024ShortRecords.linked MlKem1024ShortRecords.free": (api, s, own) => own(api.MlKem1024ShortRecords.linked(s.payment.paymentSecret)),
  "MlKem1024ShortRecords.session": (api, s, own) => own(api.MlKem1024ShortRecords.session(s.payment.paymentSecret, 2)),
  "MlKem1024ShortRecords.tags": (api, s, own) => own(api.MlKem1024ShortRecords.linked(s.payment.paymentSecret)).tags(),
  "MlKem1024ShortRecords.noteSecret": (api, s, own, leaves) => leaves("linked note secret", own(api.MlKem1024ShortRecords.linked(s.payment.paymentSecret)).noteSecret(1), BLS),
  "MlKem1024ShortRecords.seal MlKem1024ShortRecords.open": (api, s, own, leaves) => {
    const records = own(api.MlKem1024ShortRecords.linked(s.payment.paymentSecret));
    const sealed = records.seal(1, { amount: "5", tokenId: TOKEN }, s.noteId);
    leaves("opened note secret", records.open(1, sealed, s.noteId).noteSecret, BLS);
  },
  // Notes and spends
  bls12381HashOwnershipOwnerHash: (api, s) => api.bls12381HashOwnershipOwnerHash(s.pkHash, u8(s.noteSecret)),
  bls12381HashOwnershipDeliveredNote: (api, s) => api.bls12381HashOwnershipDeliveredNote(s.pkHash, u8(s.noteSecret), "1000", TOKEN),
  bls12381Poseidon: (api, s) => api.bls12381Poseidon([decimal(s.noteSecret), "1"]),
  "Bls12381ReceivedNotes Bls12381ReceivedNotes.receive Bls12381ReceivedNotes.free": (api, s, own) => {
    own(new api.Bls12381ReceivedNotes(s.pkHash)).receive(u8(s.noteSecret), "1000", TOKEN, s.noteId);
  },
  "Bls12381SpendKey.fromAccountSecret Bls12381SpendKey.free": spendKey,
  "Bls12381SpendKey.pkHash": (api, s, own) => spendKey(api, s, own).pkHash(),
  "Bls12381SpendKey.nullifierKey Bls12381NullifierKey.free": (api, s, own) => own(spendKey(api, s, own).nullifierKey()),
  "Bls12381NullifierKey.nullifier": (api, s, own) => own(spendKey(api, s, own).nullifierKey()).nullifier("5"),
  "Bls12381SpendBuilder Bls12381SpendBuilder.free": builder,
  "Bls12381SpendBuilder.addInput Bls12381SpendBuilder.total Bls12381SpendBuilder.firstNullifier": (api, s, own) => {
    const spend = funded(api, s, own);
    return [spend.total, spend.firstNullifier];
  },
  "Bls12381SpendBuilder.addInput of a wrong note": (api, s, own) => assert.throws(() => builder(api, s, own).addInput(u8(s.noteSecret), "1", s.path)),
  "Bls12381SpendBuilder.pay": (api, s, own, leaves) => leaves("paid payment secret", funded(api, s, own).pay(0, s.record, "5").paymentSecret),
  "Bls12381SpendBuilder.keep": (api, s, own) => funded(api, s, own).keep(1, viewKey(api, s, own), "5"),
  "Bls12381SpendBuilder.payFee Bls12381SpendBuilder.protocolFee": (api, s, own) => {
    const spend = paid(api, s, own);
    spend.payFee(2, s.record);
    spend.protocolFee(2);
  },
  "Bls12381SpendBuilder.setOutput Bls12381SpendBuilder.setRecord": (api, s, own) => {
    const spend = funded(api, s, own);
    spend.setOutput(0, s.pkHash, u8(s.payment.noteSecret), "1000");
    spend.setRecord(0, s.payment.announcement);
  },
  "Bls12381SpendBuilder.setFeeNote": (api, s, own) => funded(api, s, own).setFeeNote(u8(s.payment.noteSecret), "1000"),
  "Bls12381SpendBuilder.clearOutput Bls12381SpendBuilder.clearFeeNote": (api, s, own) => {
    const spend = funded(api, s, own);
    spend.setOutput(0, s.pkHash, u8(s.payment.noteSecret), "1000");
    spend.setFeeNote(u8(s.payment.noteSecret), "1");
    spend.clearOutput(0);
    spend.clearFeeNote();
  },
  "Bls12381SpendBuilder.aggregation Bls12381Spend.free": (api, s, own) => own(paid(api, s, own).aggregation(0, "1")),
  "Bls12381SpendBuilder.withdrawal": (api, s, own) => own(funded(api, s, own).withdrawal(u8(Buffer.alloc(20, 9)), "0", 0)),
  "Bls12381Spend.circuitInput": (api, s, own) => own(paid(api, s, own).aggregation(0, "1")).circuitInput(),
  "Bls12381Spend.effects Bls12381Spend.nullifiers Bls12381Spend.publicSignals Bls12381Spend.spendId Bls12381Spend.proofBytes": (api, s, own) => {
    const spend = own(paid(api, s, own).aggregation(0, "1"));
    return [spend.effects(), spend.nullifiers(), spend.publicSignals(), spend.spendId(), spend.proofBytes(proofJson, 0, 0)];
  },
  "Bls12381PortalRecovery Bls12381PortalRecovery.free Bls12381PortalRecovery.circuitInput Bls12381PortalRecovery.ownerHash Bls12381PortalRecovery.publicSignals": (api, s, own) => {
    const recovery = own(new api.Bls12381PortalRecovery(spendKey(api, s, own), u8(s.noteSecret), 1, POOL, POOL, POOL));
    return [recovery.circuitInput(), recovery.ownerHash(), recovery.publicSignals()];
  },
  // BN254
  "SeedSigner SeedSigner.publicKey SeedSigner.sign SeedSigner.free": (api, s, own) => {
    const signer = own(new api.SeedSigner(u8(s.k)));
    return [signer.publicKey(), signer.sign("5")];
  },
  "SeedSigner alone": (api, s, own) => own(new api.SeedSigner(u8(s.k))),
  "ScalarSigner ScalarSigner.publicKey ScalarSigner.sign ScalarSigner.free": (api, s, own) => {
    const signer = own(new api.ScalarSigner(littleEndian(s.k)));
    return [signer.publicKey(), signer.sign("5")];
  },
  "ScalarSigner alone": (api, s, own) => own(new api.ScalarSigner(littleEndian(s.k))),
  pubFromPrivateKey: (api, s) => api.pubFromPrivateKey(hex(s.k)),
  sign: (api, s) => api.sign("5", hex(s.k)),
  pubFromScalar: (api, s) => api.pubFromScalar(decimal(s.k)),
  signWithScalar: (api, s) => api.signWithScalar("5", decimal(s.k)),
  ephemeralPubKey: (api, s) => api.ephemeralPubKey(decimal(s.k)),
  ephemeralPubKeyBytes: (api, s) => api.ephemeralPubKeyBytes(littleEndian(s.k)),
  new_meta: (api, s, own, leaves) => api.new_meta().slice(0, 2).forEach((key, i) => leaves(`new ${"kv"[i]}`, Buffer.from(key.padStart(64, "0"), "hex"))),
  get_meta: (api, s) => api.get_meta(hex(s.k), hex(s.v)),
  send: (api, s, own, leaves) => leaves("ephemeral key", be32(api.send(s.meta[2], s.meta[3])[0]), BN254),
  "scan ScanMatch.free ScanMatch.index ScanMatch.spendingPrivKey ScanMatch.spendingPubKey": (api, s, own, leaves) => {
    const [match] = api.scan(hex(s.k), hex(s.v), [s.sent[1]], [s.sent[2]]);
    own(match);
    leaves("one-time key", Buffer.from(match.spendingPrivKey.replace(/^0x/, "").padStart(64, "0"), "hex"));
    return [match.index, match.spendingPubKey];
  },
  "viewerScan ViewerMatch.free ViewerMatch.index ViewerMatch.spendingPubKey": (api, s, own) => {
    const [match] = api.viewerScan(hex(s.v), s.meta[2], [s.sent[1]], [s.sent[2]]);
    own(match);
    return [match.index, match.spendingPubKey];
  },
  ownerHash: (api, s) => api.ownerHash("1", "2", decimal(s.shared)),
  nullifier: (api, s) => api.nullifier(decimal(s.shared), "1", "2"),
  poseidon: (api, s) => api.poseidon([decimal(s.shared), "1"]),
  encryptAmountToken: (api, s) => api.encryptAmountToken("1", "2", decimal(s.shared), "3", "4"),
  decryptAmountToken: (api, s) => api.decryptAmountToken("1", "2", decimal(s.shared), "3", "4"),
};

// Exports whose arguments and results are public.
const NO_SECRET = [
  "Bls12381CalldataBinding", "Bls12381NotesMmr", "BoundPendingCommitment", "CalldataBinding", "MerkleTree", "NotesFrontier",
  "NotesFrontierAppend", "NotesFrontierCompletedShard", "OrderedMerkleTree", "ShardedInclusionProof", "ShardedNotesTree",
  "ShardedOwnedNoteWitness", "Bls12381ReceivedNotes.forget", "Bls12381ReceivedNotes.noteIds", "bindCalldata", "bls12381BindCalldata",
  "bls12381DecodeAddressRecord", "bls12381DecodeEffects", "bls12381DecodeRecords", "bls12381DeliveryWord",
  "bls12381EncodeAddressRecord", "bls12381FieldFromBytes", "bls12381FieldToBytes", "bls12381HashOwnershipDomainTags",
  "bls12381HashOwnershipNoteId", "bls12381NotePathRoot", "bls12381ProofPoints", "dbg_isValidBN254Point", "dbg_isValidSECP256k1Point",
  "englishWordlist", "englishWordsByPrefix", "mlkem1024ViewPublicKeyHash", "noteId", "notesShardHeight", "notesShardSize",
  "notesTreeDepth", "notesTreeVersion", "prfInputDerive", "prfInputWrap", "sha256BigInt", "verifyMerkleProof", "verifyScalarSignature",
  "version",
];

/** `name` of each function, `Class` of each constructor, and `Class.member` of the rest. */
function exportNames(api) {
  const names = [];
  for (const [name, value] of Object.entries(api)) {
    if (typeof value !== "function" || name.startsWith("__")) continue;
    if (!/^class\b/.test(Function.prototype.toString.call(value))) names.push(name);
    else if (!NO_SECRET.includes(name)) {
      const source = Function.prototype.toString.call(value);
      if (/^ {4}constructor\((?!\))/m.test(source)) names.push(name);
      for (const owner of [value, value.prototype]) {
        for (const member of Object.getOwnPropertyNames(owner)) {
          if (!["length", "name", "prototype", "constructor"].includes(member) && !member.startsWith("__")) names.push(`${name}.${member}`);
        }
      }
    }
  }
  return names;
}
const covered = new Set([...Object.keys(CASES).flatMap((name) => name.split(" ")), ...NO_SECRET]);
const missing = exportNames(helper).filter((name) => !covered.has(name));
assert.deepEqual(missing, [], "exports without a case, and not in NO_SECRET");

function run(call, secrets, free) {
  const api = freshModule();
  const objects = [];
  const needles = [...secrets.needles];
  const own = (object) => {
    objects.push(object);
    return object;
  };
  call(api, secrets, own, (name, secret, field) => void needles.push(...patterns(name, secret, field)));
  if (free) for (const object of objects.reverse()) object.free();
  return found(api.__memory(), needles);
}

const leaks = new Map();
for (let trial = 0; trial < trials; trial++) {
  const secrets = makeSecrets();
  for (const [call, expected] of [
    [account, ["account secret (bytes)"]], [viewKey, ["view key seed z (bytes)", "expanded view key"]], [spendKey, ["spend key (Montgomery)"]],
    [(api, s, own) => own(new api.SeedSigner(u8(s.k))), ["k (bytes)"]],
  ]) {
    const live = run(call, secrets, false);
    for (const name of expected) assert.ok(live.includes(name), `the search does not find a live ${name}: ${live}`);
  }
  for (const [name, call] of Object.entries(CASES)) {
    for (const hit of run(call, secrets, true)) leaks.set(`${name}: ${hit}`, (leaks.get(`${name}: ${hit}`) ?? 0) + 1);
  }
}
if (leaks.size) {
  for (const [leak, count] of leaks) console.error(`left in memory in ${count} of ${trials} trials: ${leak}`);
  process.exit(1);
}
console.log(`no secret left in WASM memory: ${Object.keys(CASES).length} cases, ${trials} trials`);
