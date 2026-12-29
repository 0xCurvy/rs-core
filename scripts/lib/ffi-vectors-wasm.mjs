import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// The package root the builds wrote to: CURVY_WASM_OUT_DIR, as for
// scripts/build.sh and scripts/check.sh, else crates.
const repository = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const packages = resolve(repository, process.env.CURVY_WASM_OUT_DIR ?? "crates");
const core = await import(pathToFileURL(resolve(packages, "wasm/pkg-node/curvy_wasm.js")).href);

const hex = (bytes) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

const fieldBytes = (value) => {
  const buffer = new Uint8Array(32);
  new DataView(buffer.buffer).setBigUint64(24, BigInt(value));
  return buffer;
};

const packFields = (values) => {
  const buffer = new Uint8Array(values.length * 32);
  values.forEach((value, i) => buffer.set(fieldBytes(value), i * 32));
  return buffer;
};
const decimal = (bytes) => BigInt(`0x${hex(bytes)}`).toString();
// The C ABI returns one string array, the proof's public signals last and in
// their order: [circuitInputJson, newNotesRoot, newNoteIndex, commitment, y, x].
const boundCommitment = (commitment) =>
  JSON.stringify([
    commitment.circuitInputJson,
    decimal(commitment.newNotesRoot),
    String(commitment.newNoteIndex),
    decimal(commitment.commitment),
    decimal(commitment.y),
    decimal(commitment.x),
  ]);

const report = {};
report.poseidon_1_2_3 = core.poseidon(["1", "2", "3"]);
report.poseidon_42 = core.poseidon(["42"]);
report.sha256_bigint_1_2 = core.sha256BigInt(["1", "2"]);
report.owner_hash = core.ownerHash("1", "2", "3");
report.note_id = core.noteId("7", "1000000", "5");
report.nullifier = core.nullifier("3", "1", "2");
const binding = core.bindCalldata(["1", "2", "3"]);
report.bind_calldata_1_2_3 = JSON.stringify([binding.commitment, binding.y, binding.x]);

const privateKey = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
const scalar = "2736030358979909402780800718157159386076813972158567259200215660948447373040";
report.pub_from_private_key = JSON.stringify(core.pubFromPrivateKey(privateKey));
report.pub_from_scalar = JSON.stringify(core.pubFromScalar(scalar));
report.ephemeral_pub_key = JSON.stringify(core.ephemeralPubKey("12345"));
report.sign = JSON.stringify(core.sign("1234567890", privateKey));
report.sign_with_scalar = JSON.stringify(core.signWithScalar("1234567890", scalar));

const encrypted = core.encryptAmountToken("1000000", "5", "999", "111", "222");
report.encrypt_amount_token = JSON.stringify(encrypted);
report.decrypt_amount_token = JSON.stringify(
  core.decryptAmountToken(encrypted[0], encrypted[1], "999", "111", "222"),
);

report.get_meta = JSON.stringify(
  core.get_meta(
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  ),
);

report.notes_tree_depth = core.notesTreeDepth();
report.notes_tree_version = core.notesTreeVersion();
report.notes_shard_height = core.notesShardHeight();
report.notes_shard_size = core.notesShardSize();

const tree = new core.MerkleTree(8);
for (let leaf = 1; leaf <= 5; leaf++) tree.insert(fieldBytes(leaf));
report.merkle_root_depth8_leaves1to5 = hex(tree.root());
const proof = tree.proof(fieldBytes(3));
report.merkle_proof_leaf3_siblings = hex(proof.siblings);
report.merkle_proof_verifies = core.verifyMerkleProof(
  8,
  fieldBytes(3),
  2,
  proof.siblings,
  tree.root(),
);
report.merkle_next_leaf_frontier_depth8_leaves1to5 = hex(tree.nextLeafFrontier());
report.merkle_bound_pending_commitment_batch4_ids6to7 = boundCommitment(
  tree.buildBoundPendingCommitment(4, packFields([6, 7])),
);

const packed = new Uint8Array(9 * 32);
for (let note = 1; note <= 9; note++) packed.set(fieldBytes(note), (note - 1) * 32);
const sharded = new core.ShardedNotesTree(10, 2);
sharded.appendMany(packed);
report.sharded_root_depth10_shard2_9notes = hex(sharded.root());
report.sharded_completed_shard_count = sharded.completedShardCount;

const frontier = new core.NotesFrontier(10, 2);
frontier.appendMany(packed);
report.frontier_root_depth10_shard2_9notes = hex(frontier.root());
report.frontier_next_leaf_frontier_depth10_shard2_9notes = hex(frontier.nextLeafFrontier());
report.frontier_bound_pending_commitment_batch4_ids10to12 = boundCommitment(
  frontier.buildBoundPendingCommitment(4, packFields([10, 11, 12])),
);
report.account_secret_prf_input_derive = hex(core.prfInputDerive());
report.account_secret_prf_input_wrap = hex(core.prfInputWrap());
const counting = Uint8Array.from({ length: 32 }, (_, i) => i);
const derived = core.AccountSecret.fromPasskeyPrf(counting);
report.account_secret_from_passkey_prf_0_to_31 = hex(derived.exportForDeviceCopy());
report.account_secret_check_id_from_passkey_prf_0_to_31 = hex(derived.accountCheckId());
report.account_secret_wrap_for_passkey_0x42 = hex(derived.wrapForPasskey(new Uint8Array(32).fill(0x42)));
for (const keyVersion of [0, 2 ** 32 - 1]) {
  report[`account_secret_mlkem1024_view_key_seed_${keyVersion}`] = hex(derived.mlkem1024ViewKeySeed(keyVersion));
}
report.account_secret_phrase_from_passkey_prf_0_to_31 = derived.phrase();
derived.free();
const copy = core.AccountSecret.fromDeviceCopy(counting);
report.account_secret_phrase_device_copy_0_to_31 = copy.phrase();
copy.free();
const phraseOutcome = (phrase) => {
  try {
    const secret = core.AccountSecret.fromPhrase(phrase);
    const bytes = hex(secret.exportForDeviceCopy());
    secret.free();
    return bytes;
  } catch (error) {
    if (error.code === "word-count") return `word-count:${error.wordCount}`;
    if (error.code === "unknown-word") return `unknown-word:${error.position}`;
    if (error.code === "checksum") return "checksum";
    if (error.code === "zero-secret") return "zero-secret";
    throw error;
  }
};
const zeroPhrase = [...Array(23).fill("abandon"), "art"];
const unknownWord = zeroPhrase.slice();
unknownWord[6] = "bitcoin";
const badChecksum = zeroPhrase.slice();
badChecksum[23] = "abandon";
report.account_secret_from_phrase_outcomes = JSON.stringify([
  phraseOutcome(zeroPhrase.join(" ")),
  phraseOutcome(`  ${zeroPhrase.join("  ").toUpperCase()}\t`),
  phraseOutcome(zeroPhrase.slice(0, 12).join(" ")),
  phraseOutcome(unknownWord.join(" ")),
  phraseOutcome(badChecksum.join(" ")),
]);
report.account_secret_english_words_by_prefix_ab = JSON.stringify(core.englishWordsByPrefix("ab"));
report.account_secret_english_wordlist = JSON.stringify(core.englishWordlist());

// ML-KEM-1024 delivery: view keys and scans of the committed vectors. The C ABI
// returns scans as flat string arrays: [paymentSecret, amount, tokenId,
// noteSecret] for one announcement, the same after its index for each match of a
// page, and [index, portalOwnerBlinding, …] for portal records.
const delivery = JSON.parse(
  readFileSync(new URL("../../crates/core/testdata/mlkem1024_delivery_vectors.json", import.meta.url), "utf8"),
);
const unhex = (text) => Uint8Array.from(text.match(/../g), (byte) => parseInt(byte, 16));
const flatOutput = (o) => [o.amount, String(o.tokenId), hex(o.noteSecret)];
const flatPayment = (payment) => [hex(payment.paymentSecret), ...flatOutput(payment.output)];
const viewKey = core.MlKem1024ViewKey.fromViewKeySeed(unhex(delivery.viewKeys[0].viewKeySeed));
report.mlkem1024_view_public_key_vector_key_0 = hex(viewKey.viewPublicKey());
report.mlkem1024_view_public_key_hash_vector_key_0 = hex(viewKey.viewPublicKeyHash());
report.mlkem1024_view_public_key_hash_of_vector_key_1 = hex(
  core.mlkem1024ViewPublicKeyHash(unhex(delivery.viewKeys[1].viewPublicKey)),
);
const versionSecret = core.AccountSecret.fromPasskeyPrf(counting);
const versioned = core.MlKem1024ViewKey.fromAccountSecret(versionSecret, 7);
report.mlkem1024_view_public_key_hash_from_passkey_prf_0_to_31_version_7 = hex(versioned.viewPublicKeyHash());
versioned.free();
versionSecret.free();
const announcements = delivery.payments.map((payment) => unhex(payment.announcement));
report.mlkem1024_scan_announcement_vector_payments_key_0 = JSON.stringify(
  announcements.map((announcement) => {
    const found = viewKey.scanAnnouncement(announcement);
    return found === undefined ? [] : flatPayment(found);
  }),
);
report.mlkem1024_scan_announcements_vector_page_key_0 = JSON.stringify(
  viewKey
    .scanAnnouncements([...announcements, new Uint8Array(10)])
    .flatMap((match) => [String(match.index), ...flatPayment(match)]),
);
report.mlkem1024_scan_portal_records_vector_page_key_0 = JSON.stringify(
  viewKey
    .scanPortalRecords(delivery.portalRecords.map((record) => unhex(record.portalRecord)))
    .flatMap((match) => [String(match.index), hex(match.portalOwnerBlinding)]),
);
// The ciphertext of a portal record stands in for an account challenge.
report.mlkem1024_answer_account_challenge_vector_portal_record_0_key_0 = hex(
  viewKey.answerAccountChallenge(
    unhex(delivery.portalRecords[0].portalRecord).slice(0, 1568),
    new TextEncoder().encode("service|login|record|id|expiry"),
  ),
);
viewKey.setScanMode("fast");
report.mlkem1024_scan_announcements_vector_page_key_0_fast = JSON.stringify(
  viewKey
    .scanAnnouncements([...announcements, new Uint8Array(10)])
    .flatMap((match) => [String(match.index), ...flatPayment(match)]),
);

// Short records of every kind: the tags, and each slot's note secret and record
// of one output beside note id 0x5a….
const pool = new Uint8Array(20).fill(0x11);
const nullifiers = Uint8Array.from({ length: 96 }, (_, i) => i);
report.mlkem1024_self_record_tags_key_0_three_spends = hex(viewKey.selfRecordTags(100, pool, nullifiers));
const paymentSecret = unhex(delivery.payments[0].paymentSecret);
const sessionKey = core.mlkem1024SessionKey(paymentSecret);
report.mlkem1024_session_key_vector_payment_0 = hex(sessionKey);
const recordNoteId = new Uint8Array(32).fill(0x5a);
for (const [kind, records] of Object.entries({
  self: viewKey.selfRecords(100, pool, nullifiers.slice(0, 32)),
  linked: core.MlKem1024ShortRecords.linked(paymentSecret),
  session: core.MlKem1024ShortRecords.session(sessionKey, 7),
})) {
  const made = [hex(records.tags())];
  for (const slot of [0, 1, 2, 3]) {
    const record = records.seal(slot, { amount: "123456789", tokenId: 3 }, recordNoteId);
    const opened = records.open(slot, record, recordNoteId);
    made.push(hex(records.noteSecret(slot)), hex(record), JSON.stringify(flatOutput(opened)));
  }
  records.free();
  report[`mlkem1024_${kind}_records`] = JSON.stringify(made);
}
viewKey.free();

// BLS12-381
const G1_X =
  "3685416753713387016781088315183077757961620795782546409894578378688607592378376318836054947676345821548104185464507";
const G1_Y =
  "1339506544944476473020471379941921221584933875938349620426543736416511423956333506472724655353366534992391756441569";
const stealthVectors = JSON.parse(
  readFileSync(resolve(repository, "crates/core/testdata/stealth_bls12_381_vectors.json"), "utf8"),
);

report.bls12_381_poseidon_1_2_3 = core.bls12381Poseidon(["1", "2", "3"]);
report.bls12_381_poseidon_42 = core.bls12381Poseidon(["42"]);
report.bls12_381_owner_hash = core.bls12381OwnerHash("1", "2", "3");
report.bls12_381_note_id = core.bls12381NoteId("7", "1000000", "5");
report.bls12_381_nullifier = core.bls12381Nullifier("3", "1", "2");
const blsBinding = core.bls12381BindCalldata(["1", "2", "3"]);
report.bls12_381_bind_calldata_1_2_3 = JSON.stringify([
  blsBinding.commitment,
  blsBinding.y,
  blsBinding.x,
]);

const blsPublic = core.bls12381PubFromScalar(scalar);
report.bls12_381_pub_from_private_key = JSON.stringify(core.bls12381PubFromPrivateKey(privateKey));
report.bls12_381_pub_from_scalar = JSON.stringify(blsPublic);
report.bls12_381_sign = JSON.stringify(core.bls12381Sign("1234567890", privateKey));
const blsSignature = core.bls12381SignWithScalar("1234567890", scalar);
report.bls12_381_sign_with_scalar = JSON.stringify(blsSignature);
const verifyBls = (message) =>
  core.bls12381VerifySignature(
    message,
    blsPublic[0],
    blsPublic[1],
    blsSignature[0],
    blsSignature[1],
    blsSignature[2],
  );
report.bls12_381_verify_signature = verifyBls("1234567890");
report.bls12_381_verify_signature_wrong_message = verifyBls("1234567891");

const blsEncrypted = core.bls12381EncryptAmountToken("1000000", "5", "999", G1_X, G1_Y);
report.bls12_381_encrypt_amount_token = JSON.stringify(blsEncrypted);
report.bls12_381_decrypt_amount_token = JSON.stringify(
  core.bls12381DecryptAmountToken(blsEncrypted[0], blsEncrypted[1], "999", G1_X, G1_Y),
);

const blsMeta = core.bls12381GetMeta(
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "0edcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
);
report.bls12_381_get_meta = JSON.stringify(blsMeta);
report.bls12_381_shared_secret = core.bls12381SharedSecret(blsMeta[2]);
report.bls12_381_is_valid_g1_point_generator = core.bls12381IsValidG1Point(`${G1_X}.${G1_Y}`);
report.bls12_381_is_valid_g1_point_order_3 = core.bls12381IsValidG1Point("0.2");
const blsLimbs = core.bls12381EncodeEphemeralKey(G1_X, G1_Y);
report.bls12_381_encode_ephemeral_key = JSON.stringify(blsLimbs);
report.bls12_381_decode_ephemeral_key = JSON.stringify(
  core.bls12381DecodeEphemeralKey(blsLimbs[0], blsLimbs[1]),
);

const scanCase = stealthVectors.scan[0];
const scanMeta = core.bls12381GetMeta(scanCase.k, scanCase.v);
report.bls12_381_scan = JSON.stringify(
  core
    .bls12381Scan(scanCase.k, scanCase.v, scanCase.Rs, scanCase.viewTags)
    .flatMap((match) => [String(match.index), match.spendingPubKey, match.spendingPrivKey]),
);
report.bls12_381_viewer_scan = JSON.stringify(
  core
    .bls12381ViewerScan(scanCase.v, scanMeta[2], scanCase.Rs, scanCase.viewTags)
    .flatMap((match) => [String(match.index), match.spendingPubKey]),
);

const blsTree = new core.Bls12381MerkleTree(8);
for (let leaf = 1; leaf <= 5; leaf++) blsTree.insert(fieldBytes(leaf));
report.bls12_381_merkle_root_depth8_leaves1to5 = hex(blsTree.root());
const blsProof = blsTree.proof(fieldBytes(3));
report.bls12_381_merkle_proof_leaf3_siblings = hex(blsProof.siblings);
report.bls12_381_merkle_proof_verifies = core.bls12381VerifyMerkleProof(
  8,
  fieldBytes(3),
  2,
  blsProof.siblings,
  blsTree.root(),
);
report.bls12_381_merkle_next_leaf_frontier_depth8_leaves1to5 = hex(blsTree.nextLeafFrontier());
report.bls12_381_merkle_bound_pending_commitment_batch4_ids6to7 = boundCommitment(
  blsTree.buildBoundPendingCommitment(4, packFields([6, 7])),
);

const blsSharded = new core.Bls12381ShardedNotesTree(10, 2);
blsSharded.appendMany(packed);
report.bls12_381_sharded_root_depth10_shard2_9notes = hex(blsSharded.root());
report.bls12_381_sharded_completed_shard_count = blsSharded.completedShardCount;

const blsFrontier = new core.Bls12381NotesFrontier(10, 2);
blsFrontier.appendMany(packed);
report.bls12_381_frontier_root_depth10_shard2_9notes = hex(blsFrontier.root());
report.bls12_381_frontier_next_leaf_frontier_depth10_shard2_9notes = hex(
  blsFrontier.nextLeafFrontier(),
);
report.bls12_381_frontier_bound_pending_commitment_batch4_ids10to12 = boundCommitment(
  blsFrontier.buildBoundPendingCommitment(4, packFields([10, 11, 12])),
);

// The delivery word and the published address record of the payee. The C ABI
// returns [features, keyVersion, pkHash, viewPublicKey, code].
report.bls12_381_delivery_word_0_to_255 = core.bls12381DeliveryWord(Uint8Array.from({ length: 256 }, (_, i) => i));
const published = JSON.parse(readFileSync(new URL("../../crates/core/testdata/v4_delivery.json", import.meta.url), "utf8"));
const address = core.bls12381DecodeAddressRecord(unhex(published.accounts.payee.addressRecord));
report.bls12_381_decode_address_record_payee = JSON.stringify([
  String(address.features),
  String(address.keyVersion),
  address.pkHash,
  hex(address.viewPublicKey),
  address.code,
]);
report.bls12_381_encode_address_record_version_7_pk_hash_42 = hex(
  core.bls12381EncodeAddressRecord(7, "42", address.viewPublicKey),
);

// The notes tree of leaves 1 to 1500 at three counts, and a path to each root.
const leaves = new Uint8Array(1500 * 32);
for (let i = 0; i < 1500; i++) new DataView(leaves.buffer).setUint32(32 * i + 28, i + 1);
const notes = new core.Bls12381NotesMmr();
notes.append(leaves);
report.bls12_381_notes_mmr_block_roots_1500 = hex(notes.blockRoots());
report.bls12_381_notes_mmr_roots_and_paths_1500 = JSON.stringify(
  [[700, 3], [1024, 1023], [1500, 1490]].map(([count, leaf]) => {
    const path = notes.path(leaf, count);
    const noteId = leaves.slice(32 * leaf, 32 * leaf + 32);
    return [hex(notes.rootAt(count)), hex(path), hex(core.bls12381NotePathRoot(path, noteId))];
  }),
);

// A payment and a withdrawal of two notes of an account in a tree of its own, and a
// recovery of a portal of the account.
{
  const bytes = (length, fill) => new Uint8Array(length).fill(fill);
  const proof = JSON.stringify({
    pi_a: ["1", "2", "1"],
    pi_b: [["3", "4"], ["5", "6"], ["1", "0"]],
    pi_c: ["7", "8", "1"],
    protocol: "groth16",
    curve: "bls12381",
  });
  const account = core.AccountSecret.fromDeviceCopy(bytes(32, 9));
  const key = core.Bls12381SpendKey.fromAccountSecret(account);
  const own = key.pkHash();
  const tree = new core.Bls12381NotesMmr();
  const noteIds = new Uint8Array(64);
  [[1, "400"], [2, "600"]].forEach(([fill, amount], i) => {
    const { noteId } = core.bls12381HashOwnershipDeliveredNote(own, bytes(32, fill), amount, 7);
    noteIds.set(Buffer.from(BigInt(noteId).toString(16).padStart(64, "0"), "hex"), 32 * i);
  });
  tree.append(noteIds);
  const root = tree.rootAt(2);
  const build = (size) => {
    const spend = new core.Bls12381SpendBuilder(key, 11155111, bytes(20, 0x44), 1, size, 7, root);
    spend.addInput(bytes(32, 1), "400", tree.path(0, 2));
    spend.addInput(bytes(32, 2), "600", tree.path(1, 2));
    return spend;
  };
  const described = (spend) =>
    [spend.nullifiers(), spend.effects(), spend.spendId(), spend.publicSignals(), spend.proofBytes(proof, 1, 77)]
      .map(hex)
      .concat(spend.circuitInput());
  const payment = build(5);
  payment.setOutput(0, "42", bytes(32, 3), "500");
  payment.setOutput(2, own, bytes(32, 4), "499");
  payment.setFeeNote(bytes(32, 5), "1");
  [[0, 24], [2, 1592], [3, 1592]].forEach(([slot, length]) => payment.setRecord(slot, bytes(length, slot)));
  report.bls12_381_spend_payment = JSON.stringify([payment.protocolFee(2), ...described(payment.aggregation(2, "43"))]);
  report.bls12_381_spend_withdrawal = JSON.stringify(described(build(2).withdrawal(bytes(20, 0xc0), "5", 50000)));
  const recovery = new core.Bls12381PortalRecovery(
    key, bytes(32, 3), 42161, bytes(20, 0x12), bytes(20, 0xee), bytes(20, 0xbe),
  );
  report.bls12_381_portal_recovery = JSON.stringify([
    recovery.ownerHash(), hex(recovery.publicSignals()), recovery.circuitInput(),
  ]);
}
notes.free();

// Hash note ownership: the published test values. The C ABI returns the domain
// tags and a delivered note as JSON string arrays.
const ownership = JSON.parse(
  readFileSync(new URL("../../crates/core/testdata/v4_ownership.json", import.meta.url), "utf8"),
);
const tags = core.bls12381HashOwnershipDomainTags();
report.bls12_381_hash_ownership_domain_tags = JSON.stringify([
  tags.spend,
  tags.ownerKey,
  tags.nullifierKey,
  tags.owner,
  tags.noteId,
  tags.nullifier,
  tags.padding,
]);
const ownerAccount = core.AccountSecret.fromPasskeyPrf(counting);
const spendKey = core.Bls12381SpendKey.fromAccountSecret(ownerAccount);
report.bls12_381_spend_key_pk_hash_from_passkey_prf_0_to_31 = spendKey.pkHash();
const nullifierKey = spendKey.nullifierKey();
report.bls12_381_nullifier_key_nullifier_from_passkey_prf_0_to_31_note_42 = nullifierKey.nullifier("42");
nullifierKey.free();
spendKey.free();
ownerAccount.free();
const sharedSecret = new Uint8Array(32).fill(0x2a);
report.bls12_381_hash_ownership_owner_hash_1_0x2a = core.bls12381HashOwnershipOwnerHash("1", sharedSecret);
report.bls12_381_hash_ownership_note_id_1_1_3 = core.bls12381HashOwnershipNoteId("1", "1", 3);
report.bls12_381_hash_ownership_delivered_notes_0x2a = JSON.stringify(
  ownership.notes.map((note) => {
    const delivered = core.bls12381HashOwnershipDeliveredNote(note.pkHash, sharedSecret, note.amount, Number(note.token));
    return [delivered.ownerHash, delivered.noteId];
  }),
);

report.version = core.version();

console.log(JSON.stringify(report));
