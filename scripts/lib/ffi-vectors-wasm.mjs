import { readFileSync } from "node:fs";
import * as core from "../../crates/wasm/pkg-node/curvy_wasm.js";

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
// returns scans as flat string arrays: [amount, tokenId, noteSecret, …] for one
// announcement, [index, outputCount, amount, tokenId, noteSecret, …] for a page,
// and [index, portalOwnerBlinding, …] for portal records.
const delivery = JSON.parse(
  readFileSync(new URL("../../crates/core/testdata/mlkem1024_delivery_vectors.json", import.meta.url), "utf8"),
);
const unhex = (text) => Uint8Array.from(text.match(/../g), (byte) => parseInt(byte, 16));
const flatOutputs = (outputs) => outputs.flatMap((o) => [o.amount, String(o.tokenId), hex(o.noteSecret)]);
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
    return found === undefined ? [] : flatOutputs(found.outputs);
  }),
);
report.mlkem1024_scan_announcements_vector_page_key_0 = JSON.stringify(
  viewKey
    .scanAnnouncements([...announcements, new Uint8Array(10)])
    .flatMap((match) => [String(match.index), String(match.outputs.length), ...flatOutputs(match.outputs)]),
);
report.mlkem1024_scan_portal_records_vector_page_key_0 = JSON.stringify(
  viewKey
    .scanPortalRecords(delivery.portalRecords.map((record) => unhex(record.portalRecord)))
    .flatMap((match) => [String(match.index), hex(match.portalOwnerBlinding)]),
);
viewKey.setScanMode("fast");
report.mlkem1024_scan_announcements_vector_page_key_0_fast = JSON.stringify(
  viewKey
    .scanAnnouncements([...announcements, new Uint8Array(10)])
    .flatMap((match) => [String(match.index), String(match.outputs.length), ...flatOutputs(match.outputs)]),
);
viewKey.free();
report.version = core.version();

console.log(JSON.stringify(report));
