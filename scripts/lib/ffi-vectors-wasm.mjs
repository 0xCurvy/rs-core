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

report.version = core.version();

console.log(JSON.stringify(report));
