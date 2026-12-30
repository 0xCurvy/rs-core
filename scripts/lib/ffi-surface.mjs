import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// The package root the builds wrote to: CURVY_WASM_OUT_DIR, as for
// scripts/build.sh and scripts/check.sh, else crates. It must hold a build with
// --bls12-381, whose exports include the BLS12-381 functions and classes.
const packages = resolve(process.env.CURVY_WASM_OUT_DIR ?? "crates");
const wasmDeclarations = [
  resolve(packages, "wasm/pkg-node/curvy_wasm.d.ts"),
  resolve(packages, "prover/pkg-node/curvy_prover.d.ts"),
]
  .map((file) => readFileSync(file, "utf8"))
  .join("\n");
const ffiHeader = readFileSync("bindings/ffi/include/curvy.h", "utf8");

const required = {
  functions: {
    bindCalldata: "curvy_bind_calldata",
    dbg_isValidBN254Point: "curvy_is_valid_bn254_point",
    dbg_isValidSECP256k1Point: "curvy_is_valid_secp256k1_point",
    decryptAmountToken: "curvy_decrypt_amount_token",
    encryptAmountToken: "curvy_encrypt_amount_token",
    englishWordlist: "curvy_account_secret_english_wordlist",
    englishWordsByPrefix: "curvy_account_secret_english_words_by_prefix",
    ephemeralPubKey: "curvy_ephemeral_pub_key",
    ephemeralPubKeyBytes: "curvy_ephemeral_pub_key_bytes",
    get_meta: "curvy_get_meta",
    mlkem1024AccountChallenge: "curvy_mlkem1024_account_challenge",
    mlkem1024SendPayment: "curvy_mlkem1024_send_payment",
    mlkem1024SendPortalRecord: "curvy_mlkem1024_send_portal_record",
    mlkem1024SessionKey: "curvy_mlkem1024_session_key",
    mlkem1024VerifyAccountAnswer: "curvy_mlkem1024_verify_account_answer",
    mlkem1024ViewPublicKeyHash: "curvy_mlkem1024_view_public_key_hash",
    new_meta: "curvy_new_meta",
    noteId: "curvy_note_id",
    notesShardHeight: "curvy_notes_shard_height",
    notesShardSize: "curvy_notes_shard_size",
    notesTreeDepth: "curvy_notes_tree_depth",
    notesTreeVersion: "curvy_notes_tree_version",
    nullifier: "curvy_nullifier",
    ownerHash: "curvy_owner_hash",
    poseidon: "curvy_poseidon",
    prfInputDerive: "curvy_account_secret_prf_input_derive",
    prfInputWrap: "curvy_account_secret_prf_input_wrap",
    pubFromPrivateKey: "curvy_pub_from_private_key",
    pubFromScalar: "curvy_pub_from_scalar",
    scan: "curvy_scan",
    send: "curvy_send",
    sha256BigInt: "curvy_sha256_bigint",
    sign: "curvy_sign",
    signWithScalar: "curvy_sign_with_scalar",
    verifyMerkleProof: "curvy_verify_merkle_proof",
    verifyScalarSignature: "curvy_verify_scalar_signature",
    version: "curvy_version",
    viewerScan: "curvy_viewer_scan",
    bls12381AccountAddressRecord: "curvy_bls12_381_account_address_record",
    bls12381BindCalldata: "curvy_bls12_381_bind_calldata",
    bls12381DecodeEffects: "curvy_bls12_381_decode_effects",
    bls12381DecodeRecords: "curvy_bls12_381_decode_records",
    bls12381FieldFromBytes: "curvy_bls12_381_field_from_bytes",
    bls12381FieldToBytes: "curvy_bls12_381_field_to_bytes",
    bls12381DecodeAddressRecord: "curvy_bls12_381_decode_address_record",
    bls12381DeliveryWord: "curvy_bls12_381_delivery_word",
    bls12381EncodeAddressRecord: "curvy_bls12_381_encode_address_record",
    bls12381NotePathRoot: "curvy_bls12_381_note_path_root",
    bls12381ProofPoints: "curvy_bls12_381_proof_points",
    bls12381HashOwnershipDeliveredNote: "curvy_bls12_381_hash_ownership_delivered_note",
    bls12381HashOwnershipDomainTags: "curvy_bls12_381_hash_ownership_domain_tags",
    bls12381HashOwnershipNoteId: "curvy_bls12_381_hash_ownership_note_id",
    bls12381HashOwnershipOwnerHash: "curvy_bls12_381_hash_ownership_owner_hash",
    bls12381Poseidon: "curvy_bls12_381_poseidon",
  },
  classes: {
    AccountSecret: {
      free: "curvy_account_secret_free",
      accountCheckId: "curvy_account_secret_account_check_id",
      exportForDeviceCopy: "curvy_account_secret_export_for_device_copy",
      fromDeviceCopy: "curvy_account_secret_from_device_copy",
      fromHostRandom: "curvy_account_secret_from_host_random",
      fromPasskeyPrf: "curvy_account_secret_from_passkey_prf",
      fromPhrase: "curvy_account_secret_from_phrase",
      generate: "curvy_account_secret_generate",
      mlkem1024ViewKeySeed: "curvy_account_secret_mlkem1024_view_key_seed",
      phrase: "curvy_account_secret_phrase",
      unwrapWithPasskey: "curvy_account_secret_unwrap_with_passkey",
      wrapForPasskey: "curvy_account_secret_wrap_for_passkey",
    },
    MlKem1024ViewKey: {
      answerAccountChallenge: "curvy_mlkem1024_view_key_answer_account_challenge",
      free: "curvy_mlkem1024_view_key_free",
      fromAccountSecret: "curvy_mlkem1024_view_key_from_account_secret",
      fromViewKeySeed: "curvy_mlkem1024_view_key_from_view_key_seed",
      scanAnnouncement: "curvy_mlkem1024_view_key_scan_announcement",
      scanAnnouncements: "curvy_mlkem1024_view_key_scan_announcements",
      scanPortalRecord: "curvy_mlkem1024_view_key_scan_portal_record",
      scanPortalRecords: "curvy_mlkem1024_view_key_scan_portal_records",
      scanMode: "curvy_mlkem1024_view_key_scan_mode",
      selfRecordTags: "curvy_mlkem1024_view_key_self_record_tags",
      selfRecords: "curvy_mlkem1024_view_key_self_records",
      setScanMode: "curvy_mlkem1024_view_key_set_scan_mode",
      viewPublicKey: "curvy_mlkem1024_view_key_view_public_key",
      viewPublicKeyHash: "curvy_mlkem1024_view_key_view_public_key_hash",
    },
    MlKem1024ShortRecords: {
      free: "curvy_mlkem1024_short_records_free",
      linked: "curvy_mlkem1024_short_records_linked",
      noteSecret: "curvy_mlkem1024_short_records_note_secret",
      open: "curvy_mlkem1024_short_records_open",
      seal: "curvy_mlkem1024_short_records_seal",
      session: "curvy_mlkem1024_short_records_session",
      tags: "curvy_mlkem1024_short_records_tags",
    },
    BoundPendingCommitment: {
      free: "curvy_merkle_build_bound_pending_commitment",
      circuitInputJson: "curvy_merkle_build_bound_pending_commitment",
      noteIds: "curvy_merkle_build_bound_pending_commitment",
      newNotesRoot: "curvy_merkle_build_bound_pending_commitment",
      newNoteIndex: "curvy_merkle_build_bound_pending_commitment",
      commitment: "curvy_merkle_build_bound_pending_commitment",
      y: "curvy_merkle_build_bound_pending_commitment",
      x: "curvy_merkle_build_bound_pending_commitment",
    },
    CalldataBinding: {
      free: "curvy_bind_calldata",
      commitment: "curvy_bind_calldata",
      y: "curvy_bind_calldata",
      x: "curvy_bind_calldata",
    },
    SeedSigner: {
      constructor: "curvy_seed_signer_new",
      free: "curvy_seed_signer_free",
      publicKey: "curvy_seed_signer_public_key",
      sign: "curvy_seed_signer_sign",
    },
    ScalarSigner: {
      constructor: "curvy_scalar_signer_new",
      free: "curvy_scalar_signer_free",
      publicKey: "curvy_scalar_signer_public_key",
      sign: "curvy_scalar_signer_sign",
    },
    MerkleTree: {
      constructor: "curvy_merkle_new",
      free: "curvy_merkle_free",
      fromLeaves: "curvy_merkle_from_leaves",
      getIndex: "curvy_merkle_get_index",
      insert: "curvy_merkle_insert",
      insertMany: "curvy_merkle_insert_many",
      leaves: "curvy_merkle_leaves",
      proof: "curvy_merkle_proof",
      proofAt: "curvy_merkle_proof_at",
      root: "curvy_merkle_root",
      truncate: "curvy_merkle_truncate",
      buildBoundPendingCommitment: "curvy_merkle_build_bound_pending_commitment",
      nextLeafFrontier: "curvy_merkle_next_leaf_frontier",
      depth: "curvy_merkle_depth",
      leafCount: "curvy_merkle_leaf_count",
    },
    NotesFrontier: {
      constructor: "curvy_frontier_new",
      free: "curvy_frontier_free",
      append: "curvy_frontier_append",
      appendMany: "curvy_frontier_append_many",
      production: "curvy_frontier_production",
      restore: "curvy_frontier_restore",
      root: "curvy_frontier_root",
      snapshot: "curvy_frontier_snapshot",
      buildBoundPendingCommitment: "curvy_frontier_build_bound_pending_commitment",
      nextLeafFrontier: "curvy_frontier_next_leaf_frontier",
      depth: "curvy_frontier_depth",
      leafCount: "curvy_frontier_leaf_count",
      shardCount: "curvy_frontier_shard_count",
      shardHeight: "curvy_frontier_shard_height",
      shardSize: "curvy_frontier_shard_size",
    },
    NotesFrontierAppend: {
      free: "curvy_frontier_append",
      completedShardIndex: "curvy_frontier_append",
      completedShardRoot: "curvy_frontier_append",
      hasCompletedShard: "curvy_frontier_append",
      leafIndex: "curvy_frontier_append",
    },
    NotesFrontierCompletedShard: {
      free: "curvy_frontier_append_many",
      root: "curvy_frontier_append_many",
      shardIndex: "curvy_frontier_append_many",
    },
    OrderedMerkleTree: {
      constructor: "curvy_ordered_new",
      free: "curvy_ordered_free",
      fromLeaves: "curvy_ordered_from_leaves",
      insert: "curvy_ordered_insert",
      insertMany: "curvy_ordered_insert_many",
      proofAt: "curvy_ordered_proof_at",
      root: "curvy_ordered_root",
      depth: "curvy_ordered_depth",
      leafCount: "curvy_ordered_leaf_count",
    },
    ScanMatch: {
      free: "curvy_scan",
      index: "curvy_scan",
      spendingPrivKey: "curvy_scan",
      spendingPubKey: "curvy_scan",
    },
    ShardedInclusionProof: {
      free: "curvy_proof_free",
      index: "curvy_proof_index",
      leaf: "curvy_proof_leaf",
      root: "curvy_proof_root",
      siblings: "curvy_proof_siblings",
    },
    ShardedNotesTree: {
      constructor: "curvy_sharded_new",
      free: "curvy_sharded_free",
      adoptFrozenWitness: "curvy_sharded_adopt_frozen_witness",
      append: "curvy_sharded_append",
      appendMany: "curvy_sharded_append_many",
      completedShardRoot: "curvy_sharded_completed_shard_root",
      completedShardRoots: "curvy_sharded_completed_shard_roots",
      drainDirtyOwnedNotes: "curvy_sharded_drain_dirty_owned_notes",
      liveLeaves: "curvy_sharded_live_leaves",
      markOwned: "curvy_sharded_mark_owned",
      ownedNotes: "curvy_sharded_owned_notes",
      restore: "curvy_sharded_restore",
      restoreParts: "curvy_sharded_restore_parts",
      rewindLiveTo: "curvy_sharded_rewind_live_to",
      root: "curvy_sharded_root",
      snapshot: "curvy_sharded_snapshot",
      unmarkOwned: "curvy_sharded_unmark_owned",
      witness: "curvy_sharded_witness",
      completedShardCount: "curvy_sharded_completed_shard_count",
      depth: "curvy_sharded_depth",
      leafCount: "curvy_sharded_leaf_count",
      ownedNoteCount: "curvy_sharded_owned_note_count",
      shardHeight: "curvy_sharded_shard_height",
      shardSize: "curvy_sharded_shard_size",
    },
    ShardedOwnedNoteWitness: {
      free: "curvy_sharded_owned_notes",
      frozen: "curvy_sharded_owned_notes",
      leafIndex: "curvy_sharded_owned_notes",
      noteId: "curvy_sharded_owned_notes",
      withinShardSiblings: "curvy_sharded_owned_notes",
    },
    ViewerMatch: {
      free: "curvy_viewer_scan",
      index: "curvy_viewer_scan",
      spendingPubKey: "curvy_viewer_scan",
    },
    WasmResidentProver: {
      constructor: "curvy_resident_prover_new",
      free: "curvy_resident_prover_free",
      prove: "curvy_resident_prover_prove",
      numConstraints: "curvy_resident_prover_num_constraints",
      numPublic: "curvy_resident_prover_num_public",
      mode: "curvy_resident_prover_mode",
      profile: "curvy_resident_prover_profile",
      verifyingKeyDigest: "curvy_resident_prover_verifying_key_digest",
    },
    WasmProver: {
      constructor: "curvy_prover_new",
      free: "curvy_prover_free",
      prove: "curvy_prover_prove",
      numConstraints: "curvy_prover_num_constraints",
      numPublic: "curvy_prover_num_public",
    },
    WasmWitnessGraph: {
      constructor: "curvy_witness_graph_new",
      free: "curvy_witness_graph_free",
      calculate: "curvy_witness_graph_calculate",
      calculatePacked: "curvy_witness_graph_calculate_packed",
      assignmentSize: "curvy_witness_graph_assignment_size",
    },
    Bls12381CalldataBinding: {
      free: "curvy_bls12_381_bind_calldata",
      commitment: "curvy_bls12_381_bind_calldata",
      y: "curvy_bls12_381_bind_calldata",
      x: "curvy_bls12_381_bind_calldata",
    },
    Bls12381SpendKey: {
      free: "curvy_bls12_381_spend_key_free",
      fromAccountSecret: "curvy_bls12_381_spend_key_from_account_secret",
      nullifierKey: "curvy_bls12_381_spend_key_nullifier_key",
      pkHash: "curvy_bls12_381_spend_key_pk_hash",
    },
    Bls12381NullifierKey: {
      free: "curvy_bls12_381_nullifier_key_free",
      nullifier: "curvy_bls12_381_nullifier_key_nullifier",
    },
    Bls12381SpendBuilder: {
      constructor: "curvy_bls12_381_spend_builder_new",
      free: "curvy_bls12_381_spend_builder_free",
      addInput: "curvy_bls12_381_spend_builder_add_input",
      aggregation: "curvy_bls12_381_spend_builder_aggregation",
      clearFeeNote: "curvy_bls12_381_spend_builder_clear_fee_note",
      clearOutput: "curvy_bls12_381_spend_builder_clear_output",
      keep: "curvy_bls12_381_spend_builder_keep",
      pay: "curvy_bls12_381_spend_builder_pay",
      payFee: "curvy_bls12_381_spend_builder_pay_fee",
      firstNullifier: "curvy_bls12_381_spend_builder_first_nullifier",
      protocolFee: "curvy_bls12_381_spend_builder_protocol_fee",
      setFeeNote: "curvy_bls12_381_spend_builder_set_fee_note",
      setOutput: "curvy_bls12_381_spend_builder_set_output",
      setRecord: "curvy_bls12_381_spend_builder_set_record",
      total: "curvy_bls12_381_spend_builder_total",
      withdrawal: "curvy_bls12_381_spend_builder_withdrawal",
    },
    Bls12381Spend: {
      free: "curvy_bls12_381_spend_free",
      circuitInput: "curvy_bls12_381_spend_circuit_input",
      effects: "curvy_bls12_381_spend_effects",
      nullifiers: "curvy_bls12_381_spend_nullifiers",
      proofBytes: "curvy_bls12_381_spend_proof_bytes",
      publicSignals: "curvy_bls12_381_spend_public_signals",
      spendId: "curvy_bls12_381_spend_id",
    },
    Bls12381PortalRecovery: {
      constructor: "curvy_bls12_381_portal_recovery_new",
      free: "curvy_bls12_381_portal_recovery_free",
      circuitInput: "curvy_bls12_381_portal_recovery_circuit_input",
      ownerHash: "curvy_bls12_381_portal_recovery_owner_hash",
      publicSignals: "curvy_bls12_381_portal_recovery_public_signals",
    },
    Bls12381ReceivedNotes: {
      constructor: "curvy_bls12_381_received_notes_new",
      free: "curvy_bls12_381_received_notes_free",
      forget: "curvy_bls12_381_received_notes_forget",
      noteIds: "curvy_bls12_381_received_notes_note_ids",
      receive: "curvy_bls12_381_received_notes_receive",
    },
    Bls12381NotesMmr: {
      constructor: "curvy_bls12_381_notes_mmr_new",
      free: "curvy_bls12_381_notes_mmr_free",
      addBlock: "curvy_bls12_381_notes_mmr_add_block",
      append: "curvy_bls12_381_notes_mmr_append",
      blockRoots: "curvy_bls12_381_notes_mmr_block_roots",
      dropBlock: "curvy_bls12_381_notes_mmr_drop_block",
      fromBlocks: "curvy_bls12_381_notes_mmr_from_blocks",
      heldBlocks: "curvy_bls12_381_notes_mmr_held_blocks",
      noteCount: "curvy_bls12_381_notes_mmr_note_count",
      noteIds: "curvy_bls12_381_notes_mmr_note_ids",
      path: "curvy_bls12_381_notes_mmr_path",
      rootAt: "curvy_bls12_381_notes_mmr_root_at",
    },
    WasmBls12381ResidentProver: {
      constructor: "curvy_bls12_381_resident_prover_new",
      free: "curvy_bls12_381_resident_prover_free",
      prove: "curvy_bls12_381_resident_prover_prove",
      numConstraints: "curvy_bls12_381_resident_prover_num_constraints",
      numPublic: "curvy_bls12_381_resident_prover_num_public",
      mode: "curvy_bls12_381_resident_prover_mode",
      profile: "curvy_bls12_381_resident_prover_profile",
      verifyingKeyDigest: "curvy_bls12_381_resident_prover_verifying_key_digest",
    },
    WasmBls12381Prover: {
      constructor: "curvy_bls12_381_prover_new",
      free: "curvy_bls12_381_prover_free",
      prove: "curvy_bls12_381_prover_prove",
      numConstraints: "curvy_bls12_381_prover_num_constraints",
      numPublic: "curvy_bls12_381_prover_num_public",
      verifyingKeyDigest: "curvy_bls12_381_prover_verifying_key_digest",
    },
    WasmBls12381WitnessGraph: {
      constructor: "curvy_bls12_381_witness_graph_new",
      free: "curvy_bls12_381_witness_graph_free",
      calculate: "curvy_bls12_381_witness_graph_calculate",
      calculatePacked: "curvy_bls12_381_witness_graph_calculate_packed",
      assignmentSize: "curvy_bls12_381_witness_graph_assignment_size",
    },
  },
};

const wasmFunctions = new Set(
  [...wasmDeclarations.matchAll(/^export function ([A-Za-z0-9_]+)\(/gm)].map((match) => match[1]),
);
const wasmClasses = new Map(
  [...wasmDeclarations.matchAll(/^export class ([A-Za-z0-9_]+) \{([\s\S]*?)^\}/gm)].map((match) => {
    const members = new Set();
    for (const line of match[2].split("\n")) {
      if (line.includes("[Symbol.dispose]")) continue;
      if (/^\s*private\s+constructor\(/.test(line)) continue;
      const method = line.match(/^\s*(?:static\s+)?(?:private\s+)?([A-Za-z0-9_]+)\(/);
      const property = line.match(/^\s*readonly\s+([A-Za-z0-9_]+):/);
      if (method) members.add(method[1]);
      if (property) members.add(property[1]);
    }
    return [match[1], members];
  }),
);

// Functions of the C ABI that both curves or the v4 pool use. None is deprecated. The
// account-secret and ML-KEM-1024 functions take and return bytes, amounts and
// token ids, never a field element.
const curveIndependent = [
  "curvy_account_secret_account_check_id",
  "curvy_account_secret_english_wordlist",
  "curvy_account_secret_english_words_by_prefix",
  "curvy_account_secret_export_for_device_copy",
  "curvy_account_secret_free",
  "curvy_account_secret_from_device_copy",
  "curvy_account_secret_from_host_random",
  "curvy_account_secret_from_passkey_prf",
  "curvy_account_secret_from_phrase",
  "curvy_account_secret_generate",
  "curvy_account_secret_mlkem1024_view_key_seed",
  "curvy_account_secret_phrase",
  "curvy_account_secret_prf_input_derive",
  "curvy_account_secret_prf_input_wrap",
  "curvy_account_secret_unwrap_with_passkey",
  "curvy_account_secret_wrap_for_passkey",
  "curvy_bytes_free",
  "curvy_init",
  "curvy_last_error",
  "curvy_last_error_code",
  "curvy_last_error_value",
  "curvy_mlkem1024_account_challenge",
  "curvy_mlkem1024_send_payment",
  "curvy_mlkem1024_send_portal_record",
  "curvy_mlkem1024_session_key",
  "curvy_mlkem1024_short_records_free",
  "curvy_mlkem1024_short_records_linked",
  "curvy_mlkem1024_short_records_note_secret",
  "curvy_mlkem1024_short_records_open",
  "curvy_mlkem1024_short_records_seal",
  "curvy_mlkem1024_short_records_session",
  "curvy_mlkem1024_short_records_tags",
  "curvy_mlkem1024_view_key_answer_account_challenge",
  "curvy_mlkem1024_view_key_free",
  "curvy_mlkem1024_view_key_from_account_secret",
  "curvy_mlkem1024_view_key_from_view_key_seed",
  "curvy_mlkem1024_view_key_scan_announcement",
  "curvy_mlkem1024_view_key_scan_announcements",
  "curvy_mlkem1024_view_key_scan_mode",
  "curvy_mlkem1024_view_key_scan_portal_record",
  "curvy_mlkem1024_view_key_scan_portal_records",
  "curvy_mlkem1024_view_key_self_record_tags",
  "curvy_mlkem1024_view_key_self_records",
  "curvy_mlkem1024_view_key_set_scan_mode",
  "curvy_mlkem1024_view_key_view_public_key",
  "curvy_mlkem1024_view_key_view_public_key_hash",
  "curvy_mlkem1024_view_public_key_hash",
  "curvy_string_free",
  "curvy_version",
  "curvy_mlkem1024_verify_account_answer",
];
// Functions with no WASM counterpart. WASM returns objects and typed errors where
// C writes bytes and keeps a code.
const cOnly = [
  "curvy_bls12_381_resident_prover_new_compiled_sage",
  "curvy_bls12_381_resident_prover_new_sage",
  "curvy_resident_prover_new_compiled_sage",
  "curvy_resident_prover_new_sage",
  "curvy_mlkem1024_decode_opened_output",
];
// Functions that only BN254 uses and that carry no `curve` name.
const bn254Only = ["curvy_is_valid_secp256k1_point", "curvy_sha256_bigint"];
// The deprecation note of a BN254 function is `removalNote`. The note of a
// prover or witness-graph function `curvy_<name>` adds "; use
// curvy_bls12_381_<name>".
const removalNote = "BN254 is removed in a future release";
const bn254OnlyNote = "used by BN254 only, which is removed in a future release";
const withReplacement = /^curvy_(prover|resident_prover|witness_graph)_/;

// The header without comments and preprocessor lines: its declarations, each
// with its deprecation note, if any.
const comments = /\/\*[\s\S]*?\*\/|\/\/[^\n]*/g;
const noteTexts = [];
const headerCode = ffiHeader
  .replace(comments, "")
  .split("\n")
  .filter((line) => !line.startsWith("#") && line.trim() !== "CURVY_MUST_USE")
  .join("\n")
  .replace(/CURVY_DEPRECATED\("([^"]*)"\)/g, (_, note) => `CURVY_DEPRECATED(${noteTexts.push(note) - 1})`);
const ffiFunctions = new Map();
for (const statement of headerCode.split(";")) {
  const declaration = statement.match(
    /^\s*(?:extern "C" \{\s*)?(?:CURVY_DEPRECATED\((\d+)\)\s*)?[^()"]*?\b(curvy_[a-z0-9_]+)\s*\(/,
  );
  if (declaration) {
    ffiFunctions.set(declaration[2], declaration[1] === undefined ? null : noteTexts[Number(declaration[1])]);
  }
}
const ffiSymbols = new Set(ffiFunctions.keys());

const errors = [];
for (const name of wasmFunctions) {
  const ffiSymbol = required.functions[name];
  if (!ffiSymbol) errors.push(`unmapped WASM function: ${name}`);
  else if (!ffiSymbols.has(ffiSymbol)) errors.push(`missing FFI symbol ${ffiSymbol} for ${name}`);
}
// A removed WASM function must not leave a dead mapping behind, or the next
// reader takes the table as proof of a surface that no longer exists.
for (const name of Object.keys(required.functions)) {
  if (!wasmFunctions.has(name)) errors.push(`stale FFI function mapping: ${name}`);
}
for (const name of Object.keys(required.classes)) {
  if (!wasmClasses.has(name)) errors.push(`stale FFI class mapping: ${name}`);
}
for (const [className, members] of wasmClasses) {
  const mappings = required.classes[className];
  if (!mappings) {
    errors.push(`unmapped WASM class: ${className}`);
    continue;
  }
  for (const member of members) {
    if (!Object.hasOwn(mappings, member)) {
      errors.push(`unmapped WASM class member: ${className}.${member}`);
      continue;
    }
    const symbol = mappings[member];
    if (!ffiSymbols.has(symbol)) errors.push(`missing FFI symbol ${symbol} for ${className}.${member}`);
  }
  for (const member of Object.keys(mappings)) {
    if (!members.has(member)) errors.push(`stale FFI class mapping: ${className}.${member}`);
  }
}

// A comment of the header names only declared functions.
const commentedNames = new Set(
  [...ffiHeader.matchAll(comments)].flatMap(([comment]) => comment.match(/\bcurvy_[a-z0-9_]*/g) ?? []),
);
for (const name of commentedNames) {
  if (!ffiSymbols.has(name)) errors.push(`header comment names an undeclared function: ${name}`);
}

// Every function is mapped to the WASM API, listed as curve-independent, or
// listed as C-only; the lists name only declared functions.
const mapped = new Set(Object.values(required.functions));
for (const members of Object.values(required.classes)) {
  for (const symbol of Object.values(members)) mapped.add(symbol);
}
for (const symbol of [...curveIndependent, ...cOnly]) {
  if (!ffiSymbols.has(symbol)) errors.push(`stale FFI function list entry: ${symbol}`);
}
for (const symbol of ffiSymbols) {
  if (!mapped.has(symbol) && !curveIndependent.includes(symbol) && !cOnly.includes(symbol)) {
    errors.push(`FFI function covered by no rule: ${symbol}`);
  }
}
for (const symbol of bn254Only) {
  if (!ffiSymbols.has(symbol)) errors.push(`stale entry of the BN254-only functions: ${symbol}`);
}

// A BN254 function carries its deprecation note, and a replacement the note
// names is declared; a BLS12-381 function and a shared one carry no note.
const noteMarkers = noteTexts.length;
const notes = [...ffiFunctions.values()].filter((note) => note !== null).length;
if (noteMarkers !== notes) errors.push(`${noteMarkers - notes} CURVY_DEPRECATED markers do not precede a function`);
for (const [symbol, note] of ffiFunctions) {
  const shared = curveIndependent.includes(symbol) || symbol === "curvy_mlkem1024_decode_opened_output";
  if (shared || symbol.startsWith("curvy_bls12_381_")) {
    if (note !== null) errors.push(`${symbol} is deprecated: ${note}`);
    continue;
  }
  const replacement = withReplacement.test(symbol) ? `curvy_bls12_381_${symbol.slice("curvy_".length)}` : null;
  let expected = replacement === null ? removalNote : `${removalNote}; use ${replacement}`;
  if (bn254Only.includes(symbol)) expected = bn254OnlyNote;
  if (note === null) errors.push(`BN254 function without a deprecation note: ${symbol}`);
  else if (note !== expected) errors.push(`unexpected deprecation note on ${symbol}: ${note} (expected: ${expected})`);
  if (replacement !== null && !ffiSymbols.has(replacement)) {
    errors.push(`deprecation note of ${symbol} names an undeclared function: ${replacement}`);
  }
}

if (errors.length > 0) {
  throw new Error(`WASM/FFI surface drift:\n${errors.map((error) => `- ${error}`).join("\n")}`);
}

const classMemberCount = [...wasmClasses.values()].reduce((total, members) => total + members.size, 0);
console.log(
  `FFI covers ${wasmFunctions.size} WASM functions and ${classMemberCount} members across ${wasmClasses.size} WASM classes`,
);
