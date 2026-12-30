// One private payment, from the payee's address record to the received note.
//
//   scripts/build.sh wasm-nodejs --bls12-381
//   node crates/wasm/examples/v4-payment.cjs [path/to/curvy_wasm.js]
//
// In a browser, import the same names from "@0xcurvy/rs-core-wasm/core" and call `init()`
// first. The pool, the prover and the network are left out: comments mark where they belong.

const assert = require("node:assert/strict");
const path = require("node:path");
const {
  AccountSecret, Bls12381NotesMmr, Bls12381ReceivedNotes, Bls12381SpendBuilder, Bls12381SpendKey, MlKem1024ViewKey,
  bls12381AccountAddressRecord, bls12381DecodeEffects, bls12381DecodeRecords, bls12381FieldToBytes,
  bls12381HashOwnershipDeliveredNote,
} = require(path.resolve(process.argv[2] ?? path.join(__dirname, "../pkg-node/curvy_wasm.js")));

const KEY_VERSION = 0; // an account's first view key
const TOKEN = 1;
const FEE_RATE = 2; // the pool's, in parts per thousand
const CHAIN_ID = 1;
const POOL = new Uint8Array(20).fill(0x44);

function createAccount() {
  const { secret } = AccountSecret.generate();
  // Show `secret.phrase()` to the user, or wrap the secret for a passkey, before
  // `free()`: nothing else recovers the account.
  const spendKey = Bls12381SpendKey.fromAccountSecret(secret);
  const viewKey = MlKem1024ViewKey.fromAccountSecret(secret, KEY_VERSION);
  // What the account publishes to be paid.
  const address = bls12381AccountAddressRecord(secret, KEY_VERSION);
  secret.free();
  return { spendKey, viewKey, address, pkHash: spendKey.pkHash() };
}

const [payer, payee, feeOwner] = [createAccount(), createAccount(), createAccount()];

// The payer owns one note of 1000. A wallet reads the note ids from the pool's events.
const noteSecret = new Uint8Array(32).fill(7);
const { noteId } = bls12381HashOwnershipDeliveredNote(payer.pkHash, noteSecret, "1000", TOKEN);
const tree = new Bls12381NotesMmr();
tree.append(bls12381FieldToBytes(noteId));

const builder = new Bls12381SpendBuilder(payer.spendKey, CHAIN_ID, POOL, 1, 2, TOKEN, tree.rootAt(1));
builder.addInput(noteSecret, "1000", tree.path(0, 1));
builder.pay(0, payee.address, "900");
const fee = (900n * BigInt(FEE_RATE)) / 1000n; // on what leaves the payer, not on change
const change = BigInt(builder.total) - 900n - fee;
// A payment of everything has no change, and a note of 0 is refused.
if (change > 0n) builder.keep(1, payer.viewKey, change.toString());
assert.equal(builder.payFee(FEE_RATE, feeOwner.address), fee.toString());
const spend = builder.aggregation(FEE_RATE, feeOwner.pkHash);

// Prove `spend.circuitInput()` with `WasmBls12381ResidentProver`, erase it, and send the
// pool these three. Name a stored root (kind 1) when others use the pool.
const circuitInput = spend.circuitInput();
circuitInput.fill(0);
const proof = JSON.stringify({ // stands in for the prover's
  pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bls12381",
});
const posted = { nullifiers: spend.nullifiers(), effects: spend.effects(), proof: spend.proofBytes(proof, 0, 0) };

// The payee tries every posted announcement, and counts a note once.
const { noteIds } = bls12381DecodeEffects(posted.effects);
const records = bls12381DecodeRecords(posted.proof.slice(549));
const notes = new Bls12381ReceivedNotes(payee.pkHash);
for (const { index, output } of payee.viewKey.scanAnnouncements(records)) {
  notes.receive(output.noteSecret, output.amount, output.tokenId, noteIds[index]);
  console.log(`received ${output.amount} of token ${output.tokenId}`);
  try {
    notes.receive(output.noteSecret, output.amount, output.tokenId, noteIds[index]);
  } catch (error) {
    console.log(`the same note again: ${error.code}`);
  }
}

// The payer finds its change with the first nullifier of its own spend.
const own = payer.viewKey.selfRecords(CHAIN_ID, POOL, posted.nullifiers.slice(0, 32));
console.log(`change ${own.open(1, records[1], noteIds[1]).amount}, fee ${fee}`);

for (const object of [own, notes, spend, builder, tree]) object.free();
for (const { spendKey, viewKey } of [payer, payee, feeOwner]) {
  spendKey.free();
  viewKey.free();
}
