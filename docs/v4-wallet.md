# Building a v4 wallet

How an account is created, paid, found and spent with these crates. Each step names the
Rust, JavaScript and C call. The runnable versions are
[`v4_payment.rs`](../crates/core/examples/v4_payment.rs),
[`v4-payment.cjs`](../crates/wasm/examples/v4-payment.cjs) and
[`v4_payment.c`](../bindings/ffi/examples/v4_payment.c).

- [Account](#account)
- [Address record](#address-record)
- [Notes tree](#notes-tree)
- [Pay](#pay)
- [Prove and submit](#prove-and-submit)
- [Find and receive notes](#find-and-receive-notes)
- [Withdraw and recover](#withdraw-and-recover)
- [Prove an account is yours](#prove-an-account-is-yours)
- [What to store](#what-to-store)

## Account

One 32-byte account secret gives every key.

| Way in | Rust `AccountSecret` | JavaScript `AccountSecret` | C `curvy_account_secret_` |
|---|---|---|---|
| derive from a passkey's WebAuthn `prf` output | `from_passkey_prf` | `fromPasskeyPrf` | `from_passkey_prf` |
| generate with the system generator | `generate` | `generate` | `generate` |
| 32 random bytes from the host | `from_host_random` | `fromHostRandom` | `from_host_random` |
| the 24-word recovery phrase | `from_phrase` | `fromPhrase` | `from_phrase` |
| a 73-byte passkey blob | `unwrap_with_passkey` | `unwrapWithPasskey` | `unwrap_with_passkey` |
| 32 bytes stored on the device | `from_device_copy` | `fromDeviceCopy` | `from_device_copy` |

- A passkey evaluates `prf` with one of two inputs: `PRF_INPUT_DERIVE` for the passkey
  that derives the secret, `PRF_INPUT_WRAP` for one that wraps an existing secret into a
  blob. Only the passkey that wrapped a blob opens it.
- Any passkey derives an account. When the user means to return to one, pass its
  32-byte account check id: another passkey then gives an `other-account` error and not
  an empty account. The check id is public; store it at sign-up.
- The recovery phrase is the BIP-39 English encoding of the secret and nothing else: no
  BIP-39 seed, passphrase or BIP-32 path. It restores the account and every key version.
- Keys are erased when they are dropped in Rust, by `free()` in JavaScript and by the
  `_free` call in C.

| Key | Rust | JavaScript | C |
|---|---|---|---|
| spend key: spends notes | `SpendKey::from_account_secret` | `Bls12381SpendKey.fromAccountSecret` | `curvy_bls12_381_spend_key_from_account_secret` |
| view key of a key version: finds notes | `MlKem1024ViewKey::from_account_secret` | `MlKem1024ViewKey.fromAccountSecret` | `curvy_mlkem1024_view_key_from_account_secret` |

**Key versions.** An account's first view key has version 0, and each new one the next
number. The address record names the version that payers use. Scan with every version from
0 to that one, after a restore too: older notes were sent to older keys.

A view key alone finds notes and does not show which of them are spent. That takes the
nullifier key, which comes from the spend key and has no export: a device that shows a
balance holds the account secret.

## Address record

What an account publishes to be paid, 1606 bytes:
`0x01 ‖ features (1) ‖ key version (4) ‖ pkHash (32) ‖ view public key (1568)`.

| Step | Rust `AddressRecord` | JavaScript | C |
|---|---|---|---|
| of an account | `of_account` | `bls12381AccountAddressRecord` | `curvy_bls12_381_account_address_record` |
| from its parts | `new` | `bls12381EncodeAddressRecord` | `curvy_bls12_381_encode_address_record` |
| read and check | `from_bytes` | `bls12381DecodeAddressRecord` | `curvy_bls12_381_decode_address_record` |

- `pkHash` and the view public key must be of one account. Notes paid to a mixed pair are
  lost.
- `code` is 20 characters in groups of four that two people compare aloud.
- A payer ignores features it does not know. Another version or length, a `pkHash` that
  is 0 or not canonical, and an invalid view public key are refused.

## Notes tree

`NotesMmr` (`Bls12381NotesMmr`, `curvy_bls12_381_notes_mmr_*`) is the pool's append-only
tree of note ids. Append every note id that the pool posts, in order, and skip the zeros
of empty note slots.

- `root_at(count)` and `path(leaf, count)` answer for every note count that the tree has
  had.
- The tree holds the root of every full block of 64 notes, and the note ids only of the
  blocks that its paths need: the block of the note, and the block the count ends in.
  `drop_block` and `add_block` choose which full blocks are held.
- Build a large tree from block roots with `from_blocks`, not by appending every note.
- Compare a root with one that the pool holds before trusting the tree.

## Pay

`SpendBuilder` (`Bls12381SpendBuilder`, `curvy_bls12_381_spend_builder_*`) checks every
rule of the circuit before a proof is attempted.

1. Start with the spend key, the pool, the circuit version and size (2, 5 or 10 inputs),
   the token, and a notes root. Every input path must lead to that root.
2. Add each note with its secret, amount and path. The first one goes into slot 0.
3. Add up to three outputs, then the fee.

| Output | Rust | JavaScript | C `curvy_bls12_381_spend_builder_` |
|---|---|---|---|
| a payment to an address record | `pay` | `pay` | `pay` |
| change, or another note of the account | `keep` | `keep` | `keep` |
| the protocol fee, after every other output | `pay_fee` | `payFee` | `pay_fee` |

4. Finish with `aggregation`.

- The fee is `floor(rate × outputs to others / 1000)`: what the spender keeps pays none.
  Take the rate and the fee owner's address record from the pool.
- Change is the inputs less the payments and the fee. When it is 0, make no change note:
  a note of 0 is refused.
- Input slots left over are padding that looks like any other input on chain. An output
  slot left over is visibly empty.
- When a payment is proved again, add the first attempt's first note first, until a final
  block holds its nullifier. Two attempts then share a nullifier and cannot both land.

`set_output`, `set_fee_note` and `set_record` take notes and records made elsewhere, such
as the linked and session records below. The builder cannot tell whether such a note will
be found: the record must be made for the note's owner, secret, amount and token, and a
short record also for its note id.

## Prove and submit

1. Give `circuit_input` to the prover (`curvy-prover`, or `prover` of the npm package).
   It holds the spend key and the notes' secrets: keep it on the device, never store it,
   and erase it after proving.
2. Send the pool `nullifiers`, `effects` and `proof_bytes`.

`proof_bytes` names the notes root:

| Kind | Index | Root |
|---|---|---|
| 0 | 0 | the current one. Any note that lands first makes the spend fail |
| 1 | `floor(block timestamp / the pool's period)` | the last one of that period, if notes were added in it. The pool accepts it for 6 hours |
| 2 | position in the pool's kept list | one that the pool keeps for good |

The proof does not cover the name, so a proof can be sent again under another name of the
same root. Prove under a stored root (kind 1) when others use the pool.

## Find and receive notes

The pool posts, for each spend, its nullifiers, its effects and its proof argument.
`decode_effects` gives the four note ids and `decode_records` the record of each slot.
Skip the first 549 bytes of the proof argument: points (512), commitment (32) and root
name (5).

| Record | Length | Reader | Open it with |
|---|---|---|---|
| announcement | 1592 | the payee, or the fee owner in slot 3 | the view key's `scan_announcement(s)` |
| self record | 24 | the spender | `self_record_tags` of many spends, then `self_records` and `open` |
| linked record | 24 | whoever opened the announcement in slot 3 of the same spend | `linked_records` of its payment secret |
| session record | 24 | the payee of an earlier announcement | `records` of its session key, for each cycle from 2 |
| portal record | 1576 | the owner of a deposit portal | `scan_portal_record(s)`; it gives the portal owner blinding |

An opened output is a candidate. Give it to `ReceivedNotes` (`Bls12381ReceivedNotes`,
`curvy_bls12_381_received_notes_*`) with the note id that the pool posted **in the record's
own slot**, and count it only when that accepts it:

- `not-posted`: the output does not make that note id.
- `repeated-note`: a note with this id was counted before. A payer can post one note id
  twice, and only one copy can be spent. Credit a payment only once.

Store the counted note ids with the account's state and restore the set with them.

- Scan on the user's own device. Let nothing that others can observe depend on a single
  announcement before its note is confirmed, and schedule the next request by the clock,
  not by when a scan finished.
- The fast scan mode decapsulates only announcements whose scan tag matches. It gives the
  same result for every announcement that encapsulates correctly, and is not a FIPS 203
  algorithm.

## Withdraw and recover

`withdrawal(destination, network fee, payout gas)` finishes a builder with no outputs. The
destination is not 0 or the pool. The pool takes the network fee, at most the amount, and
its own fee out of the amount, and sets further limits on the network fee and the gas.

`prepare_portal_recovery` (`Bls12381PortalRecovery`, `curvy_bls12_381_portal_recovery_*`)
prepares the move of all of one token out of a portal of the account.

## Prove an account is yours

A service encrypts a challenge to the view key of an address record. Only the account can
give the answer.

| Step | Rust | JavaScript | C |
|---|---|---|---|
| service: make a challenge | `account_challenge` | `mlkem1024AccountChallenge` | `curvy_mlkem1024_account_challenge` |
| account: answer | `answer_account_challenge` | `answerAccountChallenge` | `curvy_mlkem1024_view_key_answer_account_challenge` |
| service: compare | `verify_account_answer` | `mlkem1024VerifyAccountAnswer` | `curvy_mlkem1024_verify_account_answer` |

Both sides pass the same context: `service`, `action`, `id`, `expires_at` and the action's
`parameters`.

- The account builds the context from what the user approves and takes only `id` and
  `expires_at` from the service. A service name that came with the challenge would let its
  sender log in elsewhere as the user.
- The service accepts each `id` once and before `expires_at`.
- The answer proves possession of the view key and not of the spend key.

## What to store

| Value | Secret | Restores |
|---|---|---|
| the account secret, as a passkey blob, a device copy or the phrase | yes | every key |
| the account check id | no | the check that a passkey opens the expected account |
| the number of view key versions | no | which keys to scan with |
| tree: `block_roots`, the note ids of the unfinished block and of `held_blocks` | no | `from_blocks`, then `add_block` for each held block |
| notes: secret, amount, token, leaf index | yes | the inputs of later spends |
| the counted note ids | no | `ReceivedNotes::restore` |
| session keys | yes | later payments of a session |

When a reorganisation removes notes, restore the tree from the block roots before them
and `forget` the notes it removed.
