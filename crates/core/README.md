# curvy-core

Curvy cryptography and circuit-input construction in Rust: Poseidon,
BabyJubjub EdDSA, note encryption and commitments, Merkle trees, witness
builders, and stealth addressing. It does not evaluate compiled Circom graphs or
generate Groth16 proofs.

## Install

```toml
[dependencies]
curvy-core = "=0.1.5"
```

Rust 1.97 or newer is required.

## Signing profiles

Two BabyJubjub signing profiles are supported. Use the one that matches the
account's stored key material.

| Profile | Key derivation | Primary API |
|---|---|---|
| Seed-backed | BLAKE-512/prune derivation from the hex seed bytes | `SeedNoteSigner`, `sign_hex`, `pub_from_private_key_hex` |
| Direct-scalar | A canonical non-zero subgroup scalar directly derives `scalar * Base8` | `ScalarSigningKey`, `BabyJubSecretScalar`, `BabyJubPoint` |

Both signer types implement `NoteSigner` and can be passed to
`build_withdrawal_with_signer` or `build_aggregation_with_signer`:

```rust
use curvy_core::eddsa::ScalarSigningKey;
use curvy_core::witness::{NoteSigner, SeedNoteSigner};

let seed_signer = SeedNoteSigner::new(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
)?;
let scalar_signer = ScalarSigningKey::from_decimal("1")?;

let _seed_public_key = seed_signer.public_key();
let _scalar_public_key = scalar_signer.public_key();
# Ok::<(), Box<dyn std::error::Error>>(())
```

Do not reinterpret key material from one profile as the other: the derivations
produce different account keys.

## Account secret

`account_secret::AccountSecret` is an account's 32-byte secret, erased on
drop. Create it from a passkey's WebAuthn `prf` output (`from_passkey_prf`),
with the system generator (`generate`), or from host random bytes
(`from_host_random`); restore it from its 24-word recovery phrase
(`from_phrase`), a passkey blob (`unwrap_with_passkey`) or a device copy
(`from_device_copy`).

The recovery phrase is the BIP-39 English encoding of the secret bytes only: no
BIP-39 seed, passphrase or BIP-32 derivation. `export_for_device_copy` hands out
the secret bytes; the caller must erase every copy after use.
`mlkem1024_view_key_seed(key_version)` derives the 64-byte ML-KEM-1024 view key
seed `d ‖ z` (FIPS 203), which the phrase restores for every version.
`spend_secret()` derives the account's 240-bit spend secret, which has no key
version.

```rust
use curvy_core::account_secret::AccountSecret;

let (secret, _origin) = AccountSecret::generate()?;
let phrase = secret.phrase();
let restored = AccountSecret::from_phrase(&phrase)?;
assert_eq!(restored.account_check_id(), secret.account_check_id());

let prf_output = [7_u8; 32]; // from the wrapping passkey's PRF evaluation
let blob = secret.wrap_for_passkey(&prf_output);
let opened = AccountSecret::unwrap_with_passkey(&prf_output, &blob)?;
assert_eq!(opened.account_check_id(), secret.account_check_id());

let view_key_seed = secret.mlkem1024_view_key_seed(0); // erased on drop
assert_eq!(*restored.mlkem1024_view_key_seed(0), *view_key_seed);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## ML-KEM-1024 note delivery

`mlkem_delivery` sends notes and portal records to a recipient's ML-KEM-1024
view key. `MlKem1024ViewKey` holds the decapsulation key with its expanded
matrix and is erased on drop; `MlKem1024ViewPublicKey` is the 1568-byte key
payers send to.

```rust
use curvy_core::account_secret::AccountSecret;
use curvy_core::mlkem_delivery::{MlKem1024ViewKey, PaymentOutput, send_payment};

let (secret, _origin) = AccountSecret::generate()?;
let view_key = MlKem1024ViewKey::from_account_secret(&secret, 0);

let outputs = [PaymentOutput { amount: 1_000_000, token_id: 1 }];
let sent = send_payment(view_key.view_public_key(), &outputs)?;

let received = view_key
    .scan_announcement(&sent.announcement)?
    .expect("addressed to this view key");
assert_eq!(received.outputs[0].amount, 1_000_000);
assert_eq!(*received.outputs[0].note_secret, *sent.note_secrets[0]);
# Ok::<(), Box<dyn std::error::Error>>(())
```

A scan result is a candidate: recompute the note id from note secret, amount
and token id and compare it with the note id on chain. Scan on the user's own
device, and let nothing observable outside the device depend on a single
announcement before its note is confirmed. The module docs give the wire
formats and every derivation.

## ML-KEM-1024 channels

An announcement opens a channel between payer and recipient:
`SentPayment::channel_key` and `ReceivedPayment::channel_key` hold the same
`ChannelKey`. Each later payment is a 24-byte tagged output at a payment index
counted from 0; the recipient keeps the next lookup tags of each channel and
opens the tagged output whose tag it finds. A re-key at an index carries that
index's lookup tag in front of an announcement and replaces the channel key on
both sides. `MlKem1024ViewKey::self_channel_key` is a channel for the account's
own outputs.

```rust
use curvy_core::account_secret::AccountSecret;
use curvy_core::mlkem_delivery::{MlKem1024ViewKey, PaymentOutput, send_payment};

let (secret, _origin) = AccountSecret::generate()?;
let view_key = MlKem1024ViewKey::from_account_secret(&secret, 0);
let first = send_payment(view_key.view_public_key(), &[PaymentOutput { amount: 5, token_id: 1 }])?;
let received = view_key.scan_announcement(&first.announcement)?.expect("addressed");

let payer = first.channel_key;
let recipient = received.channel_key;
let window = recipient.lookup_tags(0, 16);

let sent = payer.send_tagged_output(0, &PaymentOutput { amount: 7, token_id: 1 })?;
let index = window.iter().position(|tag| sent.tagged_output.starts_with(tag)).unwrap() as u32;
let output = recipient.open_tagged_output(index, &sent.tagged_output).unwrap();
assert_eq!(output.amount, 7);

let rekey = payer.send_rekey(1, view_key.view_public_key(), &[PaymentOutput { amount: 9, token_id: 1 }])?;
let opened = recipient.open_rekey(&view_key, 1, &rekey.rekey)?.unwrap();
assert_eq!(opened.channel_key, rekey.channel_key);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Opened tagged outputs and re-keys are candidates like scan results: confirm the
note id on chain.

## Hash note ownership

`hash_ownership` owns notes by `pkHash = Poseidon(SK_DOMAIN, sk)` over BN254.
`SpendSecret` holds `sk`, `NullifierKey` holds `nk = Poseidon(NK_DOMAIN, sk)`;
both are erased on drop. `owner_hash` and `note_id` build a note's commitments,
and `delivered_note` reads a delivery's 240-bit note secret as `sharedSecret`
and returns the owner hash and note id to compare with the chain.

```rust
use curvy_core::account_secret::AccountSecret;
use curvy_core::field::Fr;
use curvy_core::hash_ownership::{SpendSecret, delivered_note};
use curvy_core::mlkem_delivery::{MlKem1024ViewKey, PaymentOutput, send_payment};

let (secret, _origin) = AccountSecret::generate()?;
let spend_secret = SpendSecret::from_account_secret(&secret);
let pk_hash = spend_secret.pk_hash(); // published with the view public key
let view_key = MlKem1024ViewKey::from_account_secret(&secret, 0);

let token = Fr::from(1_u64);
let sent = send_payment(view_key.view_public_key(), &[PaymentOutput { amount: 5, token_id: 1 }])?;
let payer_note = delivered_note(pk_hash, &sent.note_secrets[0], 5, token)?;

let received = view_key.scan_announcement(&sent.announcement)?.expect("addressed");
let output = &received.outputs[0];
let note = delivered_note(pk_hash, &output.note_secret, output.amount, token)?;
assert_eq!(note.note_id, payer_note.note_id); // compare with the note id on chain
let _nullifier = spend_secret.nullifier_key().nullifier(note.note_id);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Domain tags are `SHA-256(label) mod r` of fixed labels (`hash_ownership::domain_tag`
gives them in any prime field). The `token` field element is the caller's.

## Features

The optional `parallel` feature uses Rayon for stealth scans and bulk
Merkle-tree construction:

```toml
[dependencies]
curvy-core = { version = "=0.1.5", features = ["parallel"] }
```

Native applications can set the global Rayon pool size with
`RAYON_NUM_THREADS` or configure `rayon::ThreadPoolBuilder` before the first
parallel call. Use the bulk tree methods to get parallel Merkle construction.

The default `poseidon-optimized` feature uses generated folded constants and
sparse partial-round matrices; outputs and API are identical. Its tables are authenticated and
decoded per arity on first use, which takes tens of microseconds. Set
`default-features = false` to use the reference schedule and a smaller
browser artifact.

The `mlkem-fast-scan` feature adds `ScanMode` and
`MlKem1024ViewKey::set_scan_mode`. `ScanMode::Fast` runs a constant-time
K-PKE.Decrypt and `G` on every announcement and full decapsulation only when the
scan tag matches; both modes accept the same announcements. Fast mode is not a
FIPS 203 algorithm.

See the [workspace guide](https://github.com/0xCurvy/rs-core#readme) for native
and WASM build targets.

## Inputs and verification

- Stealth spend and view private keys are exactly 64 unprefixed hex characters.
  Left-pad shorter keys to 64 characters before import. Generated meta keys use
  64 hex characters and spending keys use `0x` plus 64.
- Stealth point coordinates are canonical unsigned field decimals with no leading
  zeroes. The point at infinity (`"0.0"`) is rejected as a key and skipped as a
  scan announcement.
- `send_with_r` takes `r` as a canonical decimal in `[1, p)` of the BN254 scalar
  field. Use a fresh ephemeral key for every payment.
- `ephemeral_pub_key` accepts values from zero through `2^256 - 1`. Larger values
  panic in Rust and return errors through WASM `ephemeralPubKey` and C
  `curvy_ephemeral_pub_key`.
- Canonical subgroup keys reject zero, leading zeroes and values at or above the
  subgroup order.
- Recompute `noteId` for each received note and compare it with the announced
  one.
- Verify Merkle proofs against a known tree depth with
  `imt::verify_proof_at_depth`; `imt::verify_proof` is deprecated.
- `build_withdrawal` and `build_aggregation` reject a public key that does not
  match the seed.
