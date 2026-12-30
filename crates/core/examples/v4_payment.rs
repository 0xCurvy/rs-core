//! One private payment, from the payee's address record to the received note.
//!
//! ```text
//! cargo run -p curvy-core --features bls12-381 --example v4_payment
//! ```
//!
//! The pool, the prover and the network are left out: comments mark where they belong.
use std::num::{NonZeroU16, NonZeroU64};

use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::delivery::AddressRecord;
use curvy_core::bls12_381::field::fr_to_be_32;
use curvy_core::bls12_381::hash_ownership::{SpendKey, delivered_note};
use curvy_core::bls12_381::notes_mmr::NotesMmr;
use curvy_core::bls12_381::received::ReceivedNotes;
use curvy_core::bls12_381::spend::{
    SpendBuilder, SpendEffects, SpendSize, SpendTarget, SpendTerms, decode_records,
};
use curvy_core::mlkem_delivery::{MlKem1024ViewKey, NoteSlot, SpendContext};

/// The version of an account's first view key.
const KEY_VERSION: u32 = 0;
const TOKEN: u32 = 1;
/// The pool's fee rate, in parts per thousand.
const FEE_RATE: u16 = 2;

struct Account {
    spend_key: SpendKey,
    view_key: MlKem1024ViewKey,
    /// What the account publishes to be paid.
    address: AddressRecord,
}

fn create_account() -> Result<Account, Box<dyn std::error::Error>> {
    let (secret, _origin) = AccountSecret::generate()?;
    // Show `secret.phrase()` to the user, or wrap the secret for a passkey, before it is
    // dropped: nothing else recovers the account.
    Ok(Account {
        spend_key: SpendKey::from_account_secret(&secret),
        view_key: MlKem1024ViewKey::from_account_secret(&secret, KEY_VERSION),
        address: AddressRecord::of_account(&secret, KEY_VERSION),
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (payer, payee, fee_owner) = (create_account()?, create_account()?, create_account()?);

    // The payer owns one note of 1000. A wallet reads the note ids from the pool's events.
    let note_secret = [7; 32].map(|byte: u8| byte & 0x3f);
    let note = delivered_note(payer.spend_key.pk_hash(), &note_secret, 1000, TOKEN)?;
    let mut tree = NotesMmr::new();
    tree.append(&[note.note_id])?;

    let target = SpendTarget {
        chain_id: NonZeroU64::new(1).expect("a chain id"),
        pool: [0x44; 20],
    };
    let mut spend = SpendBuilder::new(
        &payer.spend_key,
        SpendTerms {
            target,
            version: NonZeroU16::new(1).expect("a circuit version"),
            size: SpendSize::new(2).expect("a circuit size"),
            token: TOKEN,
            notes_root: tree.root_at(1)?,
        },
    );
    spend.add_input(&note_secret, 1000, tree.path(0, 1)?)?;
    spend.pay(slot(0), &payee.address, 900)?;
    // Change is whatever the payment and the fee leave. A payment of everything has none.
    spend.keep(slot(1), &payer.view_key, 99)?;
    let fee = spend.pay_fee(FEE_RATE, &fee_owner.address)?;
    let spend = spend.aggregation(FEE_RATE, fee_owner.address.pk_hash())?;

    // Prove `spend.circuit_input()` with `curvy_prover`, then send the pool
    // `spend.bound().effects` and `spend.proof_bytes(..)`. The pool posts both.
    let (_, effects) = SpendEffects::from_bytes(&spend.bound().effects)?;
    let SpendEffects::Aggregation(posted) = effects else {
        unreachable!("an aggregation");
    };
    let records = decode_records(spend.records()).expect("four records");

    // The payee tries every posted announcement, and counts a note once.
    let mut notes = ReceivedNotes::new(payee.spend_key.pk_hash());
    let received = payee
        .view_key
        .scan_announcement(records[0])
        .expect("for the payee");
    notes.receive(&received.output, &fr_to_be_32(&posted.note_ids[0]))?;
    println!(
        "received {} of token {}",
        received.output.amount, received.output.token_id
    );
    let repeated = notes.receive(&received.output, &fr_to_be_32(&posted.note_ids[0]));
    println!(
        "the same note again: {}",
        repeated.expect_err("counted before")
    );

    // The payer finds its change with the first nullifier of its own spend.
    let own = payer.view_key.self_records(&SpendContext {
        chain_id: target.chain_id,
        pool: target.pool,
        first_nullifier: fr_to_be_32(&spend.nullifiers()[0]),
    });
    let change = own
        .open(
            slot(1),
            records[1].try_into()?,
            &fr_to_be_32(&posted.note_ids[1]),
        )
        .expect("change");
    println!("change {}, fee {fee}", change.amount);
    Ok(())
}

fn slot(index: u32) -> NoteSlot {
    NoteSlot::new(index).expect("a slot from 0 to 3")
}
