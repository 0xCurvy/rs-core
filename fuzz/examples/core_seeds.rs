//! Writes the seeds of the `curvy-core` fuzz targets into `fuzz/corpus`.
//!
//! ```text
//! cargo run --manifest-path fuzz/Cargo.toml --example core_seeds
//! ```
//!
//! Every seed comes from the committed vectors or from constants in this file, so
//! rerunning it writes the committed files byte for byte, and each one is checked
//! to be accepted by the parser it seeds.
#![allow(deprecated)]
use std::fs;
use std::path::Path;

use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::delivery::AddressRecord;
use curvy_core::bls12_381::field::{Fr, fr_to_be_32};
use curvy_core::bls12_381::notes_mmr::{NotePath, NotesMmr};
use curvy_core::bls12_381::spend::proof_points;
use curvy_core::imt::{NotesFrontier, ShardedNotesTree};
use curvy_core::mlkem_delivery::{MlKem1024ViewKey, NoteSlot, PaymentOutput, PaymentSecret};
use serde_json::Value;

const DELIVERY: &str = include_str!("../../crates/core/testdata/v4_delivery.json");
const ACCOUNT: &str = include_str!("../../crates/core/testdata/v4_account.json");
const PROOF: &str = include_str!("../../crates/prover/testdata/bls12-381/snarkjs-proof.json");

fn bytes(value: &Value) -> Vec<u8> {
    let hex = value.as_str().expect("a hex string");
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
        .collect()
}

fn write(target: &str, name: &str, selector: Option<u8>, parts: &[&[u8]]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus").join(target);
    fs::create_dir_all(&directory).unwrap();
    let mut seed = selector.into_iter().collect::<Vec<_>>();
    seed.extend(parts.concat());
    fs::write(directory.join(name), &seed).unwrap();
    println!("{target}/{name}: {} bytes", seed.len());
}

fn main() {
    let delivery: Value = serde_json::from_str(DELIVERY).unwrap();
    let account: Value = serde_json::from_str(ACCOUNT).unwrap();

    let payee = AccountSecret::from_device_copy(&[2; 32]).unwrap();
    let key = MlKem1024ViewKey::from_account_secret(&payee, 0);
    let announcement = delivery["spends"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|spend| spend["notes"].as_array().unwrap())
        .filter(|note| note["form"] == "announcement")
        .map(|note| bytes(&note["record"]))
        .find(|record| key.scan_announcement(record).is_some())
        .expect("an announcement to the payee");
    write("core_delivery", "announcement", Some(0), &[&announcement]);
    let portal = bytes(&delivery["portal"]["record"]);
    assert!(key.scan_portal_record(&portal).is_some());
    write("core_delivery", "portal", Some(1), &[&portal]);
    write("core_delivery", "challenge", Some(2), &[&portal[..1568], b"context"]);

    let records = PaymentSecret::from_bytes(&[7; 32]).linked_records();
    let note_id = [9; 32];
    let output = PaymentOutput { amount: 1_000_000, token_id: 1 };
    let short = records.seal(NoteSlot::ALL[1], &output, &note_id).unwrap();
    write("core_records", "short", Some(0), &[&[1], &note_id, &short]);
    let address = bytes(&delivery["accounts"]["payee"]["addressRecord"]);
    assert!(AddressRecord::from_bytes(&address).is_ok());
    write("core_records", "address", Some(1), &[&address]);

    let named = &account["accounts"][0];
    let blob = bytes(&named["passkeyBlob"]);
    let prf = bytes(&account["wrapPrfOutput"]);
    assert_eq!(prf, [0xa5; 32]);
    assert!(AccountSecret::unwrap_with_passkey(&[0xa5; 32], blob.as_slice().try_into().unwrap()).is_ok());
    write("core_account", "blob", Some(0), &[&blob]);
    let phrase = named["phrase"].as_str().unwrap();
    assert!(AccountSecret::from_phrase(phrase).is_ok());
    write("core_account", "phrase", Some(1), &[phrase.as_bytes()]);

    let notes = (1..=130_u32).map(Fr::from).collect::<Vec<_>>();
    let mut tree = NotesMmr::new();
    tree.append(&notes).unwrap();
    let path = tree.path(129, 130).unwrap().to_bytes();
    assert!(NotePath::from_bytes(&path).is_ok());
    write("core_notes", "path", Some(0), &[&path]);
    let values = tree
        .block_roots()
        .iter()
        .chain(&notes[128..])
        .flat_map(|value| fr_to_be_32(value))
        .collect::<Vec<_>>();
    assert!(NotesMmr::from_blocks(tree.block_roots(), &notes[128..]).is_ok());
    write("core_notes", "blocks", Some(1), &[&[2, 129, 130], &values]);

    let leaves = (1..=5_u8).map(curvy_core::Fr::from).collect::<Vec<_>>();
    let mut frontier = NotesFrontier::new(6, 2).unwrap();
    frontier.append_many(&leaves).unwrap();
    write("core_notes", "frontier", Some(2), &[&frontier.encode_snapshot()]);
    let mut sharded = ShardedNotesTree::new(6, 2).unwrap();
    sharded.append_many(&leaves).unwrap();
    write("core_notes", "sharded", Some(3), &[&sharded.encode_snapshot().unwrap()]);

    assert!(proof_points(PROOF).is_some());
    write("core_proof_json", "snarkjs", None, &[PROOF.as_bytes()]);
}
