//! Spends and portal recoveries: the published encodings, and what the builder
//! accepts and refuses.
#![cfg(feature = "bls12-381")]

use std::num::{NonZeroU16, NonZeroU64};

use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::delivery::{AddressRecord, delivery_word};
use curvy_core::bls12_381::field::{Fr, fr_from_dec, fr_to_be_32, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{InvalidNote, SpendKey, delivered_note, note_id};
use curvy_core::bls12_381::notes_mmr::{NotePath, NotesMmr};
use curvy_core::bls12_381::received::{ReceiveError, ReceivedNotes};
use curvy_core::bls12_381::spend::*;
use curvy_core::mlkem_delivery::{
    ANNOUNCEMENT_LEN, MAX_AMOUNT, MlKem1024ViewKey, NoteSlot, PaymentOutput, ReceivedOutput,
    SHORT_RECORD_LEN, SpendContext, send_payment,
};
use serde_json::Value;

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn fr(value: &Value) -> Fr {
    fr_from_dec(text(value))
}

fn frs<const N: usize>(value: &Value) -> [Fr; N] {
    list(value).try_into().unwrap()
}

fn list(value: &Value) -> Vec<Fr> {
    value.as_array().unwrap().iter().map(fr).collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex(text(value).strip_prefix("0x").unwrap())
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn number<T: std::str::FromStr<Err: std::fmt::Debug>>(value: &Value) -> T {
    match value {
        Value::String(text) => text.parse().unwrap(),
        number => number.to_string().parse().unwrap(),
    }
}

#[test]
fn published_spends_match() {
    let v: Value =
        serde_json::from_str(include_str!("../testdata/v4_spend_encoding.json")).unwrap();
    let target = SpendTarget {
        chain_id: number(&v["chainId"]),
        pool: bytes(&v["pool"]).try_into().unwrap(),
    };
    let notes_root = fr(&v["notesRoot"]);
    let spends = v["spends"].as_array().unwrap();
    assert_eq!(spends.len(), 5);
    for spend in spends {
        let name = text(&spend["name"]);
        let effects = if spend.get("feeRate").is_some() {
            let note_ids: [Fr; 4] = frs(&spend["noteIds"]);
            let delivery_words = frs(&spend["deliveryWords"]);
            for (slot, output) in spend["outputs"].as_array().unwrap().iter().enumerate() {
                if output.is_null() {
                    assert_eq!(note_ids[slot], Fr::from(0_u8), "{name}");
                    continue;
                }
                assert_eq!(
                    delivery_word(&bytes(&output["record"])),
                    delivery_words[slot]
                );
            }
            SpendEffects::Aggregation(AggregationEffects {
                version: VERSION,
                notes_root,
                fee_rate: number(&spend["feeRate"]),
                fee_pk_hash: fr(&spend["feePkHash"]),
                note_ids,
                delivery_words,
            })
        } else {
            SpendEffects::Withdrawal(WithdrawalEffects {
                version: VERSION,
                notes_root,
                amount: number(&spend["amount"]),
                token: number(&spend["token"]),
                destination: bytes(&spend["destination"]).try_into().unwrap(),
                network_fee: number(&spend["networkFee"]),
                payout_gas: number(&spend["payoutGas"]),
            })
        };
        let bound = bind_spend(&target, &list(&spend["nullifiers"]), &effects).unwrap();
        assert_eq!(bound.effects, bytes(&spend["effects"]), "{name}");
        assert_eq!(bound.spend_id.to_vec(), bytes(&spend["spendId"]), "{name}");
        assert_eq!(bound.words, list(&spend["words"]), "{name}");
        assert_eq!(bound.binding.commitment, fr(&spend["commitment"]), "{name}");
        assert_eq!(bound.binding.x, fr(&spend["x"]), "{name}");
        assert_eq!(bound.binding.y, fr(&spend["y"]), "{name}");
    }
}

fn secret(value: u8) -> [u8; 32] {
    let mut out = [0; 32];
    out[31] = value;
    out
}

fn key(value: u8) -> SpendKey {
    SpendKey::from_account_secret(&AccountSecret::from_device_copy(&[value; 32]).unwrap())
}

/// An account with notes of 400, 600 and 1 among a hundred others.
struct Wallet {
    key: SpendKey,
    tree: NotesMmr,
    notes: Vec<([u8; 32], u128, u32)>,
}

const TOKEN: u32 = 7;
const VERSION: NonZeroU16 = NonZeroU16::MIN;
const TARGET: SpendTarget = SpendTarget {
    chain_id: NonZeroU64::new(11_155_111).unwrap(),
    pool: [0x44; 20],
};

fn wallet() -> Wallet {
    let key = key(9);
    let mut tree = NotesMmr::new();
    let mut notes = Vec::new();
    for (index, amount) in [400_u128, 600, 1].into_iter().enumerate() {
        let other: Vec<Fr> = (0..33)
            .map(|i| Fr::from((100 * index + i + 1) as u64))
            .collect();
        tree.append(&other).unwrap();
        let secret = secret(index as u8 + 1);
        let note = delivered_note(key.pk_hash(), &secret, amount, TOKEN).unwrap();
        let leaf = tree.append(&[note.note_id]).unwrap();
        notes.push((secret, amount, leaf));
    }
    Wallet { key, tree, notes }
}

impl Wallet {
    fn terms(&self, size: SpendSize) -> SpendTerms {
        SpendTerms {
            target: TARGET,
            version: VERSION,
            size,
            token: TOKEN,
            notes_root: self.tree.root_at(self.tree.note_count()).unwrap(),
        }
    }

    fn path(&self, leaf: u32) -> NotePath {
        self.tree.path(leaf, self.tree.note_count()).unwrap()
    }

    fn builder(&self, size: SpendSize, notes: &[usize]) -> SpendBuilder {
        let mut builder = SpendBuilder::new(&self.key, self.terms(size));
        for note in notes {
            let (secret, amount, leaf) = &self.notes[*note];
            builder
                .add_input(secret, *amount, self.path(*leaf))
                .unwrap();
        }
        builder
    }
}

fn slot(index: u32) -> NoteSlot {
    NoteSlot::new(index).unwrap()
}

/// An announcement's worth of bytes, and a short record's.
fn long(byte: u8) -> [u8; ANNOUNCEMENT_LEN] {
    [byte; ANNOUNCEMENT_LEN]
}

fn short(byte: u8) -> [u8; SHORT_RECORD_LEN] {
    [byte; SHORT_RECORD_LEN]
}

/// 1,000 in: 500 to someone, 499 back, and a fee of 1 at 2 in a thousand.
fn payment(wallet: &Wallet, size: SpendSize) -> SpendBuilder {
    let mut builder = wallet.builder(size, &[0, 1]);
    let payee = key(8).pk_hash();
    builder
        .set_output(slot(0), payee, &secret(11), 500)
        .unwrap();
    assert_eq!(builder.protocol_fee(2), Ok(1));
    builder
        .set_output(slot(2), wallet.key.pk_hash(), &secret(12), 499)
        .unwrap();
    assert_eq!(builder.protocol_fee(2), Ok(1), "change pays no fee");
    builder.set_fee_note(&secret(13), 1).unwrap();
    for (index, record) in [(0, &long(1)[..]), (2, &short(2)), (3, &long(3))] {
        builder.set_record(slot(index), record).unwrap();
    }
    builder
}

#[test]
fn a_payment_states_its_notes_and_records() {
    let wallet = wallet();
    let fee_owner = key(7).pk_hash();
    let spend = payment(&wallet, SpendSize::Five)
        .aggregation(2, fee_owner)
        .unwrap();
    let nullifier_key = wallet.key.nullifier_key();
    let id = |pk_hash, secret: &[u8; 32], amount| {
        delivered_note(pk_hash, secret, amount, TOKEN)
            .unwrap()
            .note_id
    };
    let inputs: Vec<Fr> = wallet.notes[..2]
        .iter()
        .map(|(secret, amount, _)| {
            nullifier_key.nullifier(id(wallet.key.pk_hash(), secret, *amount))
        })
        .collect();
    let mut nullifiers = inputs.clone();
    nullifiers.extend((2..5).map(|slot| nullifier_key.padding_nullifier(inputs[0], slot).unwrap()));
    assert_eq!(spend.nullifiers(), nullifiers);

    let zero = Fr::from(0_u8);
    let effects = SpendEffects::Aggregation(AggregationEffects {
        version: VERSION,
        notes_root: wallet.terms(SpendSize::Five).notes_root,
        fee_rate: 2,
        fee_pk_hash: fee_owner,
        note_ids: [
            id(key(8).pk_hash(), &secret(11), 500),
            zero,
            id(wallet.key.pk_hash(), &secret(12), 499),
            id(fee_owner, &secret(13), 1),
        ],
        delivery_words: [
            delivery_word(&long(1)),
            zero,
            delivery_word(&short(2)),
            delivery_word(&long(3)),
        ],
    });
    assert_eq!(
        *spend.bound(),
        bind_spend(&TARGET, &nullifiers, &effects).unwrap()
    );

    let points = core::array::from_fn(|i| i as u8);
    let proof = spend.proof_bytes(
        &points,
        NotesRootName::Ring {
            period: 0x0102_0304,
        },
    );
    assert_eq!(proof[..512], points);
    assert_eq!(
        proof[512..544],
        fr_to_be_32(&spend.bound().binding.commitment)
    );
    assert_eq!(proof[544..549], [1, 1, 2, 3, 4]);
    let length = 1592_u16.to_be_bytes();
    let records = [
        &length[..],
        &long(1),
        &[0, 0, 0, 24],
        &short(2),
        &length,
        &long(3),
    ];
    assert_eq!(proof[549..], records.concat());
}

#[test]
fn a_withdrawal_takes_whole_notes_and_carries_no_records() {
    let wallet = wallet();
    let spend = wallet
        .builder(SpendSize::Two, &[1])
        .withdrawal([0xc0; 20], 5, 50_000)
        .unwrap();
    let effects = SpendEffects::Withdrawal(WithdrawalEffects {
        version: VERSION,
        notes_root: wallet.terms(SpendSize::Two).notes_root,
        amount: 600,
        token: TOKEN,
        destination: [0xc0; 20],
        network_fee: 5,
        payout_gas: 50_000,
    });
    assert_eq!(
        *spend.bound(),
        bind_spend(&TARGET, spend.nullifiers(), &effects).unwrap()
    );
    assert_eq!(
        spend.proof_bytes(&[0; 512], NotesRootName::Current).len(),
        549
    );
}

/// The shape of the circuits' inputs, which are arrays of 77-digit decimals.
#[test]
fn the_circuit_input_has_every_signal() {
    fn shape(value: &Value) -> Vec<usize> {
        match value {
            Value::Array(items) => {
                let mut out = vec![items.len()];
                out.extend(shape(&items[0]));
                assert!(items.iter().all(|item| shape(item) == out[1..]));
                out
            }
            other => {
                assert!([1, 77].contains(&text(other).len()));
                vec![]
            }
        }
    }
    let shapes = |input: &str| -> Vec<(String, Vec<usize>)> {
        let input: Value = serde_json::from_str(input).unwrap();
        let mut out: Vec<_> = input
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| (name.clone(), shape(value)))
            .collect();
        out.sort();
        out
    };
    let expected = |more: &[(&str, &[usize])]| -> Vec<(String, Vec<usize>)> {
        let shared: [(&str, &[usize]); 15] = [
            ("spendKey", &[]),
            ("notesRoot", &[]),
            ("token", &[]),
            ("x", &[]),
            ("inputAmounts", &[5]),
            ("inputSharedSecrets", &[5]),
            ("lowSiblings", &[5, 6]),
            ("lowDirections", &[5, 6]),
            ("lowActive", &[5, 6]),
            ("upperSiblings", &[5, 12, 4]),
            ("upperSlots", &[5, 12, 4]),
            ("upperActive", &[5, 12]),
            ("chainSiblings", &[5, 6]),
            ("chainDirections", &[5, 6]),
            ("chainActive", &[5, 6]),
        ];
        let mut out: Vec<_> = shared
            .iter()
            .chain(more)
            .map(|(name, shape)| ((*name).to_owned(), shape.to_vec()))
            .collect();
        out.sort();
        out
    };
    let wallet = wallet();
    let aggregation = payment(&wallet, SpendSize::Five)
        .aggregation(2, Fr::from(5_u8))
        .unwrap();
    assert_eq!(
        shapes(aggregation.circuit_input()),
        expected(&[
            ("outputPkHashes", &[3]),
            ("outputSharedSecrets", &[3]),
            ("outputAmounts", &[3]),
            ("feeSharedSecret", &[]),
            ("deliveryWords", &[4]),
            ("feeRate", &[]),
            ("feePkHash", &[]),
        ])
    );
    let withdrawal = wallet
        .builder(SpendSize::Five, &[0, 1, 2])
        .withdrawal([1; 20], 0, 0)
        .unwrap();
    assert_eq!(
        shapes(withdrawal.circuit_input()),
        expected(&[
            ("destination", &[]),
            ("networkFee", &[]),
            ("payoutGas", &[])
        ])
    );
    assert!(!format!("{withdrawal:?}{aggregation:?}").contains("circuit_input"));
}

#[test]
fn inputs_are_checked_against_the_root() {
    let wallet = wallet();
    let (first, second) = (&wallet.notes[0], &wallet.notes[1]);
    let mut builder = wallet.builder(SpendSize::Two, &[]);
    assert_eq!(builder.first_nullifier(), None);
    assert_eq!(
        builder.withdrawal([1; 20], 0, 0).unwrap_err(),
        SpendError::NoInputs
    );
    let one = wallet.builder(SpendSize::Two, &[0]);
    for (destination, fee, what) in [
        ([0; 20], 0, "destination"),
        (TARGET.pool, 0, "destination"),
        ([1; 20], 401, "network fee"),
    ] {
        match one.withdrawal(destination, fee, 0).unwrap_err() {
            SpendError::Effects(error) => assert_eq!(error.what(), what),
            other => panic!("{other:?}"),
        }
    }

    let not_under_root = Err(SpendError::NoteNotUnderRoot);
    assert_eq!(
        builder.add_input(&first.0, first.1 + 1, wallet.path(first.2)),
        not_under_root
    );
    assert_eq!(
        builder.add_input(&second.0, first.1, wallet.path(first.2)),
        not_under_root
    );
    assert_eq!(
        builder.add_input(&first.0, first.1, wallet.path(second.2)),
        not_under_root
    );
    let old = wallet.tree.path(first.2, 50).unwrap();
    assert_eq!(builder.add_input(&first.0, first.1, old), not_under_root);
    let mut other = SpendBuilder::new(&key(8), wallet.terms(SpendSize::Two));
    assert_eq!(
        other.add_input(&first.0, first.1, wallet.path(first.2)),
        not_under_root
    );

    let invalid = |error| Err(SpendError::Note(error));
    assert_eq!(
        builder.add_input(&first.0, 0, wallet.path(first.2)),
        invalid(InvalidNote::Amount)
    );
    assert_eq!(
        builder.add_input(&[0xff; 32], 400, wallet.path(first.2)),
        invalid(InvalidNote::NoteSecret)
    );

    builder
        .add_input(&first.0, first.1, wallet.path(first.2))
        .unwrap();
    assert_eq!(
        builder.add_input(&first.0, first.1, wallet.path(first.2)),
        Err(SpendError::RepeatedInput)
    );
    builder
        .add_input(&second.0, second.1, wallet.path(second.2))
        .unwrap();
    assert_eq!(builder.total(), 1000);
    assert_eq!(
        builder.add_input(&secret(3), 1, wallet.path(wallet.notes[2].2)),
        Err(SpendError::TooManyInputs)
    );
}

#[test]
fn outputs_are_checked_before_a_proof_is_attempted() {
    let wallet = wallet();
    let own = wallet.key.pk_hash();
    let owner = key(7).pk_hash();
    let refused = |change: &dyn Fn(&mut SpendBuilder), rate, error| {
        let mut builder = payment(&wallet, SpendSize::Two);
        change(&mut builder);
        assert_eq!(builder.aggregation(rate, owner).unwrap_err(), error);
    };
    refused(&|_| (), 1001, SpendError::Effects(bad_rate()));
    refused(&|_| (), 4, SpendError::Unbalanced);
    refused(&|_| (), 0, SpendError::Unbalanced);
    refused(
        &|b| assert!(b.set_output(slot(2), own, &secret(12), 498).is_ok()),
        2,
        SpendError::Unbalanced,
    );
    refused(
        &|b| b.set_record(slot(1), &short(4)).unwrap(),
        2,
        SpendError::Record { slot: 1 },
    );
    // The fee note was made for a fee of 1, and the pool's rate is another now.
    refused(
        &|b| {
            b.set_output(slot(2), own, &secret(12), 498).unwrap();
            b.set_record(slot(2), &short(2)).unwrap();
        },
        4,
        SpendError::FeeNote,
    );
    // One unit more in change leaves no fee, and the fee note's secret with nothing to own.
    refused(
        &|b| assert!(b.set_output(slot(2), own, &secret(12), 500).is_ok()),
        1,
        SpendError::FeeNote,
    );
    refused(
        &|b| {
            b.set_output(slot(2), own, &secret(12), 249).unwrap();
            b.set_output(slot(1), own, &secret(12), 250).unwrap();
            b.set_record(slot(1), &short(4)).unwrap();
            b.set_record(slot(2), &short(2)).unwrap();
        },
        2,
        SpendError::RepeatedOwnerHash,
    );
    let mut to_fee_owner = payment(&wallet, SpendSize::Two);
    to_fee_owner
        .set_output(slot(0), owner, &secret(13), 500)
        .unwrap();
    assert_eq!(
        to_fee_owner.aggregation(2, owner).unwrap_err(),
        SpendError::RepeatedOwnerHash
    );

    let mut builder = payment(&wallet, SpendSize::Two);
    assert_eq!(
        builder.set_output(slot(3), own, &secret(1), 1),
        Err(SpendError::FeeSlot)
    );
    assert_eq!(
        builder.withdrawal([1; 20], 0, 0).unwrap_err(),
        SpendError::WithdrawalHasOutputs
    );
    let mut without_fee_note = wallet.builder(SpendSize::Two, &[0, 1]);
    without_fee_note
        .set_output(slot(0), owner, &secret(1), 999)
        .unwrap();
    without_fee_note.set_record(slot(0), &long(1)).unwrap();
    assert_eq!(
        without_fee_note.aggregation(2, owner).unwrap_err(),
        SpendError::FeeNote
    );

    let mut consolidation = wallet.builder(SpendSize::Two, &[0, 1]);
    consolidation
        .set_output(slot(0), own, &secret(1), 1000)
        .unwrap();
    consolidation.set_record(slot(0), &short(1)).unwrap();
    assert_eq!(consolidation.protocol_fee(1000), Ok(0));
    consolidation.aggregation(1000, owner).unwrap();
}

/// A record belongs to the note it was set for, and to no note set later.
#[test]
fn a_replaced_note_needs_a_new_record() {
    let wallet = wallet();
    let owner = key(7).pk_hash();
    let mut builder = payment(&wallet, SpendSize::Two);
    let payee = key(8).pk_hash();
    builder
        .set_output(slot(0), payee, &secret(21), 500)
        .unwrap();
    let missing = |slot| SpendError::Record { slot };
    assert_eq!(builder.aggregation(2, owner).unwrap_err(), missing(0));
    builder.set_record(slot(0), &long(9)).unwrap();
    builder.set_fee_note(&secret(23), 1).unwrap();
    builder.set_record(slot(2), &short(7)).unwrap();
    assert_eq!(builder.aggregation(2, owner).unwrap_err(), missing(3));
    builder.set_record(slot(3), &long(8)).unwrap();
    builder.aggregation(2, owner).unwrap();

    // Refused calls keep what was set.
    let invalid = Err(SpendError::Note(InvalidNote::NoteSecret));
    assert_eq!(builder.set_fee_note(&[0x40; 32], 1), invalid);
    for (index, length) in [(0, 0), (0, 23), (0, 1576), (0, 1593), (3, 24), (3, 0)] {
        let set = builder.set_record(slot(index), &vec![1; length]);
        assert_eq!(set, Err(missing(index as usize)), "{length} bytes");
    }
    let nobody = Fr::from(0_u8);
    assert_eq!(
        builder.set_output(slot(0), nobody, &secret(24), 500),
        Err(SpendError::NoOwner)
    );
    assert_eq!(
        builder.aggregation(2, nobody).unwrap_err(),
        SpendError::NoOwner
    );
    let kept = builder.aggregation(2, owner).unwrap();
    let proof = kept.proof_bytes(&[0; 512], NotesRootName::Current);
    assert_eq!(proof[549..551], 1592_u16.to_be_bytes());
    assert_eq!(proof[551..551 + 1592], long(9));
}

#[test]
fn a_record_above_65535_bytes_has_no_encoding() {
    let record = vec![0; 65_536];
    assert_eq!(encode_records(&[&record, b"", b"", b""]), None);
    assert!(encode_records(&[&record[1..], b"", b"", b""]).is_some());
}

#[test]
fn only_slots_1_to_9_are_padding() {
    let nullifier_key = key(9).nullifier_key();
    let first = Fr::from(5_u8);
    let slots: Vec<u32> = [0, 1, 9, 10, u32::MAX]
        .into_iter()
        .filter(|slot| nullifier_key.padding_nullifier(first, *slot).is_some())
        .collect();
    assert_eq!(slots, [1, 9]);
}

fn bad_rate() -> InvalidEffects {
    protocol_fee(1, 1001).unwrap_err()
}

#[test]
fn the_protocol_fee_rounds_down() {
    for leaving in [0, 1, 499, 500, 501, 999, 1000, MAX_AMOUNT, 3 * MAX_AMOUNT] {
        for rate in [0, 1, 2, 999, 1000] {
            let fee = leaving * u128::from(rate) / 1000;
            assert_eq!(protocol_fee(leaving, rate), Ok(fee), "{leaving} at {rate}");
        }
    }
    assert!(protocol_fee(3 * MAX_AMOUNT + 1, 1).is_err());
}

#[test]
fn effects_out_of_range_are_refused() {
    let withdrawal = WithdrawalEffects {
        version: VERSION,
        notes_root: Fr::from(1_u8),
        amount: 2 * MAX_AMOUNT,
        token: u32::MAX,
        destination: [0xff; 20],
        network_fee: MAX_AMOUNT,
        payout_gas: u32::MAX,
    };
    let encode = |effects: &WithdrawalEffects| {
        SpendEffects::Withdrawal(effects.clone()).to_bytes(SpendSize::Two)
    };
    assert_eq!(encode(&withdrawal).unwrap().len(), 108);
    type Change<'a> = &'a dyn Fn(&mut WithdrawalEffects);
    let changes: [(Change, &str); 4] = [
        (&|e| e.amount += 1, "amount"),
        (&|e| e.amount = 0, "amount"),
        (&|e| e.network_fee += 1, "network fee"),
        (&|e| e.destination = [0; 20], "destination"),
    ];
    for (change, what) in changes {
        let mut effects = withdrawal.clone();
        change(&mut effects);
        assert_eq!(
            encode(&effects).unwrap_err().to_string(),
            format!("{what} is out of range")
        );
    }
    let whole = WithdrawalEffects {
        amount: 500,
        network_fee: 500,
        ..withdrawal.clone()
    };
    assert!(encode(&whole).is_ok());
    let more = WithdrawalEffects {
        network_fee: 501,
        ..whole
    };
    assert_eq!(encode(&more).unwrap_err().what(), "network fee");
    let effects = SpendEffects::Withdrawal(withdrawal);
    for nullifiers in [0, 1, 3, 11] {
        assert!(bind_spend(&TARGET, &vec![Fr::from(1_u8); nullifiers], &effects).is_err());
    }
}

#[test]
fn names_and_sizes_are_the_pool_s() {
    assert_eq!(NotesRootName::new(0, 0), Some(NotesRootName::Current));
    assert_eq!(
        NotesRootName::new(2, 9).unwrap().to_bytes(),
        [2, 0, 0, 0, 9]
    );
    assert_eq!(NotesRootName::new(0, 1), None);
    assert_eq!(NotesRootName::new(3, 0), None);
    let sizes = [1, 2, 3, 5, 6, 10].map(|notes| SpendSize::for_notes(notes).unwrap().inputs());
    assert_eq!(sizes, [2, 2, 5, 5, 10, 10]);
    assert_eq!(SpendSize::for_notes(11), None);
    assert_eq!(SpendSize::new(3), None);
}

#[test]
fn proof_points_are_64_byte_coordinates() {
    let proof = serde_json::json!({
        "pi_a": ["1", "2", "1"],
        "pi_b": [["3", "4"], ["5", "6"], ["1", "0"]],
        "pi_c": ["7", "8", "1"],
        "protocol": "groth16",
        "curve": "bls12381",
    });
    let points = proof_points(&proof.to_string()).unwrap();
    for (coordinate, value) in points.as_chunks::<64>().0.iter().zip(1_u8..) {
        assert_eq!(coordinate[63], value);
        assert!(coordinate[..63].iter().all(|byte| *byte == 0));
    }
    let modulus = "4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787";
    for (pointer, value) in [
        ("/curve", "bn128"),
        ("/protocol", "plonk"),
        ("/pi_a/2", "0"),
        ("/pi_b/2/1", "1"),
        ("/pi_c/0", "-7"),
        ("/pi_c/0", "0x7"),
        ("/pi_c/0", "07"),
        ("/pi_c/0", modulus),
        ("/pi_c/0", &"9".repeat(200_000)),
    ] {
        let mut changed = proof.clone();
        *changed.pointer_mut(pointer).unwrap() = value.into();
        assert_eq!(
            proof_points(&changed.to_string()),
            None,
            "{pointer} {value}"
        );
    }
    for pointer in ["/pi_a", "/pi_b", "/pi_b/1", "/pi_c"] {
        let mut longer = proof.clone();
        let array = longer.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
        array.push(array[0].clone());
        assert_eq!(proof_points(&longer.to_string()), None, "{pointer}");
    }
    assert_eq!(proof_points("{}"), None);
    assert_eq!(proof_points("not json"), None);
}

/// The published binding of the words 111, 31337, 0x1234, the native coin and 0xBEEF.
#[test]
fn a_recovery_is_bound_to_its_portal_token_and_recipient() {
    let mut portal = [0; 20];
    portal[18..].copy_from_slice(&[0x12, 0x34]);
    let mut to = [0; 20];
    to[18..].copy_from_slice(&[0xbe, 0xef]);
    let call = PortalRecoveryCall {
        chain_id: NonZeroU64::new(31337).unwrap(),
        portal,
        token: [0xee; 20],
        to,
    };
    let words = [
        Fr::from(111_u8),
        Fr::from(31337_u16),
        Fr::from(0x1234_u16),
        fr_from_dec("1364068194842176056990105843868530818345537040110"),
        Fr::from(0xbeef_u16),
    ];
    let binding = curvy_core::bls12_381::calldata::bind_calldata(&words).unwrap();
    assert_eq!(
        [binding.commitment, binding.x, binding.y].map(|value| fr_to_dec(&value)),
        [
            "7788617320986119683682443155783641170401750433429327828236861815935596508170",
            "8219780660928892092999597229199342780980851839771825219808046393392310897967",
            "3607013909637084560708136693258251683290666804044257076219960391940423573922",
        ]
    );

    let key = key(9);
    let recovery = prepare_portal_recovery(&key, &secret(5), &call).unwrap();
    let mut bound_words = words;
    bound_words[0] = recovery.owner_hash;
    let expected = curvy_core::bls12_381::calldata::bind_calldata(&bound_words).unwrap();
    assert_eq!(recovery.binding, expected);
    assert_eq!(
        note_id(recovery.owner_hash, 5, TOKEN).unwrap(),
        delivered_note(key.pk_hash(), &secret(5), 5, TOKEN)
            .unwrap()
            .note_id,
        "the portal's owner hash is its deposit note's"
    );
    let input: Value = serde_json::from_str(recovery.circuit_input()).unwrap();
    let mut names: Vec<_> = input
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "blinding",
            "chainId",
            "ownerHash",
            "portal",
            "spendKey",
            "to",
            "token",
            "x"
        ]
    );
    assert_eq!(fr(&input["token"]), words[3]);
    assert!(prepare_portal_recovery(&key, &[0x40; 32], &call).is_err());
}

struct Party {
    account: AccountSecret,
    view_key: MlKem1024ViewKey,
    record: AddressRecord,
}

fn party(value: u8) -> Party {
    let account = AccountSecret::from_device_copy(&[value; 32]).unwrap();
    let view_key = MlKem1024ViewKey::from_account_secret(&account, 0);
    let record = AddressRecord::of_account(&account, 0);
    Party {
        account,
        view_key,
        record,
    }
}

/// The note id of an opened output of `party`.
fn note_of(party: &Party, output: &ReceivedOutput) -> Fr {
    let pk_hash = SpendKey::from_account_secret(&party.account).pk_hash();
    delivered_note(pk_hash, &output.note_secret, output.amount, output.token_id)
        .unwrap()
        .note_id
}

/// Payee, spender and fee owner each find their note in the posted bytes alone.
#[test]
fn every_party_finds_its_note_in_the_posted_spend() {
    let wallet = wallet();
    let (payee, spender, fee_owner) = (party(8), party(9), party(7));
    let mut builder = wallet.builder(SpendSize::Two, &[0, 1]);
    let paid = builder.pay(slot(0), &payee.record, 500).unwrap();
    let kept = builder.keep(slot(2), &spender.view_key, 499).unwrap();
    assert_eq!(builder.pay_fee(2, &fee_owner.record), Ok(1));
    let spend = builder.aggregation(2, fee_owner.record.pk_hash()).unwrap();

    let (size, effects) = SpendEffects::from_bytes(&spend.bound().effects).unwrap();
    assert_eq!(size, SpendSize::Two);
    let SpendEffects::Aggregation(effects) = effects else {
        panic!("an aggregation");
    };
    let proof = spend.proof_bytes(&[0; 512], NotesRootName::Current);
    let records = decode_records(&proof[549..]).unwrap();
    assert!(records[1].is_empty());

    let received = payee.view_key.scan_announcement(records[0]).unwrap();
    assert_eq!(note_of(&payee, &received.output), effects.note_ids[0]);
    assert_eq!(paid.note_id, effects.note_ids[0]);
    assert_eq!(paid.payment_secret, received.payment_secret);

    let own = spender.view_key.self_records(&SpendContext {
        chain_id: TARGET.chain_id,
        pool: TARGET.pool,
        first_nullifier: fr_to_be_32(&spend.nullifiers()[0]),
    });
    let change = own
        .open(
            slot(2),
            records[2].try_into().unwrap(),
            &fr_to_be_32(&effects.note_ids[2]),
        )
        .unwrap();
    assert_eq!((change.amount, change.token_id), (499, TOKEN));
    assert_eq!(note_of(&spender, &change), kept);
    assert_eq!(kept, effects.note_ids[2]);

    let fee = fee_owner.view_key.scan_announcement(records[3]).unwrap();
    assert_eq!(fee.output.amount, 1);
    assert_eq!(note_of(&fee_owner, &fee.output), effects.note_ids[3]);
}

#[test]
fn paid_and_kept_notes_are_replaced_whole() {
    let wallet = wallet();
    let (payee, spender, fee_owner) = (party(8), party(9), party(7));
    let fee_key = fee_owner.record.pk_hash();
    let mut builder = wallet.builder(SpendSize::Two, &[]);
    assert_eq!(
        builder.keep(slot(1), &spender.view_key, 1),
        Err(SpendError::NoInputs)
    );
    let mut builder = wallet.builder(SpendSize::Two, &[0, 1]);
    for refused in [
        builder.pay(slot(3), &payee.record, 1).map(|_| ()),
        builder.keep(slot(3), &spender.view_key, 1).map(|_| ()),
        builder.clear_output(slot(3)),
    ] {
        assert_eq!(refused, Err(SpendError::FeeSlot));
    }
    let amount = Err(SpendError::Note(InvalidNote::Amount));
    for value in [0, MAX_AMOUNT + 1] {
        let paid = builder.pay(slot(0), &payee.record, value).map(|_| ());
        assert_eq!(paid, amount);
        let kept = builder.keep(slot(0), &spender.view_key, value).map(|_| ());
        assert_eq!(kept, amount);
    }

    // A first try at 2 in a thousand, then the same payment at 100.
    let first = builder.pay(slot(0), &payee.record, 500).unwrap();
    builder.keep(slot(1), &spender.view_key, 499).unwrap();
    assert_eq!(builder.pay_fee(2, &fee_owner.record), Ok(1));
    builder.aggregation(2, fee_key).unwrap();
    let second = builder.pay(slot(0), &payee.record, 500).unwrap();
    assert_ne!(first.note_id, second.note_id);
    builder.keep(slot(1), &spender.view_key, 450).unwrap();
    assert_eq!(builder.pay_fee(100, &fee_owner.record), Ok(50));
    builder.aggregation(100, fee_key).unwrap();

    // Nothing leaves the account, so there is no fee note.
    builder.clear_output(slot(0)).unwrap();
    builder.keep(slot(1), &spender.view_key, 1000).unwrap();
    assert_eq!(builder.pay_fee(100, &fee_owner.record), Ok(0));
    let spend = builder.aggregation(100, fee_key).unwrap();
    let proof = spend.proof_bytes(&[0; 512], NotesRootName::Current);
    let lengths = decode_records(&proof[549..]).unwrap().map(<[u8]>::len);
    assert_eq!(lengths, [0, SHORT_RECORD_LEN, 0, 0]);
}

/// A linked record opens only beside the announcement it was made for.
#[test]
fn a_new_fee_announcement_drops_linked_records_and_keeps_change() {
    let wallet = wallet();
    let (spender, fee_owner) = (party(9), party(7));
    let fee_key = fee_owner.record.pk_hash();
    let with_linked = || {
        let mut builder = wallet.builder(SpendSize::Two, &[0, 1]);
        builder.keep(slot(1), &spender.view_key, 499).unwrap();
        builder
            .set_output(slot(2), fee_key, &secret(12), 500)
            .unwrap();
        builder.set_fee_note(&secret(13), 1).unwrap();
        builder.set_record(slot(3), &long(3)).unwrap();
        builder.set_record(slot(2), &short(2)).unwrap();
        builder.aggregation(2, fee_key).unwrap();
        builder
    };
    let missing = SpendError::Record { slot: 2 };
    let mut builder = with_linked();
    builder.set_record(slot(3), &long(3)).unwrap();
    builder.aggregation(2, fee_key).unwrap();
    builder.set_record(slot(3), &long(4)).unwrap();
    assert_eq!(builder.aggregation(2, fee_key).unwrap_err(), missing);

    let mut builder = with_linked();
    builder.set_fee_note(&secret(14), 1).unwrap();
    builder.set_record(slot(3), &long(4)).unwrap();
    assert_eq!(builder.aggregation(2, fee_key).unwrap_err(), missing);
    builder.set_record(slot(2), &short(5)).unwrap();
    builder.aggregation(2, fee_key).unwrap();

    let mut builder = with_linked();
    assert_eq!(builder.pay_fee(2, &fee_owner.record), Ok(1));
    assert_eq!(builder.aggregation(2, fee_key).unwrap_err(), missing);

    // A refused fee note changes nothing.
    let mut builder = with_linked();
    let amount = Err(SpendError::Note(InvalidNote::Amount));
    for value in [0, MAX_AMOUNT + 1] {
        assert_eq!(builder.set_fee_note(&secret(14), value), amount);
    }
    builder.aggregation(2, fee_key).unwrap();
    builder.clear_fee_note();
    let error = builder.aggregation(2, fee_key).unwrap_err();
    assert_eq!(error, SpendError::FeeNote);
}

#[test]
fn effects_read_back_and_nothing_else_does() {
    let wallet = wallet();
    let owner = key(7).pk_hash();
    let aggregation = payment(&wallet, SpendSize::Five)
        .aggregation(2, owner)
        .unwrap();
    let withdrawal = wallet
        .builder(SpendSize::Ten, &[0, 1])
        .withdrawal([0xc0; 20], 5, 50_000)
        .unwrap();
    for (spend, size) in [
        (&aggregation, SpendSize::Five),
        (&withdrawal, SpendSize::Ten),
    ] {
        let bytes = &spend.bound().effects;
        let (read_size, effects) = SpendEffects::from_bytes(bytes).unwrap();
        assert_eq!(read_size, size);
        assert_eq!(effects.to_bytes(size).as_ref(), Ok(bytes));
        assert_eq!(
            bind_spend(&TARGET, spend.nullifiers(), &effects).unwrap(),
            *spend.bound()
        );
        let refusal = |bytes: &[u8]| SpendEffects::from_bytes(bytes).unwrap_err().what();
        for length in 0..bytes.len() {
            assert_eq!(refusal(&bytes[..length]), "length", "{length} bytes");
        }
        assert_eq!(refusal(&[&bytes[..], &[0]].concat()), "length");
        let changed = |at: std::ops::Range<usize>, value: u8| {
            let mut bytes = bytes.clone();
            bytes[at].fill(value);
            refusal(&bytes)
        };
        assert_eq!(changed(0..1, 3), "family");
        assert_eq!(changed(1..2, 3), "size");
        assert_eq!(changed(2..4, 0), "version");
        assert_eq!(changed(4..36, 0xff), "notes root");
        if size == SpendSize::Five {
            assert_eq!(changed(36..38, 0xff), "fee rate");
            assert_eq!(changed(38..70, 0xff), "fee owner");
            assert_eq!(changed(294..326, 0xff), "note id or delivery word");
        } else {
            assert_eq!(changed(36..37, 1), "amount");
            assert_eq!(changed(36..68, 0), "amount");
            assert_eq!(changed(72..92, 0), "destination");
            assert_eq!(changed(92..104, 1), "network fee");
        }
    }
}

#[test]
fn records_read_back_and_nothing_else_does() {
    let (announcement, short) = (long(1), short(2));
    let records: [&[u8]; 4] = [&announcement, b"", &short, &announcement];
    let bytes = encode_records(&records).unwrap();
    assert_eq!(decode_records(&bytes), Some(records));
    for length in 0..bytes.len() {
        assert_eq!(decode_records(&bytes[..length]), None, "{length} bytes");
    }
    assert_eq!(decode_records(&[&bytes[..], &[0]].concat()), None);
    let odd = encode_records(&[&[7; 25], b"", b"", b""]).unwrap();
    assert_eq!(decode_records(&odd), None);
}

/// A payer that posts one announcement for two notes with one id is paid for once.
#[test]
fn a_note_id_is_counted_once() {
    let payee = party(8);
    let output = PaymentOutput {
        amount: 100,
        token_id: TOKEN,
    };
    let sent = send_payment(payee.record.view_public_key(), &output).unwrap();
    let opened = payee
        .view_key
        .scan_announcement(&sent.announcement)
        .unwrap()
        .output;
    let posted = fr_to_be_32(&note_of(&payee, &opened));
    let mut notes = ReceivedNotes::new(payee.record.pk_hash());

    let mut other = posted;
    other[31] ^= 1;
    assert_eq!(notes.receive(&opened, &other), Err(ReceiveError::NotPosted));
    let mut altered = opened.clone();
    altered.amount += 1;
    assert_eq!(
        notes.receive(&altered, &posted),
        Err(ReceiveError::NotPosted)
    );
    altered.amount = 0;
    assert_eq!(
        notes.receive(&altered, &posted),
        Err(ReceiveError::Note(InvalidNote::Amount))
    );
    assert_eq!(notes.note_ids().len(), 0);

    let note = notes.receive(&opened, &posted).unwrap();
    assert_eq!(fr_to_be_32(&note.note_id), posted);
    assert_eq!(notes.receive(&opened, &posted), Err(ReceiveError::Repeated));

    let stored: Vec<[u8; 32]> = notes.note_ids().copied().collect();
    let mut restored = ReceivedNotes::restore(payee.record.pk_hash(), stored);
    assert_eq!(
        restored.receive(&opened, &posted),
        Err(ReceiveError::Repeated)
    );
    assert!(restored.forget(&posted) && !restored.forget(&posted));
    restored.receive(&opened, &posted).unwrap();

    let mut stranger = ReceivedNotes::new(party(6).record.pk_hash());
    assert_eq!(
        stranger.receive(&opened, &posted),
        Err(ReceiveError::NotPosted)
    );
}
