//! The builders against `testdata/v4_circuit_inputs.json`, which the TypeScript
//! model of the circuits wrote, and what they refuse.

use ark_ff::AdditiveGroup;
use serde_json::Value;

use super::*;
use crate::bls12_381::field::{fr_from_dec, fr_to_be_32};
use crate::bls12_381::imt::Imt;

const TOKEN: u32 = 2;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../testdata/v4_circuit_inputs.json")).unwrap()
}

fn field(value: &Value) -> Fr {
    fr_from_dec(value.as_str().unwrap())
}

fn fields(value: &Value) -> Vec<Fr> {
    value.as_array().unwrap().iter().map(field).collect()
}

fn number<T: std::str::FromStr<Err: fmt::Debug>>(value: &Value) -> T {
    value.as_str().unwrap().parse().unwrap()
}

fn unhex(text: &Value) -> Vec<u8> {
    let text = text.as_str().unwrap().strip_prefix("0x").unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn address(text: &Value) -> [u8; 20] {
    unhex(text).try_into().unwrap()
}

fn secret(input: &Value) -> SpendSecret {
    SpendSecret::from_bytes(&fr_to_be_32(&field(&input["sk"]))).unwrap()
}

/// The non-padding input notes of a circuit input, and every padding note's shared
/// secret, inputs before outputs.
fn notes(input: &Value) -> (Vec<SpendNote>, Vec<Fr>) {
    let mut spent = Vec::new();
    let mut padding = Vec::new();
    let proofs = input["inputNoteInclusionProofs"].as_array().unwrap();
    for (note, proof) in input["inputNotes"].as_array().unwrap().iter().zip(proofs) {
        if note[2] == "0" {
            padding.push(field(&note[1]));
        } else {
            spent.push(SpendNote {
                shared_secret: field(&note[1]),
                amount: number(&note[2]),
                leaf_index: number(&proof[0]),
                siblings: fields(proof)[1..].to_vec(),
            });
        }
    }
    (spent, padding)
}

fn output(note: &Value) -> OutputNote {
    OutputNote {
        pk_hash: field(&note[0]),
        shared_secret: field(&note[1]),
        amount: number(&note[2]),
    }
}

fn assert_matches(built: &BoundSpend, vector: &Value) {
    let input: Value = serde_json::from_str(&built.circuit_input).unwrap();
    assert_eq!(input, vector["circuitInput"]);
    assert_eq!(built.words, fields(&vector["words"]));
    assert_eq!(built.binding.commitment, field(&vector["commitment"]));
    assert_eq!(built.binding.x, field(&vector["x"]));
    assert_eq!(built.binding.y, field(&vector["y"]));
}

#[test]
fn a_withdrawal_matches_the_circuit_model() {
    let v = vectors();
    let input = &v["withdrawal"]["circuitInput"];
    let (spent, padding) = notes(input);
    let destination = field(&input["destinationAddress"]);
    let mut padding = padding.into_iter();
    let built = build_withdrawal_with(
        &WithdrawalRequest {
            spend_secret: &secret(input),
            inputs: &spent,
            token_id: number(&input["tokenId"]),
            notes_root: field(&input["notesRoot"]),
            destination: fr_to_be_32(&destination)[12..].try_into().unwrap(),
            max_inputs: 5,
        },
        &mut || Ok(padding.next().unwrap()),
    )
    .unwrap();
    assert_matches(&built, &v["withdrawal"]);
}

#[test]
fn an_aggregation_matches_the_circuit_model() {
    let v = vectors();
    let input = &v["aggregation"]["circuitInput"];
    let (spent, mut padding) = notes(input);
    let mut outputs = Vec::new();
    for note in input["outputNotes"].as_array().unwrap() {
        if note[2] == "0" {
            padding.push(field(&note[1]));
        } else {
            outputs.push(output(note));
        }
    }
    let deliveries: Vec<Vec<u8>> = v["aggregation"]["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .map(unhex)
        .collect();
    let mut padding = padding.into_iter();
    let built = build_aggregation_with(
        &AggregationRequest {
            spend_secret: &secret(input),
            inputs: &spent,
            token_id: TOKEN,
            notes_root: field(&input["notesRoot"]),
            outputs: &outputs,
            fee_note: &output(&input["feeNote"]),
            gas_fee: number(&input["gasFee"]),
            gas_fee_siblings: &fields(&input["gasFeeSiblings"]),
            gas_fee_root: field(&input["commitPendingNotesGasFeeRoot"]),
            protocol_fee_per_thousand: number(&input["protocolFeePerThousand"]),
            deliveries: &deliveries,
            max_inputs: 5,
            max_outputs: 3,
        },
        &mut || Ok(padding.next().unwrap()),
    )
    .unwrap();
    assert_matches(&built, &v["aggregation"]);
}

#[test]
fn a_portal_recovery_matches_the_circuit_model() {
    let v = &vectors()["portalRecovery"];
    let input = &v["circuitInput"];
    let call = PortalRecoveryCall {
        chain_id: number(&v["call"]["chainId"]),
        portal: address(&v["call"]["portal"]),
        token: address(&v["call"]["token"]),
        to: address(&v["call"]["to"]),
    };
    let blinding = fr_to_be_32(&field(&input["blinding"]));
    let owner_hash = field(&input["ownerHash"]);

    let built = build_portal_recovery(&secret(input), &blinding, owner_hash, &call).unwrap();
    assert_matches(&built, v);

    let other = SpendSecret::from_bytes(&[1; 32]).unwrap();
    assert_eq!(
        build_portal_recovery(&other, &blinding, owner_hash, &call).unwrap_err(),
        V4InputError::OwnerHashMismatch
    );
}

/// The binding pinned in curvy-monorepo's circuit and Solidity tests.
#[test]
fn portal_recovery_words_match_the_contract_vector() {
    let mut portal = [0; 20];
    portal[18..].copy_from_slice(&[0x12, 0x34]);
    let mut to = [0; 20];
    to[18..].copy_from_slice(&[0xbe, 0xef]);
    let call = PortalRecoveryCall {
        chain_id: 31337,
        portal,
        token: [0xee; 20],
        to,
    };

    let words = portal_recovery_words(Fr::from(111_u64), &call);

    let CalldataBinding { commitment, x, y } = bind_calldata(&words).unwrap();
    assert_eq!(
        [commitment, x, y],
        [
            "7788617320986119683682443155783641170401750433429327828236861815935596508170",
            "8219780660928892092999597229199342780980851839771825219808046393392310897967",
            "3607013909637084560708136693258251683290666804044257076219960391940423573922",
        ]
        .map(fr_from_dec)
    );
}

/// A spender with notes of `amounts` in a tree, and a gas-fee tree with `gas_fee`
/// at the token.
struct Account {
    spend_secret: SpendSecret,
    notes_root: Fr,
    inputs: Vec<SpendNote>,
    gas_fee: u128,
    gas_fee_root: Fr,
    gas_fee_siblings: Vec<Fr>,
}

fn account(amounts: &[u128]) -> Account {
    let spend_secret = SpendSecret::from_bytes(&[7; 32]).unwrap();
    let pk_hash = spend_secret.pk_hash();
    let mut tree = Imt::new(NOTES_TREE_DEPTH);
    let secrets: Vec<Fr> = (0..amounts.len())
        .map(|i| Fr::from(100 + i as u64))
        .collect();
    for (amount, secret) in amounts.iter().zip(&secrets) {
        tree.insert(id_of(owner_hash(pk_hash, *secret), *amount, TOKEN));
    }
    let inputs = amounts
        .iter()
        .zip(&secrets)
        .enumerate()
        .map(|(index, (amount, secret))| SpendNote {
            shared_secret: *secret,
            amount: *amount,
            leaf_index: index as u64,
            siblings: tree.create_proof(index).siblings,
        })
        .collect();
    let gas_fee = 10;
    let mut gas_fees = Imt::new(GAS_FEE_TREE_DEPTH);
    for token in 0..=TOKEN {
        gas_fees.insert(if token == TOKEN {
            Fr::from(gas_fee)
        } else {
            Fr::ZERO
        });
    }
    Account {
        spend_secret,
        notes_root: tree.root(),
        inputs,
        gas_fee,
        gas_fee_root: gas_fees.root(),
        gas_fee_siblings: gas_fees.create_proof(TOKEN as usize).siblings,
    }
}

impl Account {
    fn withdrawal(&self) -> WithdrawalRequest<'_> {
        WithdrawalRequest {
            spend_secret: &self.spend_secret,
            inputs: &self.inputs,
            token_id: TOKEN,
            notes_root: self.notes_root,
            destination: [0xc0; 20],
            max_inputs: 5,
        }
    }

    fn aggregation<'a>(
        &'a self,
        outputs: &'a [OutputNote],
        fee_note: &'a OutputNote,
    ) -> AggregationRequest<'a> {
        AggregationRequest {
            spend_secret: &self.spend_secret,
            inputs: &self.inputs,
            token_id: TOKEN,
            notes_root: self.notes_root,
            outputs,
            fee_note,
            gas_fee: self.gas_fee,
            gas_fee_siblings: &self.gas_fee_siblings,
            gas_fee_root: self.gas_fee_root,
            protocol_fee_per_thousand: 3,
            deliveries: &[],
            max_inputs: 2,
            max_outputs: 3,
        }
    }
}

fn note(pk_hash: u64, shared_secret: u64, amount: u128) -> OutputNote {
    OutputNote {
        pk_hash: Fr::from(pk_hash),
        shared_secret: Fr::from(shared_secret),
        amount,
    }
}

fn refusal(result: Result<BoundSpend, V4InputError>) -> V4InputError {
    result.expect_err("the request is refused")
}

#[test]
fn unused_slots_are_drawn_afresh() {
    let account = account(&[400]);
    let nullifiers = |spend: BoundSpend| spend.words[1..6].to_vec();
    let first = nullifiers(build_withdrawal(&account.withdrawal()).unwrap());
    let second = nullifiers(build_withdrawal(&account.withdrawal()).unwrap());

    assert_eq!(first[0], second[0], "the note's own nullifier");
    let mut padding = [&first[1..], &second[1..]].concat();
    padding.sort();
    padding.dedup();
    assert_eq!(
        padding.len(),
        8,
        "a repeated padding nullifier would be refused on chain"
    );
}

#[test]
fn a_withdrawal_refuses_what_the_circuit_would() {
    let account = account(&[400, 600]);
    let request = || account.withdrawal();

    assert_eq!(
        refusal(build_withdrawal(&WithdrawalRequest {
            inputs: &[],
            ..request()
        })),
        V4InputError::NoInputs
    );
    assert_eq!(
        refusal(build_withdrawal(&WithdrawalRequest {
            max_inputs: 1,
            ..request()
        })),
        V4InputError::InvalidCircuitSize
    );
    let three = [&account.inputs[..], &account.inputs[..1]].concat();
    assert_eq!(
        refusal(build_withdrawal(&WithdrawalRequest {
            inputs: &three,
            max_inputs: 2,
            ..request()
        })),
        V4InputError::TooManyInputs { count: 3, max: 2 }
    );
    assert_eq!(
        refusal(build_withdrawal(&WithdrawalRequest {
            inputs: &three,
            ..request()
        })),
        V4InputError::RepeatedInput
    );
    let other = SpendSecret::from_bytes(&[8; 32]).unwrap();
    assert_eq!(
        refusal(build_withdrawal(&WithdrawalRequest {
            spend_secret: &other,
            ..request()
        })),
        V4InputError::NoteNotInTree { input: 0 }
    );
    let mut inputs = account.inputs.clone();
    inputs[1].amount += 1;
    assert_eq!(
        refusal(build_withdrawal(&WithdrawalRequest {
            inputs: &inputs,
            ..request()
        })),
        V4InputError::NoteNotInTree { input: 1 }
    );
    for amount in [0, MAX_AMOUNT + 1] {
        inputs[1].amount = amount;
        assert_eq!(
            refusal(build_withdrawal(&WithdrawalRequest {
                inputs: &inputs,
                ..request()
            })),
            V4InputError::AmountOutOfRange
        );
    }
}

#[test]
fn an_aggregation_refuses_what_the_circuit_would() {
    let account = account(&[400, 600]);
    // 900 leave the spender: a fee of 10 + floor(2.7), and 88 of change.
    let own = |shared_secret, amount| OutputNote {
        pk_hash: account.spend_secret.pk_hash(),
        ..note(0, shared_secret, amount)
    };
    let outputs = [note(5, 1, 900), own(2, 88)];
    let fee_note = note(6, 3, 12);
    assert_eq!(aggregation_fee(900, 10, 3), Ok(12));
    let words = build_aggregation(&account.aggregation(&outputs, &fee_note))
        .unwrap()
        .words;
    assert_eq!(words.len(), 2 + 4 + 1 + 4);

    let build = |outputs: &[OutputNote], fee_note: &OutputNote| {
        refusal(build_aggregation(&account.aggregation(outputs, fee_note)))
    };
    assert_eq!(
        build(&outputs, &note(6, 3, 13)),
        V4InputError::WrongFee { expected: 12 }
    );
    assert_eq!(
        build(&[note(5, 1, 900), own(2, 89)], &fee_note),
        V4InputError::Unbalanced {
            inputs: 1000,
            outputs: 1001
        }
    );
    // To two recipients, both parts pay the protocol fee.
    assert_eq!(
        build(&[note(5, 1, 900), note(5, 2, 88)], &note(6, 3, 11)),
        V4InputError::WrongFee { expected: 12 }
    );
    assert_eq!(
        build(&[note(5, 1, 450), note(5, 1, 450), own(2, 88)], &fee_note),
        V4InputError::RepeatedOwnerHash
    );
    assert_eq!(
        build(&[note(6, 3, 900), own(2, 88)], &fee_note),
        V4InputError::RepeatedOwnerHash
    );
    assert_eq!(
        build(&vec![note(5, 1, 1); 4], &fee_note),
        V4InputError::TooManyOutputs { count: 4, max: 3 }
    );
    assert_eq!(
        build(&[note(5, 1, 0)], &fee_note),
        V4InputError::AmountOutOfRange
    );

    let request = || account.aggregation(&outputs, &fee_note);
    assert_eq!(
        refusal(build_aggregation(&AggregationRequest {
            gas_fee_root: Fr::from(1_u8),
            ..request()
        })),
        V4InputError::GasFeeNotInTree
    );
    assert_eq!(
        refusal(build_aggregation(&AggregationRequest {
            max_outputs: 0,
            ..request()
        })),
        V4InputError::InvalidCircuitSize
    );
    assert_eq!(
        aggregation_fee(1, 0, 1001),
        Err(V4InputError::ProtocolFeeOutOfRange)
    );
    assert_eq!(
        aggregation_fee(1, MAX_AMOUNT + 1, 0),
        Err(V4InputError::GasFeeOutOfRange)
    );
}

#[test]
fn delivery_lists_with_the_same_bytes_hash_apart() {
    let lists: [&[&[u8]]; 4] = [&[], &[&[1; 48]], &[&[1; 24], &[1; 24]], &[&[], &[1; 48]]];
    let mut hashes: Vec<Fr> = lists.iter().map(|list| delivery_hash(list)).collect();
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), lists.len());
}

#[test]
fn debug_prints_no_secret() {
    let account = account(&[400]);
    let spend = build_withdrawal(&account.withdrawal()).unwrap();
    let sk = spend_secret_dec(&account.spend_secret);
    assert!(spend.circuit_input.contains(&*sk));
    assert!(!format!("{spend:?}").contains("circuit_input"));
}
