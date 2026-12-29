//! Proves a payment, a withdrawal of its change and a portal recovery with the seven
//! v4 circuits, and writes what other verifiers need to check them.
//!
//! ```text
//! cargo run --release -p curvy-benchmarks --features bls12-381,parallel --bin v4_proofs -- \
//!   <artifacts> <out>
//! ```
//!
//! `<artifacts>` holds `<circuit>.zkey` and its witness graph `<circuit>.signet.zst` for
//! each circuit. `<out>` receives, per circuit, `<circuit>.input.json`, `.proof.json`
//! and `.public.json` in snarkjs's formats, and `pool-spends.json`: the two 2-input
//! spends with the deposits before them, for a test of the pool contract. The accounts
//! are fixed test accounts.
//!
//! Every proof is verified under its own key. The records are opened by their
//! recipients, and the withdrawal spends the change as read from its record.

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::calldata::CalldataBinding;
use curvy_core::bls12_381::field::{Fr, fr_to_be_32, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{SpendKey, delivered_note, note_id, owner_hash};
use curvy_core::bls12_381::notes_mmr::NotesMmr;
use curvy_core::bls12_381::spend::{
    NotesRootName, PROOF_POINTS_LEN, PortalRecoveryCall, PreparedSpend, SpendBuilder, SpendSize,
    SpendTarget, SpendTerms, prepare_portal_recovery, proof_points,
};
use curvy_core::mlkem_delivery::{
    MlKem1024ViewKey, NoteSlot, PaymentOutput, SpendContext, send_payment,
};
use curvy_prover::bls12_381::ResidentProver;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TARGET: SpendTarget = SpendTarget {
    chain_id: 11_155_111,
    pool: [0x44; 20],
};
const TOKEN: u32 = 2;
const FEE_RATE: u16 = 2;
/// Deposits of others between the payer's two, so that their notes sit in a full block
/// and in the unfinished one.
const OTHER_DEPOSITS: u64 = 69;

struct Account {
    spend_key: SpendKey,
    view_key: MlKem1024ViewKey,
}

impl Account {
    fn new(fill: u8) -> Self {
        let secret = AccountSecret::from_device_copy(&[fill; 32]).expect("a non-zero secret");
        Self {
            spend_key: SpendKey::from_account_secret(&secret),
            view_key: MlKem1024ViewKey::from_account_secret(&secret, 1),
        }
    }
}

struct Run {
    artifacts: PathBuf,
    out: PathBuf,
}

impl Run {
    fn prove(
        &self,
        circuit: &str,
        input: &str,
        binding: &CalldataBinding,
    ) -> [u8; PROOF_POINTS_LEN] {
        let read = |extension: &str| {
            let path = self.artifacts.join(format!("{circuit}.{extension}"));
            fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        };
        let (zkey, graph) = (read("zkey"), read("signet.zst"));
        let prover = ResidentProver::from_artifacts(&zkey, &sha256(&zkey), &graph, &sha256(&graph))
            .expect("a zkey and its graph");
        let started = Instant::now();
        let proof = prover.prove_json(input).expect("a proof that verifies");
        let elapsed = started.elapsed();

        let signals: Vec<String> = binding.public_signals().iter().map(fr_to_dec).collect();
        let public: Vec<String> =
            serde_json::from_str(&proof.public_signals_json).expect("public signals");
        assert_eq!(public, signals, "{circuit}: public signals");
        for (extension, text) in [
            ("input.json", input),
            ("proof.json", &proof.proof_json),
            ("public.json", &proof.public_signals_json),
        ] {
            fs::write(self.out.join(format!("{circuit}.{extension}")), text).expect("write");
        }
        println!(
            "{circuit}: {} constraints, {:.0} ms",
            prover.num_constraints(),
            elapsed.as_secs_f64() * 1e3
        );
        proof_points(&proof.proof_json).expect("a BLS12-381 proof")
    }
}

fn main() {
    let paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [artifacts, out] = paths.as_slice() else {
        eprintln!("usage: v4_proofs <artifacts> <out>");
        std::process::exit(2);
    };
    fs::create_dir_all(out).expect("create the output directory");
    let run = Run {
        artifacts: artifacts.clone(),
        out: out.clone(),
    };
    for size in [SpendSize::Two, SpendSize::Five, SpendSize::Ten] {
        let spends = pay_and_withdraw(&run, size);
        if size == SpendSize::Two {
            let text = serde_json::to_string_pretty(&spends).expect("JSON");
            fs::write(run.out.join("pool-spends.json"), text).expect("write");
        }
    }
    let call = PortalRecoveryCall {
        chain_id: 42161,
        portal: [0x12; 20],
        token: [0xee; 20],
        to: [0xbe; 20],
    };
    let recovery = prepare_portal_recovery(&Account::new(7).spend_key, &[3; 32], &call)
        .expect("a 254-bit blinding");
    let circuit = "verifyPortalRecoveryV4Bound";
    run.prove(circuit, recovery.circuit_input(), &recovery.binding);
}

fn pay_and_withdraw(run: &Run, size: SpendSize) -> Value {
    let [payer, payee, fees] = [7, 8, 9].map(Account::new);
    let own = payer.spend_key.pk_hash();
    let inputs = size.inputs();
    let output = |amount| PaymentOutput {
        amount,
        token_id: TOKEN,
    };
    let slot = |index| NoteSlot::new(index).expect("a note slot");
    let terms = |notes_root| SpendTerms {
        target: TARGET,
        version: 1,
        size,
        token: TOKEN,
        notes_root,
    };

    let secrets = [[1_u8; 32], [2_u8; 32]];
    let [first, second] = secrets.map(|secret| owner_hash(own, &secret).expect("a note secret"));
    let mut deposits = vec![(first, 400_000_u128)];
    deposits.extend((1..=OTHER_DEPOSITS).map(|owner| (Fr::from(owner), 1)));
    deposits.push((second, 600_000));
    let ids: Vec<Fr> = deposits
        .iter()
        .map(|(owner, amount)| note_id(*owner, *amount, TOKEN).expect("an amount"))
        .collect();
    let mut tree = NotesMmr::new();
    tree.append(&ids).expect("room");
    let count = tree.note_count();
    let deposits_root = tree.root_at(count).expect("the current root");

    let mut spend = SpendBuilder::new(&payer.spend_key, terms(deposits_root));
    for (secret, leaf) in secrets.iter().zip([0, count - 1]) {
        let path = tree.path(leaf, count).expect("a held block");
        spend
            .add_input(secret, deposits[leaf as usize].1, path)
            .expect("the payer's note");
    }
    let paid = send_payment(payee.view_key.view_public_key(), &output(300_000)).expect("random");
    let payee_owner = payee.spend_key.pk_hash();
    spend
        .set_output(slot(0), payee_owner, &paid.note_secret, 300_000)
        .expect("the payee's note");
    spend
        .set_record(slot(0), &paid.announcement)
        .expect("a record of a known size");
    let fee = spend.protocol_fee(FEE_RATE).expect("a rate");
    let change = spend.total() - 300_000 - fee;
    let records = payer.view_key.self_records(&SpendContext {
        chain_id: TARGET.chain_id,
        pool: TARGET.pool,
        first_nullifier: fr_to_be_32(&spend.first_nullifier().expect("an input")),
    });
    let change_id = spend
        .set_output(slot(1), own, &records.note_secret(slot(1)), change)
        .expect("the change");
    let change_id = fr_to_be_32(&change_id);
    let change_record = records
        .seal(slot(1), &output(change), &change_id)
        .expect("an amount");
    spend
        .set_record(slot(1), &change_record)
        .expect("a record of a known size");
    let fee_paid = send_payment(fees.view_key.view_public_key(), &output(fee)).expect("random");
    spend
        .set_fee_note(&fee_paid.note_secret, fee)
        .expect("a note secret");
    spend
        .set_record(slot(3), &fee_paid.announcement)
        .expect("a record of a known size");
    let fee_owner = fees.spend_key.pk_hash();
    let payment = spend.aggregation(FEE_RATE, fee_owner).expect("a payment");
    let circuit = format!("verifyAggregationV4Bound_{inputs}_3");
    let payment_points = run.prove(&circuit, payment.circuit_input(), &payment.bound().binding);

    let note_ids = &payment.bound().words[inputs..inputs + 4];
    for (reader, slot, announcement) in [
        (&payee, 0, &paid.announcement),
        (&fees, 3, &fee_paid.announcement),
    ] {
        let read = reader.view_key.scan_announcement(announcement);
        let read = read.expect("the recipient opens its record").output;
        let owner = reader.spend_key.pk_hash();
        let note = delivered_note(owner, &read.note_secret, read.amount, TOKEN).expect("a note");
        assert_eq!(note.note_id, note_ids[slot]);
    }
    let made: Vec<Fr> = note_ids
        .iter()
        .copied()
        .filter(|id| *id != Fr::from(0_u8))
        .collect();
    let change_leaf = tree.append(&made).expect("room") + 1;
    let count = tree.note_count();
    let payment_root = tree.root_at(count).expect("the current root");
    let read = records
        .open(slot(1), &change_record, &change_id)
        .expect("the payer opens its change");
    let mut spend = SpendBuilder::new(&payer.spend_key, terms(payment_root));
    let path = tree.path(change_leaf, count).expect("a held block");
    spend
        .add_input(&read.note_secret, read.amount, path)
        .expect("the change");
    let mut destination = [0; 20];
    destination[..3].copy_from_slice(&[0xc0, 0xff, 0xee]);
    destination[19] = 0xc0;
    let withdrawal = spend
        .withdrawal(destination, 500, 100_000)
        .expect("a withdrawal");
    let circuit = format!("verifyWithdrawalV4Bound_{inputs}");
    let withdrawal_points = run.prove(
        &circuit,
        withdrawal.circuit_input(),
        &withdrawal.bound().binding,
    );

    json!({
        "about": "Two spends in a row against one pool, made by v4_proofs",
        "chainId": TARGET.chain_id.to_string(),
        "pool": hex(&TARGET.pool),
        "feeRate": FEE_RATE.to_string(),
        "feePkHash": fr_to_dec(&fee_owner),
        "depositOwners": deposits.iter().map(|(owner, _)| fr_to_dec(owner)).collect::<Vec<_>>(),
        "depositAmounts": deposits.iter().map(|(_, amount)| amount.to_string()).collect::<Vec<_>>(),
        "roots": [fr_to_dec(&deposits_root), fr_to_dec(&payment_root)],
        "spends": [sent(&payment, &payment_points), sent(&withdrawal, &withdrawal_points)],
    })
}

/// A spend as the pool's tests read it.
fn sent(spend: &PreparedSpend, points: &[u8; PROOF_POINTS_LEN]) -> Value {
    let proof = spend.proof_bytes(points, NotesRootName::Current);
    let records = &proof[PROOF_POINTS_LEN + 32 + 5..];
    let signals = spend.bound().binding.public_signals();
    json!({
        "nullifiers": spend.nullifiers().iter().map(fr_to_dec).collect::<Vec<_>>(),
        "effects": hex(&spend.bound().effects),
        "points": hex(points),
        "signals": signals.iter().map(fr_to_dec).collect::<Vec<_>>(),
        "records": hex(records),
    })
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("0x{digits}")
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))[2..].to_owned()
}
