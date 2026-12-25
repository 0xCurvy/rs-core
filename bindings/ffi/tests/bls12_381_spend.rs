//! Spends and portal recoveries through the C ABI: a payment and a withdrawal, a
//! recovery, and the boundary.

mod common;

use common::*;
use curvy_ffi::*;
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const REJECTED: CurvyStatus = CurvyStatus::Error;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

const TOKEN: u32 = 7;
const POOL: [u8; 20] = [0x44; 20];

fn spend_key(fill: u8) -> u64 {
    let secret = [fill; 32];
    let account = handle_call(|out| unsafe {
        curvy_account_secret_from_device_copy(secret.as_ptr(), secret.len(), out)
    })
    .unwrap();
    handle_call(|out| unsafe { curvy_bls12_381_spend_key_from_account_secret(account, out) })
        .unwrap()
}

fn pk_hash(key: u64) -> String {
    string_call(|out| unsafe { curvy_bls12_381_spend_key_pk_hash(key, out) }).unwrap()
}

fn note_id(pk_hash: &str, secret: &[u8; 32], amount: &str) -> [u8; 32] {
    let (pk_hash, amount) = (c(pk_hash), c(amount));
    let note = strings_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_delivered_note(
            pk_hash.as_ptr(),
            secret.as_ptr(),
            secret.len(),
            amount.as_ptr(),
            TOKEN,
            out,
        )
    });
    field_be(&note.unwrap()[1])
}

/// A tree whose first and third notes are the spender's 400 and 600.
struct Pool {
    key: u64,
    tree: u64,
}

impl Pool {
    fn new() -> Self {
        let key = spend_key(9);
        let own = pk_hash(key);
        let notes = [
            note_id(&own, &[1; 32], "400"),
            field_be("5"),
            note_id(&own, &[2; 32], "600"),
        ]
        .concat();
        let tree = handle_call(|out| unsafe { curvy_bls12_381_notes_mmr_new(out) }).unwrap();
        u32_call(|out| unsafe {
            curvy_bls12_381_notes_mmr_append(tree, notes.as_ptr(), notes.len(), out)
        })
        .unwrap();
        Self { key, tree }
    }

    fn root(&self) -> Vec<u8> {
        bytes_call(|out| unsafe { curvy_bls12_381_notes_mmr_root_at(self.tree, 3, out) }).unwrap()
    }

    fn path(&self, leaf: u32) -> Vec<u8> {
        bytes_call(|out| unsafe { curvy_bls12_381_notes_mmr_path(self.tree, leaf, 3, out) })
            .unwrap()
    }

    fn builder_with(&self, chain: u64, version: u32, size: u32) -> Result<u64, Refusal> {
        let root = self.root();
        handle_call(|out| unsafe {
            curvy_bls12_381_spend_builder_new(
                self.key,
                chain,
                POOL.as_ptr(),
                POOL.len(),
                version,
                size,
                TOKEN,
                root.as_ptr(),
                root.len(),
                out,
            )
        })
    }

    /// A 2-input spend of both notes.
    fn builder(&self) -> u64 {
        let builder = self.builder_with(1, 1, 2).unwrap();
        assert_eq!(add_input(builder, &[1; 32], "400", &self.path(0)), OK);
        assert_eq!(add_input(builder, &[2; 32], "600", &self.path(2)), OK);
        builder
    }
}

fn add_input(builder: u64, secret: &[u8], amount: &str, path: &[u8]) -> CurvyStatus {
    let amount = c(amount);
    unsafe {
        curvy_bls12_381_spend_builder_add_input(
            builder,
            secret.as_ptr(),
            secret.len(),
            amount.as_ptr(),
            path.as_ptr(),
            path.len(),
        )
    }
}

fn set_output(
    builder: u64,
    slot: u32,
    owner: &str,
    secret: &[u8; 32],
    amount: &str,
) -> Result<Vec<u8>, Refusal> {
    let (owner, amount) = (c(owner), c(amount));
    bytes_call(|out| unsafe {
        curvy_bls12_381_spend_builder_set_output(
            builder,
            slot,
            owner.as_ptr(),
            secret.as_ptr(),
            secret.len(),
            amount.as_ptr(),
            out,
        )
    })
}

fn set_record(builder: u64, slot: u32, record: &[u8]) -> CurvyStatus {
    unsafe {
        curvy_bls12_381_spend_builder_set_record(builder, slot, record.as_ptr(), record.len())
    }
}

fn protocol_fee(builder: u64, rate: u32) -> Result<String, Refusal> {
    string_call(|out| unsafe { curvy_bls12_381_spend_builder_protocol_fee(builder, rate, out) })
}

fn aggregation(builder: u64, rate: u32, owner: &str) -> Result<u64, Refusal> {
    let owner = c(owner);
    handle_call(|out| unsafe {
        curvy_bls12_381_spend_builder_aggregation(builder, rate, owner.as_ptr(), out)
    })
}

fn withdrawal(builder: u64, to: &[u8], network_fee: &str) -> Result<u64, Refusal> {
    let network_fee = c(network_fee);
    handle_call(|out| unsafe {
        curvy_bls12_381_spend_builder_withdrawal(
            builder,
            to.as_ptr(),
            to.len(),
            network_fee.as_ptr(),
            50_000,
            out,
        )
    })
}

fn proof_json() -> String {
    r#"{"pi_a":["1","2","1"],"pi_b":[["3","4"],["5","6"],["1","0"]],"pi_c":["7","8","1"],"protocol":"groth16","curve":"bls12381"}"#.into()
}

fn proof_bytes(spend: u64, proof: &str, kind: u32, index: u32) -> Result<Vec<u8>, Refusal> {
    let proof = c(proof);
    bytes_call(|out| unsafe {
        curvy_bls12_381_spend_proof_bytes(spend, proof.as_ptr(), kind, index, out)
    })
}

/// A circuit input value, a decimal with leading zeros.
fn signal(value: &Value) -> [u8; 32] {
    field_be(text(value).trim_start_matches('0'))
}

#[test]
fn a_payment_and_its_pool_arguments() {
    let pool = Pool::new();
    let own = pk_hash(pool.key);
    let (payee, fee_owner) = (pk_hash(spend_key(8)), pk_hash(spend_key(7)));
    let builder = pool.builder();
    let total = string_call(|out| unsafe { curvy_bls12_381_spend_builder_total(builder, out) });
    assert_eq!(total.unwrap(), "1000");

    let paid = set_output(builder, 0, &payee, &[3; 32], "500").unwrap();
    assert_eq!(paid, note_id(&payee, &[3; 32], "500"));
    assert_eq!(protocol_fee(builder, 2).unwrap(), "1");
    let change = set_output(builder, 2, &own, &[4; 32], "499").unwrap();
    let fee_secret = [5_u8; 32];
    let status = unsafe {
        curvy_bls12_381_spend_builder_set_fee_note(builder, fee_secret.as_ptr(), 32, c"1".as_ptr())
    };
    assert_eq!(status, OK);
    for (slot, record) in [(0, &[1; 1592][..]), (2, &[2; 24]), (3, &[3; 1592])] {
        assert_eq!(set_record(builder, slot, record), OK);
    }
    let spend = aggregation(builder, 2, &fee_owner).unwrap();

    let first =
        bytes_call(|out| unsafe { curvy_bls12_381_spend_builder_first_nullifier(builder, out) });
    let nullifiers = bytes_call(|out| unsafe { curvy_bls12_381_spend_nullifiers(spend, out) });
    let nullifiers = nullifiers.unwrap();
    assert_eq!(nullifiers.len(), 64);
    assert_eq!(nullifiers[..32], first.unwrap());

    let effects = bytes_call(|out| unsafe { curvy_bls12_381_spend_effects(spend, out) }).unwrap();
    assert_eq!(effects.len(), 326);
    assert_eq!(effects[..4], [1, 2, 0, 1]);
    assert_eq!(effects[4..36], pool.root());
    assert_eq!(effects[36..38], [0, 2]);
    assert_eq!(effects[38..70], field_be(&fee_owner));
    let fee_note = note_id(&fee_owner, &fee_secret, "1");
    let ids = [&paid[..], &[0; 32], &change, &fee_note].concat();
    assert_eq!(effects[70..198], ids);

    let signals =
        bytes_call(|out| unsafe { curvy_bls12_381_spend_public_signals(spend, out) }).unwrap();
    assert_eq!(signals.len(), 96);
    let proof = proof_bytes(spend, &proof_json(), 2, 9).unwrap();
    let points = c(&proof_json());
    let points = bytes_call(|out| unsafe { curvy_bls12_381_proof_points(points.as_ptr(), out) });
    assert_eq!(proof[..512], points.unwrap());
    assert_eq!(proof[512..544], signals[..32]);
    assert_eq!(proof[544..549], [2, 0, 0, 0, 9]);
    let mut records = 1592_u16.to_be_bytes().to_vec();
    records.extend([1; 1592]);
    records.extend([0, 0, 0, 24]);
    records.extend([2; 24]);
    records.extend(1592_u16.to_be_bytes());
    records.extend([3; 1592]);
    assert_eq!(proof[549..], records);

    let input =
        string_call(|out| unsafe { curvy_bls12_381_spend_circuit_input(spend, out) }).unwrap();
    let input: Value = serde_json::from_str(&input).unwrap();
    assert_eq!(signal(&input["x"]), signals[64..]);
    assert_eq!(input["outputAmounts"].as_array().unwrap().len(), 3);

    assert_eq!(curvy_bls12_381_spend_free(spend), OK);
    assert_eq!(curvy_bls12_381_spend_free(spend), BAD_HANDLE);
    assert_refused(
        bytes_call(|out| unsafe { curvy_bls12_381_spend_effects(spend, out) }),
        BAD_HANDLE,
    );
    assert_eq!(curvy_bls12_381_spend_builder_free(builder), OK);
    assert_refused(protocol_fee(builder, 2), BAD_HANDLE);
}

#[test]
fn a_withdrawal_and_its_pool_arguments() {
    let pool = Pool::new();
    let builder = pool.builder();
    let spend = withdrawal(builder, &[0xc0; 20], "5").unwrap();
    let effects = bytes_call(|out| unsafe { curvy_bls12_381_spend_effects(spend, out) }).unwrap();
    assert_eq!(effects.len(), 108);
    assert_eq!(effects[..4], [2, 2, 0, 1]);
    assert_eq!(effects[36..68], field_be("1000"));
    assert_eq!(effects[72..92], [0xc0; 20]);
    let id = |spend| bytes_call(|out| unsafe { curvy_bls12_381_spend_id(spend, out) }).unwrap();
    assert_eq!(id(spend).len(), 32);
    assert_ne!(
        id(spend),
        id(withdrawal(builder, &[0xc0; 20], "0").unwrap())
    );
    assert_eq!(proof_bytes(spend, &proof_json(), 0, 0).unwrap().len(), 549);
    assert_refused(proof_bytes(spend, &proof_json(), 0, 1), INVALID);
    assert_refused(proof_bytes(spend, &proof_json(), 3, 0), INVALID);
    assert_refused(proof_bytes(spend, "{}", 0, 0), INVALID);
}

#[test]
fn a_broken_rule_changes_nothing() {
    let pool = Pool::new();
    let own = pk_hash(pool.key);
    assert_refused(pool.builder_with(0, 1, 2), INVALID);
    assert_refused(pool.builder_with(1, 65_536, 2), INVALID);
    assert_refused(pool.builder_with(1, 1, 3), INVALID);

    let empty = pool.builder_with(1, 1, 2).unwrap();
    let first =
        bytes_call(|out| unsafe { curvy_bls12_381_spend_builder_first_nullifier(empty, out) });
    assert_refused(first, REJECTED);
    assert_refused(withdrawal(empty, &[1; 20], "0"), REJECTED);
    let path = pool.path(0);
    assert_eq!(add_input(empty, &[1; 32], "401", &path), REJECTED);
    assert_eq!(add_input(empty, &[1; 32], "0", &path), INVALID);
    assert_eq!(add_input(empty, &[1; 31], "400", &path), INVALID);
    assert_eq!(add_input(empty, &[1; 32], "400", &path[1..]), INVALID);
    assert_eq!(add_input(empty, &[1; 32], "400", &path), OK);
    assert_eq!(add_input(empty, &[1; 32], "400", &path), REJECTED);

    let builder = pool.builder();
    assert_refused(set_output(builder, 3, &own, &[3; 32], "1000"), REJECTED);
    assert_refused(set_output(builder, 4, &own, &[3; 32], "1000"), INVALID);
    assert_refused(set_output(builder, 0, "07", &[3; 32], "1000"), INVALID);
    assert_eq!(set_record(builder, 4, &[0; 24]), INVALID);
    assert_eq!(set_record(builder, 0, &[0; 23]), REJECTED);
    let status = unsafe {
        curvy_bls12_381_spend_builder_set_fee_note(builder, [0x40; 32].as_ptr(), 32, c"1".as_ptr())
    };
    assert_eq!(status, INVALID);
    assert_refused(protocol_fee(builder, 1001), REJECTED);
    assert_refused(protocol_fee(builder, 65_536), INVALID);
    assert_refused(withdrawal(builder, &[1; 19], "0"), INVALID);
    assert_refused(withdrawal(builder, &[1; 20], "01"), INVALID);
    set_output(builder, 0, &own, &[3; 32], "1000").unwrap();
    assert_refused(aggregation(builder, 2, &own), REJECTED);
    assert_eq!(set_record(builder, 0, &[4; 24]), OK);
    aggregation(builder, 2, &own).unwrap();
    assert_refused(withdrawal(builder, &[1; 20], "0"), REJECTED);
}

#[test]
fn a_portal_recovery() {
    let key = spend_key(9);
    let recover = |blinding: [u8; 32], chain: u64| {
        let (portal, token, to) = ([0x12; 20], [0xee; 20], [0xbe; 20]);
        handle_call(|out| unsafe {
            curvy_bls12_381_portal_recovery_new(
                key,
                blinding.as_ptr(),
                32,
                chain,
                portal.as_ptr(),
                20,
                token.as_ptr(),
                20,
                to.as_ptr(),
                20,
                out,
            )
        })
    };
    let recovery = recover([3; 32], 31337).unwrap();
    let owner =
        string_call(|out| unsafe { curvy_bls12_381_portal_recovery_owner_hash(recovery, out) })
            .unwrap();
    let own = c(&pk_hash(key));
    let expected = string_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_owner_hash(own.as_ptr(), [3; 32].as_ptr(), 32, out)
    });
    assert_eq!(owner, expected.unwrap());
    let signals =
        bytes_call(|out| unsafe { curvy_bls12_381_portal_recovery_public_signals(recovery, out) })
            .unwrap();
    let input =
        string_call(|out| unsafe { curvy_bls12_381_portal_recovery_circuit_input(recovery, out) })
            .unwrap();
    let input: Value = serde_json::from_str(&input).unwrap();
    assert_eq!(signal(&input["ownerHash"]), field_be(&owner));
    assert_eq!(signal(&input["chainId"]), field_be("31337"));
    assert_eq!(signal(&input["x"]), signals[64..]);
    assert_eq!(curvy_bls12_381_portal_recovery_free(recovery), OK);
    assert_eq!(curvy_bls12_381_portal_recovery_free(recovery), BAD_HANDLE);

    assert_refused(recover([0xff; 32], 1), INVALID);
    assert_refused(recover([3; 32], 0), INVALID);
}
