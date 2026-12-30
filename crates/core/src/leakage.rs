//! Development-only operations for timing and secret-taint assessment.

use crate::bls12_381::{field as bls_field, hash_ownership, spend};
use crate::{
    account_secret, babyjubjub, blake512, eddsa, encoding, field, mlkem_delivery, poseidon,
    poseidon_bls12_381, secret_arithmetic,
};
use num_bigint::BigUint;
use std::hint::black_box;
use std::sync::OnceLock;

type Declassifier = fn(&mut [u8]);
static DECLASSIFIER: OnceLock<Declassifier> = OnceLock::new();

type Observer = fn(u32, bool);
static OBSERVER: OnceLock<Observer> = OnceLock::new();

#[repr(u32)]
pub enum Phase {
    PointArithmetic,
    PointEncoding,
    SeedExpansion,
    NonceDerivation,
    Challenge,
    Response,
    SignatureEncoding,
    PublicVerification,
}

pub fn set_observer(callback: Observer) {
    OBSERVER.set(callback).expect("observer already configured");
}

pub struct Measurement {
    phase: u32,
    observer: Option<Observer>,
}

pub fn phase(phase: Phase) -> Measurement {
    let phase = phase as u32;
    let observer = OBSERVER.get().copied();
    if let Some(observer) = observer {
        observer(phase, true);
    }
    Measurement { phase, observer }
}

impl Drop for Measurement {
    fn drop(&mut self) {
        if let Some(observer) = self.observer {
            observer(self.phase, false);
        }
    }
}

pub fn set_declassifier(callback: Declassifier) {
    DECLASSIFIER
        .set(callback)
        .expect("declassifier already configured");
}

pub(crate) fn public_bytes(bytes: &mut [u8]) {
    if let Some(callback) = DECLASSIFIER.get() {
        callback(bytes);
    }
}

pub(crate) fn public_flag(flag: bool) -> bool {
    let mut byte = [u8::from(flag)];
    public_bytes(&mut byte);
    byte[0] != 0
}

/// The measured operations, by name. `tools/leakage` reads this list.
pub const CASES: &[&str] = &[
    "control",
    "base_mul",
    "reduce_wide",
    "nonce_candidate",
    "response",
    "sign_seed",
    "sign_scalar",
    "blake512",
    "poseidon_secret",
    "decimal",
    "owner_hash_decimal",
    "poseidon_vartime",
    "mlkem_fast_filter",
    "mlkem_fast_filter_secret",
    "spend_key",
    "nullifier",
    "delivered_note",
    "short_record",
    "spend_input",
];

/// A view key in fast scan mode and 16 portal records: entries 0 and 2 are
/// addressed to the key and pass the filter, the others are random bytes and
/// do not. `input[0] & 0x0f` selects the record, so the fixed (0x42) and zero
/// inputs take the passing records and the 0xff input a failing one.
struct FastFilterFixture {
    key: mlkem_delivery::MlKem1024ViewKey,
    records: Vec<[u8; mlkem_delivery::PORTAL_RECORD_LEN]>,
}

fn fast_filter_fixture() -> &'static FastFilterFixture {
    static FIXTURE: OnceLock<FastFilterFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut key = mlkem_delivery::MlKem1024ViewKey::from_view_key_seed(&[0x5a; 64]);
        key.set_scan_mode(mlkem_delivery::ScanMode::Fast);
        let records = (0..16)
            .map(|index| {
                if index == 0 || index == 2 {
                    mlkem_delivery::send_portal_record(key.view_public_key())
                        .expect("system randomness")
                        .portal_record
                } else {
                    let mut record = [0_u8; mlkem_delivery::PORTAL_RECORD_LEN];
                    crate::account_secret::fill_random(&mut record).expect("system randomness");
                    record
                }
            })
            .collect();
        FastFilterFixture { key, records }
    })
}

/// Every arity of both Poseidon permutations on a secret input, which must be
/// canonical in BN254's scalar field.
#[deprecated(note = "BN254 is removed in a future release")]
pub fn check_poseidon_arities(input: &[u8; 32]) {
    let secret = field::fr_from_be_32_checked(input).unwrap();
    let inputs = zeroize::Zeroizing::new([secret; 16]);
    let bls_secret = bls_field::fr_from_be_32_checked(input).unwrap();
    let bls_inputs = zeroize::Zeroizing::new([bls_secret; 16]);
    for arity in 1..=16 {
        black_box(poseidon::poseidon(&inputs[..arity]));
        black_box(poseidon_bls12_381::poseidon(&bls_inputs[..arity]));
    }
}

/// Inputs and outputs contain synthetic test data only.
#[inline(never)]
pub fn run(case: usize, input: &[u8; 96]) -> [u8; 96] {
    let mut output = [0_u8; 96];
    let scalar: &[u8; 32] = input[..32].try_into().unwrap();
    let wide: &[u8; 64] = input[..64].try_into().unwrap();
    let point = match CASES[case] {
        "control" => Some(babyjubjub::mul_point_escalar(
            *babyjubjub::BASE8,
            &BigUint::from_bytes_le(scalar),
        )),
        "base_mul" => Some(secret_arithmetic::base_mul(scalar)),
        "reduce_wide" => {
            output[..32].copy_from_slice(&secret_arithmetic::reduce_wide(wide));
            None
        }
        "nonce_candidate" => {
            if let Some(nonce) = secret_arithmetic::nonce_candidate(wide) {
                output[..32].copy_from_slice(&nonce);
                output[32] = 1;
            }
            None
        }
        "response" => {
            output[..32].copy_from_slice(&secret_arithmetic::response(
                input[32..64].try_into().unwrap(),
                field::Fr::from(42_u8),
                scalar,
                8,
            ));
            None
        }
        "sign_seed" => {
            let signature = eddsa::sign(&BigUint::from(42_u8), scalar);
            output[64..].copy_from_slice(&encoding::biguint_to_le_bytes(&signature.s, 32));
            Some(signature.r8)
        }
        "sign_scalar" => {
            let key = eddsa::ScalarSigningKey::from_le_bytes(*scalar).unwrap();
            let signature = key
                .sign_curvy_v1(field::Bn254Fr::from_fr(field::Fr::from(42_u8)))
                .unwrap();
            output[64..].copy_from_slice(&signature.s.to_le_32());
            Some(signature.r8.as_tuple())
        }
        "blake512" => {
            output[..64].copy_from_slice(&blake512::blake512(wide));
            None
        }
        "poseidon_secret" => {
            let secret = field::fr_from_be_32_checked(scalar).unwrap();
            let hash = poseidon::poseidon(&[field::Fr::from(1_u8), field::Fr::from(2_u8), secret]);
            output[..32].copy_from_slice(&field::fr_to_be_32(&hash));
            None
        }
        "decimal" => {
            output[..32]
                .copy_from_slice(&*encoding::try_decimal_bytes_to_le_32(&input[..78]).unwrap());
            None
        }
        "owner_hash_decimal" => {
            let secret = field::try_fr_from_decimal_bytes(&input[..78]).unwrap();
            let hash =
                crate::note::owner_hash((field::Fr::from(1_u8), field::Fr::from(2_u8)), secret);
            output[..32].copy_from_slice(&field::fr_to_be_32(&hash));
            None
        }
        "poseidon_vartime" => {
            let secret = field::fr_from_be_32_checked(scalar).unwrap();
            let hash =
                poseidon::poseidon_vartime(&[field::Fr::from(1_u8), field::Fr::from(2_u8), secret]);
            output[..32].copy_from_slice(&field::fr_to_be_32(&hash));
            None
        }
        "mlkem_fast_filter" => {
            let fixture = fast_filter_fixture();
            // Loads every record first, so the selected record is cached alike
            // in both classes.
            let mut loaded = 0_u8;
            for record in &fixture.records {
                for byte in record.iter().step_by(32) {
                    loaded ^= black_box(*byte);
                }
            }
            black_box(loaded);
            let record = &fixture.records[usize::from(input[0] & 0x0f)];
            output[0] = u8::from(mlkem_delivery::leakage_fast_filter(&fixture.key, record));
            None
        }
        "mlkem_fast_filter_secret" => {
            output[0] = u8::from(mlkem_delivery::leakage_fast_filter_from_seed(scalar));
            None
        }
        "spend_key" => {
            let account_secret =
                account_secret::AccountSecret::from_device_copy(scalar).expect("a nonzero secret");
            let spend_key = hash_ownership::SpendKey::from_account_secret(&account_secret);
            output[..32].copy_from_slice(&bls_field::fr_to_be_32(&spend_key.pk_hash()));
            let nullifier = spend_key.nullifier_key().nullifier(1_u8.into());
            output[32..64].copy_from_slice(&bls_field::fr_to_be_32(&nullifier));
            None
        }
        "nullifier" => {
            let nullifier_key = hash_ownership::NullifierKey::leakage_from_bytes(scalar);
            let nullifier = nullifier_key.nullifier(42_u8.into());
            output[..32].copy_from_slice(&bls_field::fr_to_be_32(&nullifier));
            None
        }
        "delivered_note" => {
            let token = u32::from_be_bytes(input[48..52].try_into().unwrap());
            let amount = u128::from_be_bytes(input[32..48].try_into().unwrap());
            let note = hash_ownership::delivered_note(7_u8.into(), scalar, amount, token).unwrap();
            output[..32].copy_from_slice(&bls_field::fr_to_be_32(&note.note_id));
            None
        }
        "short_record" => {
            let records = mlkem_delivery::PaymentSecret::from_bytes(scalar).linked_records();
            let slot = mlkem_delivery::NoteSlot::ALL[1];
            let note_id = [7_u8; 32];
            let mut amount = [0_u8; 16];
            amount[4..].copy_from_slice(&input[32..44]);
            let payment = mlkem_delivery::PaymentOutput {
                amount: u128::from_be_bytes(amount),
                token_id: u32::from_be_bytes(input[44..48].try_into().unwrap()),
            };
            let record = records.seal(slot, &payment, &note_id).unwrap();
            let opened = records.open(slot, &record, &note_id).unwrap();
            output[..24].copy_from_slice(&record);
            output[32..48].copy_from_slice(&opened.amount.to_be_bytes());
            None
        }
        "spend_input" => {
            let amount = u128::from_be_bytes(input[32..48].try_into().unwrap());
            let secret = bls_field::fr_from_be_32_checked(scalar).unwrap();
            let text = spend::leakage_input(&secret, amount);
            output[..32].copy_from_slice(&text.as_bytes()[1..33]);
            let fee = spend::protocol_fee(amount, 2).unwrap();
            output[32..48].copy_from_slice(&fee.to_be_bytes());
            None
        }
        other => panic!("no operation for leakage case {other}"),
    };
    if let Some((x, y)) = point {
        output[..32].copy_from_slice(&field::fr_to_be_32(&x));
        output[32..64].copy_from_slice(&field::fr_to_be_32(&y));
    }
    black_box(output)
}
