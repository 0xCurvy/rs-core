//! Signatures from `curvy_core::bls12_381::eddsa` through the BLS12-381 EdDSA-Poseidon
//! test circuit (`circuits/test/eddsa_t.circom` of the curvy-bls12-381-stack
//! repository), compiled by circom and run in its wasm witness calculator under
//! node.
//!
//! The test needs `circom` (2.2.x) and `node` and is ignored by default:
//!
//! ```text
//! CURVY_STACK_DIR=/path/to/curvy-bls12-381-stack \
//!   cargo test -p curvy-core --features bls12-381 \
//!   --test eddsa_jubjub_circuit -- --ignored --nocapture
//! ```
//!
//! | Variable | Meaning | Default |
//! |---|---|---|
//! | `CURVY_STACK_DIR` | checkout of the stack repository, read only | required |
//! | `CURVY_EDDSA_WORK_DIR` | output directory for the compiled circuit | `$CARGO_TARGET_TMPDIR/eddsa_jubjub_circuit` |
//! | `CIRCOM`, `NODE` | the executables | `circom`, `node` |
//!
//! The circuit is compiled with `--wasm --prime bls12381 -l circuits/lib
//! -l params/bls12381`. The cases (signatures from the seed and scalar signers
//! on edge messages, and tampered or shifted-key variants) go to
//! `testdata/eddsa_jubjub_circuit_check.cjs`, which accepts a case when witness
//! generation finishes and refuses it on a failed circuit assertion, and checks
//! that the stack's TypeScript verifier gives the same verdict.
#![cfg(feature = "bls12-381")]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;

use ark_ec::CurveGroup;
use ark_ed_on_bls12_381::EdwardsAffine;
use ark_ff::{BigInteger, PrimeField};
use curvy_core::bls12_381::eddsa::{
    ScalarSigningKey, Signature, derive_public_key, derive_secret_scalar, sign,
};
use curvy_core::jubjub::{Fq, JubjubPoint, JubjubScalar, SUBGROUP_ORDER};
use curvy_core::poseidon_bls12_381::poseidon;
use num_bigint::BigUint;
use serde_json::{Value, json};

const VECTORS_JSON: &str = include_str!("../testdata/eddsa_jubjub_vectors.json");
const JUBJUB_VECTORS_JSON: &str = include_str!("../testdata/jubjub_vectors.json");

fn dec(value: &Fq) -> String {
    BigUint::from_bytes_le(&value.into_bigint().to_bytes_le()).to_string()
}

fn input(public_key: (Fq, Fq), r8: (Fq, Fq), s: &BigUint, message: &Fq) -> Value {
    json!({
        "publicKey": [dec(&public_key.0), dec(&public_key.1)],
        "S": s.to_string(),
        "R8": [dec(&r8.0), dec(&r8.1)],
        "message": dec(message),
    })
}

fn signed(
    name: &str,
    signature: &Signature,
    public_key: &JubjubPoint,
    message: &Fq,
) -> (String, Value) {
    (
        name.to_string(),
        input(
            (public_key.x(), public_key.y()),
            (signature.r8().x(), signature.r8().y()),
            signature.s().as_biguint(),
            message,
        ),
    )
}

fn cases() -> Vec<Value> {
    let l = SUBGROUP_ORDER.clone();
    let mut accept: Vec<(String, Value)> = Vec::new();
    let mut reject: Vec<(String, Value)> = Vec::new();

    // Seed signer: the stack's vectors, re-signed here.
    let vectors: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    for (index, vector) in vectors["seedSignatures"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let seed_hex = vector["seed"].as_str().unwrap();
        let mut seed = [0_u8; 32];
        for (byte, pair) in seed.iter_mut().zip(seed_hex.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        let message = Fq::from_str(vector["message"].as_str().unwrap()).unwrap();
        let public_key = derive_public_key(&seed).unwrap();
        let signature = sign(&seed, message).unwrap();
        accept.push(signed(
            &format!("seed signer, vector {index}"),
            &signature,
            &public_key,
            &message,
        ));
    }

    // Scalar signer.
    for (index, secret) in ["1", "2", "123456789012345678901234567890123456789"]
        .iter()
        .enumerate()
    {
        let key = ScalarSigningKey::from_decimal(secret).unwrap();
        for message in [Fq::from(0_u64), Fq::from(u64::MAX), -Fq::from(1_u64)] {
            let signature = key.sign(message).unwrap();
            accept.push(signed(
                &format!("scalar signer, key {index}, message {}", dec(&message)),
                &signature,
                key.verifying_key(),
                &message,
            ));
        }
    }
    let top = ScalarSigningKey::from_decimal(&(&l - 1_u8).to_string()).unwrap();
    let message = Fq::from(31337_u64);
    let top_signature = top.sign(message).unwrap();
    accept.push(signed(
        "scalar signer, key l - 1",
        &top_signature,
        top.verifying_key(),
        &message,
    ));

    // Tampered variants of one seed signature.
    let seed = [0xc3_u8; 32];
    let message = Fq::from(2026_u64);
    let public_key = derive_public_key(&seed).unwrap();
    let signature = sign(&seed, message).unwrap();
    let key_xy = (public_key.x(), public_key.y());
    let r8_xy = (signature.r8().x(), signature.r8().y());
    let s = signature.s().as_biguint().clone();
    let plus_one = |v: &BigUint| (v + 1_u8) % &l;
    reject.push((
        "wrong message".into(),
        input(key_xy, r8_xy, &s, &(message + Fq::from(1_u64))),
    ));
    reject.push((
        "S + 1".into(),
        input(key_xy, r8_xy, &plus_one(&s), &message),
    ));
    reject.push((
        "S = 0".into(),
        input(key_xy, r8_xy, &BigUint::from(0_u8), &message),
    ));
    reject.push(("S + l".into(), input(key_xy, r8_xy, &(&s + &l), &message)));
    reject.push((
        "S = 2^252 (253 bits)".into(),
        input(key_xy, r8_xy, &(BigUint::from(1_u8) << 252), &message),
    ));
    let other_key = derive_public_key(&[0xc4_u8; 32]).unwrap();
    reject.push((
        "another key".into(),
        input((other_key.x(), other_key.y()), r8_xy, &s, &message),
    ));
    let moved_r8 = signature.r8().add(&JubjubPoint::generator());
    reject.push((
        "R8 + G".into(),
        input(key_xy, (moved_r8.x(), moved_r8.y()), &s, &message),
    ));
    let negated_r8 = signature.r8().neg();
    reject.push((
        "-R8".into(),
        input(key_xy, (negated_r8.x(), negated_r8.y()), &s, &message),
    ));
    let negated_key = public_key.neg();
    reject.push((
        "-A".into(),
        input((negated_key.x(), negated_key.y()), r8_xy, &s, &message),
    ));

    // Identity key with R8 = G, S = 1: S·G = R8 + h·(8·identity).
    let generator = JubjubPoint::generator();
    reject.push((
        "identity key".into(),
        input(
            (Fq::from(0_u64), Fq::from(1_u64)),
            (generator.x(), generator.y()),
            &BigUint::from(1_u8),
            &message,
        ),
    ));
    reject.push((
        "order-2 key (0, -1)".into(),
        input(
            (Fq::from(0_u64), -Fq::from(1_u64)),
            (generator.x(), generator.y()),
            &BigUint::from(1_u8),
            &message,
        ),
    ));

    // Keys A + T for T of order 2, 4 and 8, signed with A's secret scalar: the
    // equation S·G = R8 + h·(8·A') holds, and only the subgroup check refuses them.
    let secret = BigUint::from_bytes_le(&derive_secret_scalar(&seed).unwrap().to_le_32());
    let nonce = BigUint::from(0x0123_4567_u64);
    let r8 = generator.mul(&JubjubScalar::try_from_biguint(nonce.clone()).unwrap());
    let small: Value = serde_json::from_str(JUBJUB_VECTORS_JSON).unwrap();
    for t in small["smallOrderPoints"].as_array().unwrap() {
        let order = t["order"].as_u64().unwrap();
        if order == 1 {
            continue;
        }
        let point = EdwardsAffine::new_unchecked(
            Fq::from_str(t["x"].as_str().unwrap()).unwrap(),
            Fq::from_str(t["y"].as_str().unwrap()).unwrap(),
        );
        let shifted =
            (EdwardsAffine::new_unchecked(public_key.x(), public_key.y()) + point).into_affine();
        let h = poseidon(&[r8.x(), r8.y(), shifted.x, shifted.y, message]);
        let c = (BigUint::from_bytes_le(&h.into_bigint().to_bytes_le()) * 8_u8) % &l;
        let shifted_s = (&nonce + c * &secret) % &l;
        reject.push((
            format!("key shifted by a point of order {order}"),
            input(
                (shifted.x, shifted.y),
                (r8.x(), r8.y()),
                &shifted_s,
                &message,
            ),
        ));
    }

    let mut out = Vec::new();
    for (name, input) in accept {
        out.push(json!({"name": name, "expect": "accept", "input": input}));
    }
    for (name, input) in reject {
        out.push(json!({"name": name, "expect": "reject", "input": input}));
    }
    out
}

#[test]
#[ignore = "needs circom, node and CURVY_STACK_DIR; see the file documentation"]
fn the_circuit_accepts_rust_signatures_and_refuses_the_rest() {
    let stack = PathBuf::from(
        std::env::var("CURVY_STACK_DIR").expect("CURVY_STACK_DIR names the stack repository"),
    );
    let work = std::env::var("CURVY_EDDSA_WORK_DIR").map_or_else(
        |_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("eddsa_jubjub_circuit"),
        PathBuf::from,
    );
    fs::create_dir_all(&work).unwrap();
    let circom = std::env::var("CIRCOM").unwrap_or_else(|_| "circom".into());
    let node = std::env::var("NODE").unwrap_or_else(|_| "node".into());

    let status = Command::new(&circom)
        .arg(stack.join("circuits/test/eddsa_t.circom"))
        .args(["--wasm", "--prime", "bls12381", "-l"])
        .arg(stack.join("circuits/lib"))
        .arg("-l")
        .arg(stack.join("params/bls12381"))
        .arg("-o")
        .arg(&work)
        .status()
        .expect("circom runs");
    assert!(status.success(), "circom failed");

    let cases = cases();
    let cases_path = work.join("cases.json");
    fs::write(&cases_path, serde_json::to_string(&cases).unwrap()).unwrap();

    let output = Command::new(&node)
        .arg(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/eddsa_jubjub_circuit_check.cjs"),
        )
        .arg(work.join("eddsa_t_js"))
        .arg(&cases_path)
        .arg(&stack)
        .output()
        .expect("node runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{stdout}");
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        output.status.success(),
        "a circuit verdict differs from the expected one"
    );

    let summary: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(summary["cases"], cases.len());
    assert_eq!(summary["mismatches"], 0);
    assert!(summary["accepted"].as_u64().unwrap() >= 20);
    assert!(summary["refused"].as_u64().unwrap() >= 12);
}
