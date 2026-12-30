//! Exact SIGNET v1/v2 parity over a deployment's postcard graph inventory.
//!
//! The input JSON is intentionally a deployment-owned manifest: large circuit
//! graphs and their private test inputs do not belong in this crate. Paths are
//! resolved relative to the manifest so the same checked-in inventory works on
//! developer machines and CI artifact jobs. A postcard graph does not name its
//! field, so each profile does: `"field": "bn254"` or `"bls12-381"`.
#![allow(deprecated)]

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use ark_ff::{BigInteger, PrimeField};
use curvy_signet::{
    Envelope, Field, FormatVersion, Graph, OperationSchema, decode_sha256, encode_for, hex,
};
use curvy_witness::{FieldGraph, GraphField, Limits};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Matrix {
    profiles: Vec<Profile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Profile {
    id: String,
    postcard: PathBuf,
    input: PathBuf,
    r1cs_sha256: String,
    field: String,
    #[serde(default = "patched")]
    operation_schema: String,
}

fn patched() -> String {
    "patched".to_owned()
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args_os();
    let program = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .unwrap_or_else(|| "v2_parity_matrix".to_owned());
    let manifest = arguments
        .next()
        .ok_or_else(|| format!("usage: {program} <parity-matrix.json>"))?;
    if arguments.next().is_some() {
        return Err(format!("usage: {program} <parity-matrix.json>").into());
    }

    let manifest = PathBuf::from(manifest);
    let manifest_bytes = fs::read(&manifest)?;
    let matrix: Matrix = serde_json::from_slice(&manifest_bytes)?;
    if matrix.profiles.is_empty() {
        return Err("parity matrix must contain at least one profile".into());
    }
    let base = manifest.parent().unwrap_or_else(|| Path::new("."));

    println!("profile\tnodes\tsignals\tv1_bytes\tv2_bytes\tassignment_sha256");
    for profile in matrix.profiles {
        let postcard_path = resolve(base, &profile.postcard);
        let input_path = resolve(base, &profile.input);
        let postcard = fs::read(&postcard_path)
            .map_err(|error| format!("{}: {error}", postcard_path.display()))?;
        let input = fs::read_to_string(&input_path)
            .map_err(|error| format!("{}: {error}", input_path.display()))?;
        let schema = OperationSchema::parse(&profile.operation_schema)?;
        let graph = Graph::from_postcard(&postcard, schema)?;
        let r1cs_sha256 = decode_sha256(&profile.r1cs_sha256)?;
        let field = Field::parse(&profile.field)?;
        let report = parity(&graph, r1cs_sha256, &input, field)
            .map_err(|error| format!("{}: {error}", profile.id))?;
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            profile.id,
            graph.nodes.len(),
            report.signals,
            report.v1_bytes,
            report.v2_bytes,
            report.assignment_sha256,
        );
    }
    Ok(())
}

struct Report {
    signals: usize,
    v1_bytes: usize,
    v2_bytes: usize,
    assignment_sha256: String,
}

/// Encodes `graph` over `field` in both versions, evaluates them on `input` and
/// requires identical assignments.
fn parity(
    graph: &Graph,
    r1cs_sha256: [u8; 32],
    input: &str,
    field: Field,
) -> Result<Report, Box<dyn Error>> {
    let v1 = encode_for(
        graph,
        r1cs_sha256,
        Envelope::Signet,
        FormatVersion::V1,
        field,
    )?;
    let v2 = encode_for(
        graph,
        r1cs_sha256,
        Envelope::Signet,
        FormatVersion::V2,
        field,
    )?;
    match field {
        #[cfg(feature = "bn254")]
        Field::Bn254 => compare::<ark_bn254::Fr>(&v1, &v2, input),
        Field::Bls12_381 => compare::<ark_bls12_381::Fr>(&v1, &v2, input),
    }
}

fn compare<F: GraphField>(v1: &[u8], v2: &[u8], input: &str) -> Result<Report, Box<dyn Error>> {
    let v1_assignment = evaluate::<F>(v1, input)?;
    let v2_assignment = evaluate::<F>(v2, input)?;
    if v1_assignment != v2_assignment {
        let mismatch = v1_assignment
            .iter()
            .zip(&v2_assignment)
            .position(|(left, right)| left != right)
            .unwrap_or(v1_assignment.len().min(v2_assignment.len()));
        return Err(format!(
            "v1/v2 assignment mismatch at signal {mismatch} ({} vs {} signals)",
            v1_assignment.len(),
            v2_assignment.len()
        )
        .into());
    }
    Ok(Report {
        signals: v1_assignment.len(),
        v1_bytes: v1.len(),
        v2_bytes: v2.len(),
        assignment_sha256: assignment_digest(&v1_assignment),
    })
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        base.join(path)
    }
}

fn evaluate<F: GraphField>(bytes: &[u8], input: &str) -> Result<Vec<F>, Box<dyn Error>> {
    let digest = hex(&Sha256::digest(bytes));
    Ok(
        FieldGraph::<F>::from_bytes_with_limits(bytes, &digest, Limits::batch_prover())?
            .calculate_json(input)?,
    )
}

fn assignment_digest<F: PrimeField>(assignment: &[F]) -> String {
    let mut hasher = Sha256::new();
    for value in assignment {
        let encoded = value.into_bigint().to_bytes_le();
        hasher.update((encoded.len() as u32).to_le_bytes());
        hasher.update(encoded);
    }
    hex(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use curvy_signet::postcard::Node;
    use ruint::aliases::U256;

    use super::*;

    #[test]
    fn a_graph_is_evaluated_over_the_profiles_field() {
        // The constant one, then BN254's modulus plus 7, which only BLS12-381's
        // field holds.
        let value = U256::from_le_bytes(Field::Bn254.modulus_le()) + U256::from(7_u64);
        let graph = Graph {
            nodes: vec![Node::Constant(U256::from(1_u64)), Node::Constant(value)],
            signals: vec![0, 1],
            input_mapping: Vec::new(),
        };
        let report = parity(&graph, [7; 32], "{}", Field::Bls12_381).unwrap();
        let expected = [
            ark_bls12_381::Fr::from(1_u64),
            ark_bls12_381::Fr::from_le_bytes_mod_order(&value.to_le_bytes::<32>()),
        ];
        assert_eq!(report.assignment_sha256, assignment_digest(&expected));
        assert!(parity(&graph, [7; 32], "{}", Field::Bn254).is_err());
    }
}
