//! Poseidon round constants (`C`) and MDS matrices (`M`) over the BLS12-381
//! scalar field, one set per arity `1..=16`, for the direct schedule.
//!
//! The values are the Poseidon reference script's output for this field,
//! committed as decimal JSON. They are compiled into the binary with
//! `include_str!` and parsed once into field elements on first use; there is no
//! runtime file IO.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::LazyLock;

use serde::Deserialize;

use super::{Element, Fr, from_ark};

pub(super) const CONSTANTS_JSON: &str =
    include_str!("../../testdata/poseidon_bls12_381_constants.json");

const FIELD_MODULUS: &str =
    "52435875175126190479447740508185965837690552500527637822603658699938581184513";

#[derive(Deserialize)]
struct RawArity {
    t: usize,
    #[serde(rename = "nRoundsP")]
    n_rounds_p: usize,
    #[serde(rename = "C")]
    c: Vec<String>,
    #[serde(rename = "M")]
    m: Vec<Vec<String>>,
}

#[derive(Deserialize)]
struct RawFile {
    field: String,
    arities: BTreeMap<String, RawArity>,
}

/// Parsed Poseidon parameters for one arity.
pub(super) struct Params {
    /// State width = arity + 1.
    pub(super) t: usize,
    /// Number of partial rounds (R_P) for this width.
    pub(super) n_rounds_p: usize,
    /// Flat round constants, length `(N_ROUNDS_F + n_rounds_p) * t`.
    pub(super) c: Vec<Element>,
    /// `t x t` MDS matrix, applied as `M . state`.
    pub(super) m: Vec<Vec<Element>>,
}

/// Public constants only: parsed once, variable time.
fn constant(s: &str) -> Element {
    from_ark(Fr::from_str(s).expect("Poseidon BLS12-381 constants must be field decimals"))
}

static PARAMS: LazyLock<BTreeMap<usize, Params>> = LazyLock::new(|| {
    let raw: RawFile =
        serde_json::from_str(CONSTANTS_JSON).expect("poseidon_bls12_381_constants.json must parse");
    assert_eq!(
        raw.field, FIELD_MODULUS,
        "poseidon_bls12_381_constants.json must be for the BLS12-381 scalar field",
    );
    raw.arities
        .into_iter()
        .map(|(arity_str, a)| {
            let arity: usize = arity_str.parse().expect("arity key must be an integer");
            assert_eq!(a.t, arity + 1, "arity {arity}: t must be arity + 1");
            assert_eq!(
                a.c.len(),
                (super::N_ROUNDS_F + a.n_rounds_p) * a.t,
                "arity {arity}: unexpected C length",
            );
            assert_eq!(a.m.len(), a.t, "arity {arity}: M must be t x t");
            let c = a.c.iter().map(|s| constant(s)).collect();
            let m =
                a.m.iter()
                    .map(|row| {
                        assert_eq!(row.len(), a.t, "arity {arity}: M row must have t entries");
                        row.iter().map(|s| constant(s)).collect()
                    })
                    .collect();
            (
                arity,
                Params {
                    t: a.t,
                    n_rounds_p: a.n_rounds_p,
                    c,
                    m,
                },
            )
        })
        .collect()
});

/// Parameters for the given arity (`1..=16`).
pub(super) fn params(arity: usize) -> &'static Params {
    PARAMS
        .get(&arity)
        .unwrap_or_else(|| panic!("no Poseidon BLS12-381 parameters for arity {arity}"))
}
