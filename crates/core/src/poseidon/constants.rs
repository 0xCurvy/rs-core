//! Poseidon round constants (`C`) and MDS matrices (`M`), one set per arity `1..=16`.
//!
//! These are dumped verbatim from `poseidon-lite@0.2.1`'s circomlib parameters and
//! committed as decimal JSON so they are human-auditable. They are compiled into
//! the binary via `include_str!` and parsed once into field elements on first use -
//! no runtime file IO (WASM-safe).

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::Deserialize;

use super::Element;
#[cfg(any(test, feature = "leakage"))]
use crate::field::Fr;
use crate::field::fr_from_dec;
#[cfg(not(feature = "poseidon-optimized"))]
use crate::secret_field::bn254::Element as SecretField;

const CONSTANTS_JSON: &str = include_str!("../../testdata/poseidon_constants.json");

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
    arities: BTreeMap<String, RawArity>,
}

/// Parsed Poseidon parameters for one arity.
pub struct Params<T> {
    /// State width = arity + 1.
    pub t: usize,
    /// Number of partial rounds (R_P) for this width.
    pub n_rounds_p: usize,
    /// Flat round constants, length `(N_ROUNDS_F + n_rounds_p) * t`.
    pub c: Vec<T>,
    /// `t x t` MDS matrix.
    pub m: Vec<Vec<T>>,
}

#[cfg(not(feature = "poseidon-optimized"))]
static PARAMS: LazyLock<BTreeMap<usize, Params<SecretField>>> = LazyLock::new(load);

fn load<T: Element>() -> BTreeMap<usize, Params<T>> {
    let raw: RawFile =
        serde_json::from_str(CONSTANTS_JSON).expect("poseidon_constants.json must parse");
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
            let c = a.c.iter().map(|s| T::from_ark(fr_from_dec(s))).collect();
            let m =
                a.m.iter()
                    .map(|row| {
                        assert_eq!(row.len(), a.t, "arity {arity}: M row must have t entries");
                        row.iter().map(|s| T::from_ark(fr_from_dec(s))).collect()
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
}

/// Parameters for the given arity (`1..=16`).
#[cfg(not(feature = "poseidon-optimized"))]
pub fn params(arity: usize) -> &'static Params<SecretField> {
    PARAMS
        .get(&arity)
        .unwrap_or_else(|| panic!("no Poseidon parameters for arity {arity}"))
}

#[cfg(any(test, feature = "leakage"))]
static PUBLIC_PARAMS: LazyLock<BTreeMap<usize, Params<Fr>>> = LazyLock::new(load);

#[cfg(any(test, feature = "leakage"))]
pub fn public_params(arity: usize) -> &'static Params<Fr> {
    PUBLIC_PARAMS.get(&arity).expect("Poseidon arity 1..=16")
}
