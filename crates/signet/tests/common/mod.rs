//! The fields the build can evaluate, for tests that run over each of them.

use curvy_signet::Field;
use curvy_witness::GraphField;

pub trait TestField: GraphField {
    const FIELD: Field;
}

#[cfg(feature = "bn254")]
impl TestField for ark_bn254::Fr {
    #[allow(deprecated)]
    const FIELD: Field = Field::Bn254;
}

impl TestField for ark_bls12_381::Fr {
    const FIELD: Field = Field::Bls12_381;
}

/// Runs each generic test over every field the build has.
macro_rules! for_each_field {
    ($($name:ident),+ $(,)?) => {
        #[cfg(feature = "bn254")]
        mod bn254 {
            $(#[test] fn $name() { super::$name::<ark_bn254::Fr>(); })+
        }
        mod bls12_381 {
            $(#[test] fn $name() { super::$name::<ark_bls12_381::Fr>(); })+
        }
    };
}
