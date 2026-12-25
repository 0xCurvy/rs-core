//! The JSON input of a circuit, written without a copy of a secret left behind.

use std::fmt::Write;

use zeroize::Zeroizing;

use crate::bls12_381::field::Fr;
use crate::bls12_381::notes_mmr::{BLOCK_HEIGHT, BinaryStep, NotePath, UPPER_LEVELS};
use crate::protocol::field::ProtocolField;

/// The digits of a value: the modulus has 77.
const DIGITS: usize = 77;
/// A value, its quotes and a comma.
const VALUE_LEN: usize = DIGITS + 3;

/// The steps of the circuits' chain run.
const CHAIN_STEPS: usize = 6;
/// The children of an upper node.
const ARITY: usize = 4;

/// Circuit input JSON under construction.
///
/// Every value is a decimal string of 77 digits, leading zeros included, so neither
/// the length of the text nor the work to write it depends on a value.
pub(super) struct WitnessInput {
    text: Zeroizing<String>,
    capacity: usize,
}

impl WitnessInput {
    /// Room for `values` values under `names` names. The text never outgrows it, so
    /// no buffer with a secret is left behind.
    pub(super) fn with_capacity(names: usize, values: usize) -> Self {
        let mut text = String::with_capacity(names * 32 + values * (VALUE_LEN + 2) + 2);
        text.push('{');
        Self {
            capacity: text.capacity(),
            text: Zeroizing::new(text),
        }
    }

    fn name(&mut self, name: &str) {
        debug_assert!(name.len() <= 24);
        if self.text.len() > 1 {
            self.text.push(',');
        }
        write!(self.text, "\"{name}\":").expect("writing to a string never fails");
    }

    /// `"name":"value"`.
    pub(super) fn value(&mut self, name: &str, value: &Fr) {
        self.name(name);
        push_value(&mut self.text, value);
    }

    /// `"name":[write(0), write(1), ..]`.
    pub(super) fn list<T>(
        &mut self,
        name: &str,
        items: impl IntoIterator<Item = T>,
        write: impl FnMut(&mut String, T),
    ) {
        self.name(name);
        push_list(&mut self.text, items, write);
    }

    /// The nine path arrays of a spend circuit, one entry per input slot. An empty
    /// path has no active step.
    pub(super) fn paths(&mut self, paths: &[&NotePath]) {
        let low = paths
            .iter()
            .map(|path| binary_run(&path.node, BLOCK_HEIGHT));
        let chain = paths
            .iter()
            .map(|path| binary_run(&path.chain, CHAIN_STEPS));
        self.binary_runs("low", low.collect());
        self.list("upperSiblings", paths, |out, path| {
            push_list(out, 0..UPPER_LEVELS, |out, level| {
                let step = path.upper.get(level);
                let children = step.map_or([Fr::from(0_u8); ARITY], |s| s.children(Fr::from(0_u8)));
                push_list(out, &children, push_value);
            });
        });
        self.list("upperSlots", paths, |out, path| {
            push_list(out, 0..UPPER_LEVELS, |out, level| {
                let slot = path
                    .upper
                    .get(level)
                    .map_or(0, |step| usize::from(step.slot));
                push_list(out, 0..ARITY, |out, child| push_flag(out, child == slot));
            });
        });
        self.list("upperActive", paths, |out, path| {
            push_list(out, 0..UPPER_LEVELS, |out, level| {
                push_flag(out, level < path.upper.len());
            });
        });
        self.binary_runs("chain", chain.collect());
    }

    fn binary_runs(&mut self, run: &str, runs: Vec<Vec<Option<&BinaryStep>>>) {
        self.list(&format!("{run}Siblings"), &runs, |out, steps| {
            push_list(out, steps, |out, step| {
                push_value(out, &step.map_or(Fr::from(0_u8), |step| step.sibling));
            });
        });
        self.list(&format!("{run}Directions"), &runs, |out, steps| {
            push_list(out, steps, |out, step| {
                push_flag(out, step.is_some_and(|step| step.node_is_right));
            });
        });
        self.list(&format!("{run}Active"), &runs, |out, steps| {
            push_list(out, steps, |out, step| push_flag(out, step.is_some()));
        });
    }

    pub(super) fn finish(mut self) -> Zeroizing<String> {
        self.text.push('}');
        assert_eq!(self.text.capacity(), self.capacity, "the text was moved");
        self.text
    }
}

/// The steps of a run, padded to `len`.
fn binary_run(steps: &[BinaryStep], len: usize) -> Vec<Option<&BinaryStep>> {
    (0..len).map(|step| steps.get(step)).collect()
}

/// Whether a path's runs fit the circuits.
pub(super) fn path_fits(path: &NotePath) -> bool {
    path.node.len() <= BLOCK_HEIGHT
        && path.upper.len() <= UPPER_LEVELS
        && path.upper.iter().all(|step| usize::from(step.slot) < ARITY)
        && path.chain.len() <= CHAIN_STEPS
}

fn push_list<T>(
    out: &mut String,
    items: impl IntoIterator<Item = T>,
    mut write: impl FnMut(&mut String, T),
) {
    out.push('[');
    for (index, item) in items.into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write(out, item);
    }
    out.push(']');
}

fn push_flag(out: &mut String, flag: bool) {
    out.push_str(if flag { "\"1\"" } else { "\"0\"" });
}

/// Appends a value as a quoted decimal of 77 digits, on a fixed schedule.
pub(super) fn push_value(out: &mut String, value: &Fr) {
    /// 16 decimal digits per word, the lowest first.
    const WORDS: usize = 5;
    let bytes = Zeroizing::new(value.to_le_bytes_canonical());
    let mut digits = Zeroizing::new([0_u64; WORDS]);
    for limb in bytes.as_chunks::<8>().0.iter().rev() {
        let limb = u64::from_le_bytes(*limb);
        for bit in (0..64).rev() {
            let mut carry = (limb >> bit) & 1;
            for word in digits.iter_mut() {
                // Doubling a digit above 4 carries into the next one once 3 is added.
                let above_four = word.wrapping_add(0x3333_3333_3333_3333) & 0x8888_8888_8888_8888;
                let doubled = *word + ((above_four >> 2) | (above_four >> 3));
                *word = (doubled << 1) | carry;
                carry = doubled >> 63;
            }
        }
    }
    let mut text = Zeroizing::new([0_u8; DIGITS]);
    for (position, digit) in text.iter_mut().rev().enumerate() {
        *digit = b'0' + ((digits[position / 16] >> (4 * (position % 16))) & 0xf) as u8;
    }
    out.push('"');
    out.push_str(core::str::from_utf8(&text[..]).expect("decimal digits are ASCII"));
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls12_381::field::fr_to_dec;
    use crate::poseidon_bls12_381::poseidon;

    #[test]
    fn values_are_77_digit_decimals() {
        let mut value = Fr::from(1_u8);
        let edges = [
            Fr::from(0_u8),
            Fr::from(9_u8),
            Fr::from(10_u8),
            Fr::from(u64::MAX),
            Fr::from(u128::MAX),
            -Fr::from(1_u8),
        ];
        let random = (0..2000).map(|_| {
            value = poseidon(&[value]);
            value
        });
        for value in edges.into_iter().chain(random) {
            let mut text = String::new();
            push_value(&mut text, &value);
            assert_eq!(text, format!("\"{:0>77}\"", fr_to_dec(&value)));
        }
    }
}
