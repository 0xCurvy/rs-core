//! Minimal snarkjs `.wtns` reader, for parity checking only.
//!
//! An exported artifact is only trustworthy if it evaluates to the same
//! assignment the circuit's own toolchain produces. `signet validate` reads that
//! reference witness here and compares field by field - a checksum would hide a
//! single wrong signal, which is exactly the failure this is meant to catch.

#[cfg(feature = "bn254")]
use ark_bn254::Fr;
#[cfg(feature = "bn254")]
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;

use crate::{Field, SignetError};

#[cfg(feature = "bn254")]
/// Read the full BN254 assignment out of a snarkjs witness file.
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_signet::wtns::read_reference`"
)]
#[allow(deprecated)]
pub fn read(bytes: &[u8]) -> Result<Vec<Fr>, SignetError> {
    let reference = read_reference(bytes)?;
    if reference.field != Field::Bn254 {
        return Err(SignetError::InvalidWtns("not a BN254 witness"));
    }
    Ok(reference
        .assignment
        .iter()
        .map(|value| Fr::from_le_bytes_mod_order(&value.to_bytes_le()))
        .collect())
}

/// A reference witness: the field its header names and its assignment as
/// canonical integers.
pub struct ReferenceWitness {
    pub field: Field,
    pub assignment: Vec<BigUint>,
}

/// The header section: the field width, the modulus and the value count.
const HEADER_BYTES: usize = 40;

/// Read a snarkjs witness over either supported field. The header and data
/// sections occur once each, the sections fill the file, and every value is
/// below the field's modulus.
#[allow(deprecated)]
pub fn read_reference(bytes: &[u8]) -> Result<ReferenceWitness, SignetError> {
    let mut reader = Reader::new(bytes);
    if reader.array::<4>()? != *b"wtns" {
        return Err(SignetError::InvalidWtns("not a wtns file"));
    }
    if reader.u32()? != 2 {
        return Err(SignetError::InvalidWtns("unsupported wtns version"));
    }

    let sections = reader.u32()?;
    let mut header = None;
    let mut data = None;
    for _ in 0..sections {
        let id = reader.u32()?;
        let size = usize::try_from(reader.u64()?)
            .map_err(|_| SignetError::InvalidWtns("section size out of range"))?;
        let start = reader.position;
        let end = start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or(SignetError::InvalidWtns("section overruns the file"))?;
        match id {
            1 => {
                if header.is_some() {
                    return Err(SignetError::InvalidWtns("duplicate header section"));
                }
                if reader.u32()? != 32 {
                    return Err(SignetError::InvalidWtns("unexpected field width"));
                }
                if size != HEADER_BYTES {
                    return Err(SignetError::InvalidWtns("unexpected header size"));
                }
                let prime = reader.array::<32>()?;
                let field = [1, 2]
                    .into_iter()
                    .filter_map(Field::from_tag)
                    .find(|field| field.modulus_le() == prime)
                    .ok_or(SignetError::InvalidWtns("unsupported witness field"))?;
                header = Some((field, reader.u32()? as usize));
            }
            2 if data.replace((start, size)).is_some() => {
                return Err(SignetError::InvalidWtns("duplicate data section"));
            }
            _ => {}
        }
        reader.position = end;
    }
    if reader.position != bytes.len() {
        return Err(SignetError::InvalidWtns("trailing bytes"));
    }

    let (field, declared) = header.ok_or(SignetError::InvalidWtns("missing header section"))?;
    let (start, size) = data.ok_or(SignetError::InvalidWtns("missing data section"))?;
    if declared.checked_mul(32) != Some(size) {
        return Err(SignetError::InvalidWtns(
            "data size disagrees with the header",
        ));
    }

    let modulus = BigUint::from_bytes_le(&field.modulus_le());
    let mut assignment = Vec::new();
    assignment
        .try_reserve_exact(declared)
        .map_err(|_| SignetError::InvalidWtns("witness too large"))?;
    for encoded in bytes[start..start + size].as_chunks::<32>().0 {
        let value = BigUint::from_bytes_le(encoded);
        if value >= modulus {
            return Err(SignetError::InvalidWtns("a witness value is not canonical"));
        }
        assignment.push(value);
    }
    Ok(ReferenceWitness { field, assignment })
}

/// Where two assignments first disagree, if they do.
pub fn first_difference<T: PartialEq>(left: &[T], right: &[T]) -> Option<usize> {
    if left.len() != right.len() {
        return Some(left.len().min(right.len()));
    }
    left.iter().zip(right).position(|(a, b)| a != b)
}

#[cfg(feature = "bn254")]
/// Render one field element the way snarkjs prints it, for a mismatch report.
#[deprecated(note = "BN254 is removed in a future release")]
pub fn decimal(value: Fr) -> String {
    BigUint::from_bytes_le(&value.into_bigint().to_bytes_le()).to_str_radix(10)
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], SignetError> {
        let end = self
            .position
            .checked_add(N)
            .ok_or(SignetError::InvalidWtns("offset overflow"))?;
        let value: [u8; N] = self
            .bytes
            .get(self.position..end)
            .ok_or(SignetError::InvalidWtns("truncated file"))?
            .try_into()
            .map_err(|_| SignetError::InvalidWtns("truncated file"))?;
        self.position = end;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, SignetError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, SignetError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A witness of the values `1, 2` with the given sections appended.
    fn witness(sections: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut bytes = b"wtns".to_vec();
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&(sections.len() as u32).to_le_bytes());
        for (id, body) in sections {
            bytes.extend_from_slice(&id.to_le_bytes());
            bytes.extend_from_slice(&(body.len() as u64).to_le_bytes());
            bytes.extend_from_slice(body);
        }
        bytes
    }

    fn header(count: u32) -> (u32, Vec<u8>) {
        let mut body = 32_u32.to_le_bytes().to_vec();
        body.extend_from_slice(&Field::Bls12_381.modulus_le());
        body.extend_from_slice(&count.to_le_bytes());
        (1, body)
    }

    fn data(values: &[u8]) -> (u32, Vec<u8>) {
        let body = values
            .iter()
            .flat_map(|&value| {
                let mut element = [0; 32];
                element[0] = value;
                element
            })
            .collect();
        (2, body)
    }

    fn refusal(bytes: &[u8]) -> &'static str {
        match read_reference(bytes) {
            Err(SignetError::InvalidWtns(reason)) => reason,
            _ => panic!("the witness was accepted"),
        }
    }

    #[test]
    fn a_witness_with_ambiguous_or_missing_bytes_is_refused() {
        let whole = witness(&[header(2), data(&[1, 2])]);
        assert_eq!(read_reference(&whole).unwrap().assignment.len(), 2);

        assert_eq!(
            refusal(&witness(&[header(2), data(&[1, 2]), data(&[1, 3])])),
            "duplicate data section"
        );
        assert_eq!(
            refusal(&witness(&[header(2), header(2), data(&[1, 2])])),
            "duplicate header section"
        );
        let mut long_header = header(2);
        long_header.1.push(0);
        assert_eq!(
            refusal(&witness(&[long_header, data(&[1, 2])])),
            "unexpected header size"
        );
        let cut = witness(&[header(2), data(&[1, 2]), (3, vec![0; 4])]);
        assert_eq!(refusal(&cut[..cut.len() - 1]), "section overruns the file");
        let mut trailing = whole.clone();
        trailing.push(0);
        assert_eq!(refusal(&trailing), "trailing bytes");
        assert_eq!(
            refusal(&witness(&[header(u32::MAX), data(&[1, 2])])),
            "data size disagrees with the header"
        );
    }
}
