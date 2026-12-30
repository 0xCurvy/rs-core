//! Strict snarkjs `.wtns` reader.
//!
//! The prover accepts untrusted artifact bytes at its WASM boundary, so malformed
//! headers, section lengths, non-canonical field elements, and truncated data are
//! rejected instead of being reduced into the field or triggering a panic.

use std::io::{Cursor, Read, Seek, SeekFrom};

#[cfg(feature = "bn254")]
use ark_bn254::Fr;
use ark_ff::{BigInt, PrimeField};
use byteorder::{LittleEndian, ReadBytesExt};
use thiserror::Error;

const WTNS_VERSION: u32 = 2;
/// Bytes per scalar: BN254 and BLS12-381 scalars both fit in 32.
const FIELD_BYTES: usize = 32;

#[derive(Debug, Error)]
pub enum WtnsError {
    #[error("failed to read witness data: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid witness magic")]
    InvalidMagic,
    #[error("unsupported witness version {0}")]
    UnsupportedVersion(u32),
    #[error("witness header section is missing or invalid")]
    InvalidHeader,
    #[error("witness data section is missing")]
    MissingData,
    #[error("witness section {0} appears more than once")]
    DuplicateSection(u32),
    #[error("witness section exceeds the artifact length")]
    SectionOutOfBounds,
    #[error("witness field modulus does not match the proving curve's scalar field")]
    WrongField,
    #[error("witness element {0} is not a canonical scalar")]
    NonCanonicalField(usize),
}

#[cfg(feature = "bn254")]
/// Decode a complete snarkjs BN254 witness assignment, including the leading
/// constant signal at index zero.
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_prover::bls12_381::read_wtns`"
)]
pub fn read_wtns(bytes: &[u8]) -> Result<Vec<Fr>, WtnsError> {
    read_wtns_for::<Fr>(bytes)
}

/// `read_wtns` for a witness over the scalar field `F`, whose modulus the
/// header must name.
pub fn read_wtns_for<F: PrimeField<BigInt = BigInt<4>>>(bytes: &[u8]) -> Result<Vec<F>, WtnsError> {
    let mut reader = Cursor::new(bytes);
    let mut magic = [0_u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != b"wtns" {
        return Err(WtnsError::InvalidMagic);
    }

    let version = reader.read_u32::<LittleEndian>()?;
    if version != WTNS_VERSION {
        return Err(WtnsError::UnsupportedVersion(version));
    }
    let section_count = reader.read_u32::<LittleEndian>()?;

    let mut field_bytes = None;
    let mut witness_count = None;
    let mut data_section = None;

    for _ in 0..section_count {
        let section_id = reader.read_u32::<LittleEndian>()?;
        let section_size = reader.read_u64::<LittleEndian>()?;
        let section_start = reader.stream_position()?;
        let section_end = section_start
            .checked_add(section_size)
            .filter(|end| *end <= bytes.len() as u64)
            .ok_or(WtnsError::SectionOutOfBounds)?;

        match section_id {
            1 => {
                if field_bytes.is_some() {
                    return Err(WtnsError::DuplicateSection(section_id));
                }
                let n8 = reader.read_u32::<LittleEndian>()? as usize;
                if n8 != FIELD_BYTES {
                    return Err(WtnsError::WrongField);
                }
                let expected_header_size = 8_u64
                    .checked_add(n8 as u64)
                    .ok_or(WtnsError::InvalidHeader)?;
                if section_size != expected_header_size {
                    return Err(WtnsError::InvalidHeader);
                }
                let modulus = read_big_integer(&mut reader)?;
                if modulus != F::MODULUS {
                    return Err(WtnsError::WrongField);
                }
                let count = reader.read_u32::<LittleEndian>()? as usize;
                if count == 0 {
                    return Err(WtnsError::InvalidHeader);
                }
                field_bytes = Some(n8);
                witness_count = Some(count);
            }
            2 => {
                if data_section.is_some() {
                    return Err(WtnsError::DuplicateSection(section_id));
                }
                data_section = Some((section_start, section_size));
            }
            _ => {}
        }
        reader.seek(SeekFrom::Start(section_end))?;
    }

    let n8 = field_bytes.ok_or(WtnsError::InvalidHeader)?;
    let count = witness_count.ok_or(WtnsError::InvalidHeader)?;
    let (data_start, data_size) = data_section.ok_or(WtnsError::MissingData)?;
    let expected_size = count.checked_mul(n8).ok_or(WtnsError::SectionOutOfBounds)? as u64;
    if data_size != expected_size {
        return Err(WtnsError::SectionOutOfBounds);
    }

    reader.seek(SeekFrom::Start(data_start))?;
    let mut assignment = zeroize::Zeroizing::new(Vec::with_capacity(count));
    for index in 0..count {
        let value = read_big_integer(&mut reader)?;
        assignment.push(F::from_bigint(value).ok_or(WtnsError::NonCanonicalField(index))?);
    }
    Ok(std::mem::take(&mut *assignment))
}

fn read_big_integer<R: Read>(reader: &mut R) -> Result<BigInt<4>, std::io::Error> {
    Ok(BigInt::new([
        reader.read_u64::<LittleEndian>()?,
        reader.read_u64::<LittleEndian>()?,
        reader.read_u64::<LittleEndian>()?,
        reader.read_u64::<LittleEndian>()?,
    ]))
}

#[cfg(test)]
mod tests {
    use ark_ff::{BigInteger, PrimeField};

    use super::{WtnsError, read_wtns_for};
    use crate::test_curves::TestCurve;

    fn rejects_non_witness_data<E: TestCurve>() {
        assert!(matches!(
            read_wtns_for::<E::ScalarField>(b"not a witness"),
            Err(WtnsError::InvalidMagic)
        ));
    }

    fn rejects_non_canonical_field_elements<E: TestCurve>() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"wtns");
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&40_u64.to_le_bytes());
        bytes.extend_from_slice(&32_u32.to_le_bytes());
        bytes.extend_from_slice(&E::ScalarField::MODULUS.to_bytes_le());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&32_u64.to_le_bytes());
        bytes.extend_from_slice(&E::ScalarField::MODULUS.to_bytes_le());

        assert!(matches!(
            read_wtns_for::<E::ScalarField>(&bytes),
            Err(WtnsError::NonCanonicalField(0))
        ));
    }

    for_each_curve!(
        rejects_non_witness_data,
        rejects_non_canonical_field_elements,
    );
}
