//! The snarkjs zkey layout and its checks, shared by the whole-key, one-pass
//! and SPARROW readers, so that one fault gives one [`ZkeyError`].
//!
//! A zkey is a 12-byte file header (magic, version 1, section count) and the
//! sections 1 to 10, each once, each behind a 12-byte header (id, length),
//! with nothing after the last one.

use ark_ec::AffineRepr;
use ark_ec::short_weierstrass::{Affine, SWCurveConfig};
use ark_ff::{BigInteger, PrimeField};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use thiserror::Error;

use crate::curve::CircomCurve;
use crate::zkey::{deserialize_g1_for, deserialize_g2_for};

pub(crate) const FILE_HEADER_BYTES: usize = 12;
pub(crate) const SECTION_HEADER_BYTES: usize = 12;
pub(crate) const SECTIONS: u32 = 10;
/// One section-4 record: matrix, constraint, signal and a 32-byte value.
pub(crate) const COEFFICIENT_BYTES: usize = 44;
/// Above the Groth16 header of either curve, so that a header of the other
/// curve is read and named before its length is judged.
const MAX_GROTH_HEADER_BYTES: u64 = 4096;
const MAX_CONTRIBUTIONS_BYTES: u64 = 16 * 1024 * 1024;

/// Why a zkey was refused. `section` is the zkey's section id.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ZkeyError {
    #[error("not a snarkjs zkey")]
    Magic,
    #[error("a compact zkey where a raw snarkjs zkey is expected")]
    Compact,
    #[error("unsupported zkey version {0}")]
    Version(u32),
    #[error("zkey has {0} sections, expected 10")]
    SectionCount(u32),
    #[error("unknown zkey section {0}")]
    UnknownSection(u32),
    #[error("zkey section {0} appears more than once")]
    DuplicateSection(u32),
    #[error("zkey section {section} must follow section {requires} for this reader")]
    SectionOrder { section: u32, requires: u32 },
    /// The file ends before byte `end`; `section` is `None` for a header.
    #[error("zkey is truncated: {} needs {end} bytes, the file has {length}", part(.section))]
    Truncated {
        section: Option<u32>,
        end: u64,
        length: u64,
    },
    #[error("trailing bytes after the zkey's sections")]
    TrailingBytes,
    #[error("zkey section {section} has {actual} bytes, expected {expected}")]
    SectionSize {
        section: u32,
        expected: u64,
        actual: u64,
    },
    #[error("zkey is not a Groth16 proving key (protocol {0})")]
    Protocol(u32),
    #[error("zkey base field is not {expected}'s: it is {found}'s")]
    Curve {
        expected: &'static str,
        found: &'static str,
    },
    #[error("zkey scalar field does not match its curve")]
    ScalarField,
    #[error("invalid Groth16 dimensions")]
    Dimensions,
    #[error("zkey domain size does not match its constraints")]
    DomainSize,
    #[error("invalid coefficient record in zkey section 4")]
    Coefficient,
    #[error("noncanonical field element in zkey section {section}")]
    NonCanonical { section: u32 },
    #[error("invalid curve point in zkey section {section}")]
    InvalidPoint { section: u32 },
    /// A relation between the key's points that no setup produces fails.
    #[error("inconsistent proving key: {0}")]
    Inconsistent(&'static str),
    /// A resource limit of the reader.
    #[error("zkey exceeds the {0} limit")]
    Limit(&'static str),
    #[cfg(feature = "compact-zkey")]
    #[error(transparent)]
    CompactZkey(crate::compact_zkey::CompactZkeyError),
    #[error("cannot allocate the proving key")]
    Allocation,
    #[error("zkey I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

fn part(section: &Option<u32>) -> String {
    section.map_or_else(|| "a header".into(), |id| format!("section {id}"))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut value = [0; 4];
    value.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(value)
}

pub(crate) fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut value = [0; 8];
    value.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(value)
}

/// The section framing of one zkey, fed header by header. `length` is the
/// file's length where the reader knows it.
pub(crate) struct Walk {
    length: Option<u64>,
    position: u64,
    seen: [bool; SECTIONS as usize + 1],
    count: u32,
}

impl Walk {
    pub(crate) fn new(length: Option<u64>) -> Self {
        Self {
            length,
            position: 0,
            seen: [false; SECTIONS as usize + 1],
            count: 0,
        }
    }

    #[cfg(feature = "sparrow")]
    pub(crate) fn set_length(&mut self, length: u64) {
        self.length = Some(length);
    }

    /// Bytes of the headers and sections accepted so far.
    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.count == SECTIONS
    }

    /// Refuses a file that ends within its next `bytes` bytes of header.
    pub(crate) fn expect_header(&self, bytes: usize) -> Result<(), ZkeyError> {
        let end = self.position.saturating_add(bytes as u64);
        match self.length {
            Some(length) if end > length => Err(ZkeyError::Truncated {
                section: None,
                end,
                length,
            }),
            _ => Ok(()),
        }
    }

    pub(crate) fn file_header(&mut self, header: &[u8]) -> Result<(), ZkeyError> {
        if header.starts_with(b"CVYZK") {
            return Err(ZkeyError::Compact);
        }
        if header.len() != FILE_HEADER_BYTES || &header[..4] != b"zkey" {
            return Err(ZkeyError::Magic);
        }
        if u32_at(header, 4) != 1 {
            return Err(ZkeyError::Version(u32_at(header, 4)));
        }
        if u32_at(header, 8) != SECTIONS {
            return Err(ZkeyError::SectionCount(u32_at(header, 8)));
        }
        self.position = FILE_HEADER_BYTES as u64;
        Ok(())
    }

    /// Accept a section header and return the section's id and length.
    pub(crate) fn section(
        &mut self,
        header: &[u8; SECTION_HEADER_BYTES],
    ) -> Result<(u32, u64), ZkeyError> {
        let (id, size) = (u32_at(header, 0), u64_at(header, 4));
        if !(1..=SECTIONS).contains(&id) {
            return Err(ZkeyError::UnknownSection(id));
        }
        if self.seen[id as usize] {
            return Err(ZkeyError::DuplicateSection(id));
        }
        let end = self
            .position
            .saturating_add(SECTION_HEADER_BYTES as u64)
            .saturating_add(size);
        if let Some(length) = self.length
            && end > length
        {
            return Err(ZkeyError::Truncated {
                section: Some(id),
                end,
                length,
            });
        }
        if id == SECTIONS && size > MAX_CONTRIBUTIONS_BYTES {
            return Err(ZkeyError::Limit("contribution section"));
        }
        self.seen[id as usize] = true;
        self.count += 1;
        self.position = end;
        Ok((id, size))
    }

    /// Every section has been accepted and the file ends with the last one.
    pub(crate) fn finish(&self) -> Result<(), ZkeyError> {
        if !self.is_complete() {
            self.expect_header(SECTION_HEADER_BYTES)?;
        }
        match self.length {
            Some(length) if length != self.position => Err(ZkeyError::TrailingBytes),
            _ => Ok(()),
        }
    }
}

/// Section 1: the protocol id, 1 for Groth16.
pub(crate) fn check_protocol(bytes: &[u8]) -> Result<(), ZkeyError> {
    if bytes.len() != 4 {
        return Err(ZkeyError::SectionSize {
            section: 1,
            expected: 4,
            actual: bytes.len() as u64,
        });
    }
    match u32_at(bytes, 0) {
        1 => Ok(()),
        other => Err(ZkeyError::Protocol(other)),
    }
}

/// The Groth16 header section's size: `n8q`, `q`, `n8r`, `r`, three
/// dimensions and the six anchor points.
pub(crate) fn groth_header_bytes<E: CircomCurve>() -> usize {
    4 + E::FQ_BYTES + 4 + 32 + 12 + 3 * E::G1_BYTES + 3 * E::G2_BYTES
}

/// Refuses a Groth16 header too large to be read for either curve.
pub(crate) fn check_groth_header_length<E: CircomCurve>(length: u64) -> Result<(), ZkeyError> {
    if length > MAX_GROTH_HEADER_BYTES {
        return Err(ZkeyError::SectionSize {
            section: 2,
            expected: groth_header_bytes::<E>() as u64,
            actual: length,
        });
    }
    Ok(())
}

/// Section 2, with its anchor points checked.
pub(crate) struct GrothHeader<E: CircomCurve> {
    pub(crate) n_vars: usize,
    pub(crate) n_public: usize,
    pub(crate) domain_size: usize,
    pub(crate) alpha_g1: Affine<E::G1Config>,
    pub(crate) beta_g1: Affine<E::G1Config>,
    pub(crate) beta_g2: Affine<E::G2Config>,
    pub(crate) gamma_g2: Affine<E::G2Config>,
    pub(crate) delta_g1: Affine<E::G1Config>,
    pub(crate) delta_g2: Affine<E::G2Config>,
}

impl<E: CircomCurve> Clone for GrothHeader<E> {
    fn clone(&self) -> Self {
        Self { ..*self }
    }
}

/// A point of the prime-order subgroup, the identity included.
pub(crate) fn valid_point<P: SWCurveConfig>(point: &Affine<P>) -> bool {
    point.is_zero() || (point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve())
}

impl<E: CircomCurve> GrothHeader<E> {
    /// Parse the header, which must name `E`'s base field `q` (`n8q` bytes)
    /// and scalar field `r` (32 bytes).
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, ZkeyError> {
        let q = E::FQ_BYTES;
        let size = |actual: usize| ZkeyError::SectionSize {
            section: 2,
            expected: groth_header_bytes::<E>() as u64,
            actual: actual as u64,
        };
        if bytes.len() < 4 {
            return Err(size(bytes.len()));
        }
        let n8q = u32_at(bytes, 0) as usize;
        if n8q != q || bytes.get(4..4 + q) != Some(&E::BaseField::MODULUS.to_bytes_le()[..]) {
            return Err(ZkeyError::Curve {
                expected: E::CURVE_NAME,
                found: match n8q {
                    32 if q != 32 => "BN254",
                    48 if q != 48 => "BLS12-381",
                    _ => "another curve",
                },
            });
        }
        if bytes.len() != groth_header_bytes::<E>() {
            return Err(size(bytes.len()));
        }
        if u32_at(bytes, 4 + q) != 32
            || bytes[8 + q..40 + q] != E::ScalarField::MODULUS.to_bytes_le()[..]
        {
            return Err(ZkeyError::ScalarField);
        }
        let n_vars = u32_at(bytes, 40 + q) as usize;
        let n_public = u32_at(bytes, 44 + q) as usize;
        let domain_size = u32_at(bytes, 48 + q) as usize;
        if n_vars <= n_public || domain_size == 0 || !domain_size.is_power_of_two() {
            return Err(ZkeyError::Dimensions);
        }

        let mut points = &bytes[52 + q..];
        let noncanonical = |_| ZkeyError::NonCanonical { section: 2 };
        let alpha_g1 = deserialize_g1_for::<E, _>(&mut points).map_err(noncanonical)?;
        let beta_g1 = deserialize_g1_for::<E, _>(&mut points).map_err(noncanonical)?;
        let beta_g2 = deserialize_g2_for::<E, _>(&mut points).map_err(noncanonical)?;
        let gamma_g2 = deserialize_g2_for::<E, _>(&mut points).map_err(noncanonical)?;
        let delta_g1 = deserialize_g1_for::<E, _>(&mut points).map_err(noncanonical)?;
        let delta_g2 = deserialize_g2_for::<E, _>(&mut points).map_err(noncanonical)?;
        fn anchor<P: SWCurveConfig>(point: &Affine<P>) -> bool {
            !point.is_zero() && valid_point(point)
        }
        if !(anchor(&alpha_g1)
            && anchor(&beta_g1)
            && anchor(&beta_g2)
            && anchor(&gamma_g2)
            && anchor(&delta_g1)
            && anchor(&delta_g2))
        {
            return Err(ZkeyError::InvalidPoint { section: 2 });
        }
        Ok(Self {
            n_vars,
            n_public,
            domain_size,
            alpha_g1,
            beta_g1,
            beta_g2,
            gamma_g2,
            delta_g1,
            delta_g2,
        })
    }

    /// Refuses dimensions that a file of `length` bytes cannot hold, before
    /// anything is allocated from them.
    pub(crate) fn check_fits(&self, length: u64) -> Result<(), ZkeyError> {
        let fits = |count: usize, width: usize| {
            (count as u64)
                .checked_mul(width as u64)
                .is_some_and(|bytes| bytes <= length)
        };
        if fits(self.n_vars, E::G1_BYTES)
            && fits(self.n_vars, E::G2_BYTES)
            && fits(self.domain_size, E::G1_BYTES)
        {
            Ok(())
        } else {
            Err(ZkeyError::Dimensions)
        }
    }

    /// Checks the length of a section whose size the header fixes, or the
    /// record framing of the coefficient section.
    pub(crate) fn check_section(&self, section: u32, actual: u64) -> Result<(), ZkeyError> {
        let points = |count: usize, width: usize| (count as u64).saturating_mul(width as u64);
        let expected = match section {
            3 => points(self.n_public + 1, E::G1_BYTES),
            4 => {
                let records = actual.saturating_sub(4) / COEFFICIENT_BYTES as u64;
                4 + records * COEFFICIENT_BYTES as u64
            }
            5 | 6 => points(self.n_vars, E::G1_BYTES),
            7 => points(self.n_vars, E::G2_BYTES),
            8 => points(self.n_vars - self.n_public - 1, E::G1_BYTES),
            9 => points(self.domain_size, E::G1_BYTES),
            _ => return Ok(()),
        };
        if actual != expected {
            return Err(ZkeyError::SectionSize {
                section,
                expected,
                actual,
            });
        }
        Ok(())
    }

    /// Refuses a domain that is not the one the constraints need.
    ///
    /// The prover sizes the witness map from the constraint count, not from the
    /// header, and its H-query MSM pairs bases with scalars only up to the
    /// shorter of the two.
    pub(crate) fn check_domain(&self, num_constraints: usize) -> Result<(), ZkeyError> {
        let used = num_constraints
            .checked_add(self.n_public + 1)
            .ok_or(ZkeyError::DomainSize)?;
        let expected =
            GeneralEvaluationDomain::<E::ScalarField>::new(used).map(|domain| domain.size());
        if expected != Some(self.domain_size) {
            return Err(ZkeyError::DomainSize);
        }
        Ok(())
    }

    /// The constraint count that the largest constraint index of section 4
    /// implies: the public-input rows snarkjs appends are not constraints.
    pub(crate) fn num_constraints(&self, max_index: Option<u32>) -> Result<usize, ZkeyError> {
        let max_index = max_index.ok_or(ZkeyError::Coefficient)?;
        let count = max_index
            .checked_sub(self.n_public as u32)
            .ok_or(ZkeyError::DomainSize)? as usize;
        self.check_domain(count)?;
        Ok(count)
    }
}
