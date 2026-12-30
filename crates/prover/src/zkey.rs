// Migrated from ark-circom 0.6.0 (https://github.com/arkworks-rs/circom-compat),
// licensed MIT OR Apache-2.0. Local changes: the wasmer-based witness calculator
// is removed, point deserialization is unchecked with a verifying-key anchor
// spot-check (see `read_zkey`), and the bulk point sections convert in parallel
// under the `parallel` feature.
//! ZKey Parsing
//!
//! Each ZKey file is broken into sections:
//!  Header(1)
//!       Prover Type 1 Groth
//!  HeaderGroth(2)
//!       n8q
//!       q
//!       n8r
//!       r
//!       NVars
//!       NPub
//!       DomainSize  (multiple of 2
//!       alpha1
//!       beta1
//!       delta1
//!       beta2
//!       gamma2
//!       delta2
//!  IC(3)
//!  Coefs(4)
//!  PointsA(5)
//!  PointsB1(6)
//!  PointsB2(7)
//!  PointsC(8)
//!  PointsH(9)
//!  Contributions(10)
use ark_ec::short_weierstrass::Affine;
use ark_ff::{BigInt, PrimeField, Zero};
#[cfg(not(feature = "compact-matrix"))]
use ark_relations::utils::matrix::Matrix;
use ark_serialize::{CanonicalDeserialize, SerializationError};
use byteorder::{LittleEndian, ReadBytesExt};
#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
use sha2::{Digest, Sha256};

use std::io::{Read, Seek, SeekFrom};

use crate::curve::CircomCurve;
use crate::phase_timing::phase;
#[cfg(feature = "compact-matrix")]
use crate::qap::CompactMatrix;
pub use crate::zkey_format::ZkeyError;
use crate::zkey_format::{
    COEFFICIENT_BYTES, FILE_HEADER_BYTES, GrothHeader, SECTION_HEADER_BYTES, SECTIONS, Walk,
    check_groth_header_length, check_protocol, valid_point,
};
#[cfg(feature = "bn254")]
use ark_bn254::{Bn254, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::{ProvingKey, VerifyingKey};
#[cfg(feature = "parallel")]
use rayon::prelude::*;

type IoResult<T> = Result<T, SerializationError>;

/// The Circom matrices and metadata parsed from a snarkjs zkey.
///
/// Arkworks 0.6 accepts the three matrices directly during proof generation;
/// this container retains the metadata needed for assignment validation.
pub struct ZkeyMatrices<F> {
    pub(crate) num_instance_variables: usize,
    pub(crate) num_constraints: usize,
    #[cfg(not(feature = "compact-matrix"))]
    pub(crate) matrices: [Matrix<F>; 3],
    #[cfg(feature = "compact-matrix")]
    pub(crate) matrices: [CompactMatrix<F>; 2],
}

#[cfg(feature = "bench")]
impl<F: PrimeField> ZkeyMatrices<F> {
    pub(crate) fn storage_bytes(&self) -> usize {
        #[cfg(feature = "compact-matrix")]
        {
            self.matrices.iter().map(CompactMatrix::storage_bytes).sum()
        }
        #[cfg(not(feature = "compact-matrix"))]
        {
            self.matrices
                .iter()
                .map(|matrix| {
                    matrix.capacity() * size_of::<Vec<(F, usize)>>()
                        + matrix
                            .iter()
                            .map(|row| row.capacity() * size_of::<(F, usize)>())
                            .sum::<usize>()
                })
                .sum()
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Section {
    id: u32,
    position: u64,
    size: u64,
}

#[cfg(feature = "bn254")]
/// Reads a SnarkJS BN254 ZKey file into an Arkworks ProvingKey.
///
/// This performs **no authentication**. Points are constructed unchecked, so
/// the artifact must already be trusted: either digest-pinned by
/// [`crate::Prover::from_zkey_bytes`] / [`crate::Prover::from_zkey_reader`],
/// or handed to [`validate_proving_key`] before its key material is used.
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_prover::bls12_381::read_zkey`"
)]
pub fn read_zkey<R: Read + Seek>(
    reader: &mut R,
) -> Result<(ProvingKey<Bn254>, ZkeyMatrices<Fr>), ZkeyError> {
    read_zkey_for::<Bn254, R>(reader)
}

/// [`read_zkey`] for any [`CircomCurve`]. The Groth header must name `E`'s
/// base and scalar fields.
pub(crate) fn read_zkey_for<E: CircomCurve, R: Read + Seek>(
    reader: &mut R,
) -> Result<(ProvingKey<E>, ZkeyMatrices<E::ScalarField>), ZkeyError> {
    let mut binfile = BinFile::new(reader)?;
    let header = binfile.header::<E>()?;
    let ic = phase!("load.zkey.points", binfile.ic(&header))?;
    let proving_key = phase!("load.zkey.points", binfile.proving_key(&header, ic))?;
    let matrices = phase!("load.zkey.matrices", binfile.matrices(&header))?;
    phase!("load.zkey.spot_check", spot_check(&proving_key))?;
    Ok((proving_key, matrices))
}

/// Check that a proving key's CRS is internally consistent.
///
/// [`validate_proving_key`] answers "is every point a real curve point"; it
/// does not answer "do these points belong to one coherent setup". A key can be
/// built entirely from valid points and still be malformed, and a malformed key
/// is not just a liveness problem: the subversion-ZK literature (Bellare,
/// Fuchsbauer and Scafuro; Abdolmaleki, Baghery, Lipmaa and Zajac) shows a
/// crafted CRS can keep proofs verifying while leaking witness data through
/// them. The defence is to verify the CRS before trusting it, which is what
/// this does.
///
/// Three relations are checked, all without the trapdoor:
///
/// - `beta` agrees across G1 and G2;
/// - `delta` agrees across G1 and G2, which the prover's `r`/`s` blinding
///   relies on;
/// - the G1 and G2 `B` queries encode the same values, batched under fresh
///   random scalars so one multi-pairing covers every entry.
///
/// # What this does not prove
///
/// It cannot see the circuit or the ceremony, so it does not prove the key
/// encodes the intended constraints, nor that it descends from a particular
/// powers-of-tau transcript. These are necessary conditions, not sufficient
/// ones. Full assurance still comes from verifying the artifact against its
/// r1cs and a public ptau (`snarkjs zkey verify`) before its digest is pinned.
/// Run this as a second, cheap gate at that same moment - not per load.
pub fn validate_crs_consistency<E: CircomCurve>(pk: &ProvingKey<E>) -> Result<(), ZkeyError> {
    use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
    use ark_std::UniformRand;

    if pk.b_g1_query.len() != pk.b_g2_query.len() {
        return Err(ZkeyError::Inconsistent("the B queries differ in length"));
    }

    let g1 = Affine::<E::G1Config>::generator();
    let g2 = Affine::<E::G2Config>::generator();
    // A G1/G2 pair encodes the same scalar exactly when e(x, g2) == e(g1, y),
    // which as a single multi-pairing is e(x, g2) * e(-g1, y) == 1.
    let agrees = |x: Affine<E::G1Config>, y: Affine<E::G2Config>| {
        E::multi_pairing([x, -g1], [g2, y]).is_zero()
    };

    if !agrees(pk.beta_g1, pk.vk.beta_g2) {
        return Err(ZkeyError::Inconsistent("beta differs between G1 and G2"));
    }
    if !agrees(pk.delta_g1, pk.vk.delta_g2) {
        return Err(ZkeyError::Inconsistent("delta differs between G1 and G2"));
    }

    // Fresh randomness, so a key author cannot shape the batch that will check
    // them. One inconsistent entry survives the combination with overwhelming
    // probability.
    let mut rng = ark_std::rand::rngs::OsRng;
    let scalars = (0..pk.b_g1_query.len())
        .map(|_| E::ScalarField::rand(&mut rng).into_bigint())
        .collect::<Vec<_>>();
    let combined_g1 = E::G1::msm_bigint(&pk.b_g1_query, &scalars).into_affine();
    let combined_g2 = E::G2::msm_bigint(&pk.b_g2_query, &scalars).into_affine();
    if !agrees(combined_g1, combined_g2) {
        return Err(ZkeyError::Inconsistent(
            "the B query differs between G1 and G2",
        ));
    }

    Ok(())
}

/// Validate every curve point in a parsed proving key.
///
/// Normal proving loads deliberately check only anchors and query endpoints after
/// authenticating a pinned artifact. Release tooling should call this once before
/// publishing that pin so the complete static key, including every G2 subgroup,
/// has been validated without charging every client for the work.
pub fn validate_proving_key<E: CircomCurve>(pk: &ProvingKey<E>) -> Result<(), ZkeyError> {
    check_anchors(pk)?;
    check_queries(pk, |points| points, |points| points)
}

fn check_anchors<E: CircomCurve>(pk: &ProvingKey<E>) -> Result<(), ZkeyError> {
    use ark_ec::AffineRepr;
    use ark_ec::short_weierstrass::SWCurveConfig;
    fn anchor<P: SWCurveConfig>(point: &Affine<P>) -> bool {
        !point.is_zero() && valid_point(point)
    }
    if anchor(&pk.vk.alpha_g1)
        && anchor(&pk.beta_g1)
        && anchor(&pk.delta_g1)
        && anchor(&pk.vk.beta_g2)
        && anchor(&pk.vk.gamma_g2)
        && anchor(&pk.vk.delta_g2)
    {
        Ok(())
    } else {
        Err(ZkeyError::InvalidPoint { section: 2 })
    }
}

/// Check the points that `g1` and `g2` pick from each query, and the whole
/// verification-key IC.
fn check_queries<E: CircomCurve>(
    pk: &ProvingKey<E>,
    g1: impl for<'a> Fn(&'a [Affine<E::G1Config>]) -> &'a [Affine<E::G1Config>],
    g2: impl for<'a> Fn(&'a [Affine<E::G2Config>]) -> &'a [Affine<E::G2Config>],
) -> Result<(), ZkeyError> {
    let invalid = |section| ZkeyError::InvalidPoint { section };
    if !pk.vk.gamma_abc_g1.iter().all(valid_point) {
        return Err(invalid(3));
    }
    for (section, query) in [
        (5, &pk.a_query),
        (6, &pk.b_g1_query),
        (8, &pk.l_query),
        (9, &pk.h_query),
    ] {
        if !g1(query).iter().all(valid_point) {
            return Err(invalid(section));
        }
    }
    if !g2(&pk.b_g2_query).iter().all(valid_point) {
        return Err(invalid(7));
    }
    Ok(())
}

/// The first and the last point of a query.
fn ends<T>(points: &[T]) -> [&[T]; 2] {
    let edge = points.len().min(1);
    [&points[..edge], &points[points.len() - edge..]]
}

// Cheap sanity net for the unchecked bulk deserialization: validate the vk
// anchor points, the IC and the first and last element of every query vector.
// Catches endianness/offset misparses and gross corruption at ~a dozen curve
// checks; full artifact integrity is the caller's job (content-hash the .zkey
// once).
pub(crate) fn spot_check<E: CircomCurve>(pk: &ProvingKey<E>) -> Result<(), ZkeyError> {
    check_anchors(pk)?;
    for end in 0..2 {
        check_queries(pk, |points| ends(points)[end], |points| ends(points)[end])?;
    }
    Ok(())
}

/// The sections of a seekable zkey, in file order, with their framing and
/// sizes checked.
struct BinFile<'a, R> {
    sections: Vec<Section>,
    length: u64,
    reader: &'a mut R,
}

impl<'a, R: Read + Seek> BinFile<'a, R> {
    fn new(reader: &'a mut R) -> Result<Self, ZkeyError> {
        let length = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;
        let mut walk = Walk::new(Some(length));
        let mut magic = [0_u8; FILE_HEADER_BYTES];
        let available = length.min(FILE_HEADER_BYTES as u64) as usize;
        reader.read_exact(&mut magic[..available])?;
        if available < FILE_HEADER_BYTES && magic.starts_with(b"zkey") {
            walk.expect_header(FILE_HEADER_BYTES)?;
        }
        walk.file_header(&magic[..available])?;

        let mut sections = Vec::with_capacity(SECTIONS as usize);
        for _ in 0..SECTIONS {
            walk.expect_header(SECTION_HEADER_BYTES)?;
            let mut header = [0_u8; SECTION_HEADER_BYTES];
            reader.read_exact(&mut header)?;
            let position = walk.position() + SECTION_HEADER_BYTES as u64;
            let (id, size) = walk.section(&header)?;
            sections.push(Section { id, position, size });
            reader.seek(SeekFrom::Start(walk.position()))?;
        }
        walk.finish()?;

        Ok(Self {
            sections,
            length,
            reader,
        })
    }

    fn section(&self, id: u32) -> Section {
        // `new` accepted ten sections with distinct ids from 1 to 10.
        *self
            .sections
            .iter()
            .find(|section| section.id == id)
            .expect("every zkey section is present")
    }

    fn bytes(&mut self, section: Section) -> Result<Vec<u8>, ZkeyError> {
        let mut bytes = vec![0; section.size as usize];
        self.reader.seek(SeekFrom::Start(section.position))?;
        self.reader.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    /// The protocol and Groth16 header sections, and every section size the
    /// header fixes.
    fn header<E: CircomCurve>(&mut self) -> Result<GrothHeader<E>, ZkeyError> {
        let protocol = self.section(1);
        if protocol.size != 4 {
            return Err(ZkeyError::SectionSize {
                section: 1,
                expected: 4,
                actual: protocol.size,
            });
        }
        check_protocol(&self.bytes(protocol)?)?;
        let groth = self.section(2);
        check_groth_header_length::<E>(groth.size)?;
        let header = GrothHeader::<E>::parse(&self.bytes(groth)?)?;
        header.check_fits(self.length)?;
        for section in &self.sections {
            header.check_section(section.id, section.size)?;
        }
        Ok(header)
    }

    fn ic<E: CircomCurve>(
        &mut self,
        header: &GrothHeader<E>,
    ) -> Result<Vec<Affine<E::G1Config>>, ZkeyError> {
        self.g1_section::<E>(header.n_public + 1, 3)
    }

    fn proving_key<E: CircomCurve>(
        &mut self,
        header: &GrothHeader<E>,
        ic: Vec<Affine<E::G1Config>>,
    ) -> Result<ProvingKey<E>, ZkeyError> {
        let l_query_size = header.n_vars - header.n_public - 1;
        let a_query = self.g1_section::<E>(header.n_vars, 5)?;
        let b_g1_query = self.g1_section::<E>(header.n_vars, 6)?;
        let b_g2_query = self.g2_section::<E>(header.n_vars, 7)?;
        let l_query = self.g1_section::<E>(l_query_size, 8)?;
        let h_query = self.g1_section::<E>(header.domain_size, 9)?;

        Ok(proving_key(
            header, ic, a_query, b_g1_query, b_g2_query, l_query, h_query,
        ))
    }

    /// The constraint matrices and metadata of the zkey.
    fn matrices<E: CircomCurve>(
        &mut self,
        header: &GrothHeader<E>,
    ) -> Result<ZkeyMatrices<E::ScalarField>, ZkeyError> {
        let section = self.section(4);
        #[cfg(not(feature = "compact-matrix"))]
        {
            self.reader.seek(SeekFrom::Start(section.position))?;
            parse_matrices(self.reader, header, section.size)
        }
        #[cfg(feature = "compact-matrix")]
        parse_compact_matrices(self.reader, &section, header)
    }

    fn g1_section<E: CircomCurve>(
        &mut self,
        num: usize,
        section_id: u32,
    ) -> Result<Vec<Affine<E::G1Config>>, ZkeyError> {
        let section = self.section(section_id);
        self.reader.seek(SeekFrom::Start(section.position))?;
        deserialize_g1_vec::<E, _>(self.reader, num, section_id)
    }

    fn g2_section<E: CircomCurve>(
        &mut self,
        num: usize,
        section_id: u32,
    ) -> Result<Vec<Affine<E::G2Config>>, ZkeyError> {
        let section = self.section(section_id);
        self.reader.seek(SeekFrom::Start(section.position))?;
        deserialize_g2_vec::<E, _>(self.reader, num, section_id)
    }
}

fn proving_key<E: CircomCurve>(
    header: &GrothHeader<E>,
    ic: Vec<Affine<E::G1Config>>,
    a_query: Vec<Affine<E::G1Config>>,
    b_g1_query: Vec<Affine<E::G1Config>>,
    b_g2_query: Vec<Affine<E::G2Config>>,
    l_query: Vec<Affine<E::G1Config>>,
    h_query: Vec<Affine<E::G1Config>>,
) -> ProvingKey<E> {
    ProvingKey {
        vk: VerifyingKey {
            alpha_g1: header.alpha_g1,
            beta_g2: header.beta_g2,
            gamma_g2: header.gamma_g2,
            delta_g2: header.delta_g2,
            gamma_abc_g1: ic,
        },
        beta_g1: header.beta_g1,
        delta_g1: header.delta_g1,
        a_query,
        b_g1_query,
        b_g2_query,
        h_query,
        l_query,
    }
}

/// The record count of section 4, which must account for the whole section.
fn coefficient_count<R: Read>(reader: &mut R, section_size: u64) -> Result<u32, ZkeyError> {
    let count = reader.read_u32::<LittleEndian>()?;
    let expected = 4 + u64::from(count) * COEFFICIENT_BYTES as u64;
    if expected != section_size {
        return Err(ZkeyError::SectionSize {
            section: 4,
            expected,
            actual: section_size,
        });
    }
    Ok(count)
}

/// Matrix, constraint and signal of the next coefficient record.
fn coefficient_indices<E: CircomCurve, R: Read>(
    reader: &mut R,
    header: &GrothHeader<E>,
) -> Result<(u32, u32, u32), ZkeyError> {
    let matrix = reader.read_u32::<LittleEndian>()?;
    let constraint = reader.read_u32::<LittleEndian>()?;
    let signal = reader.read_u32::<LittleEndian>()?;
    if matrix > 1 || constraint as usize >= header.domain_size || signal as usize >= header.n_vars {
        return Err(ZkeyError::Coefficient);
    }
    Ok((matrix, constraint, signal))
}

/// The value of a coefficient record.
pub(crate) fn coefficient_value<E: CircomCurve, R: Read>(
    reader: &mut R,
) -> Result<E::ScalarField, ZkeyError> {
    deserialize_scalar::<E, _>(reader).map_err(|error| field_error(4, error))
}

fn field_error(section: u32, error: SerializationError) -> ZkeyError {
    match error {
        SerializationError::IoError(error) => ZkeyError::Io(error),
        _ => ZkeyError::NonCanonical { section },
    }
}

/// Parse section 4 into arkworks' nested matrices. The reader must already be
/// positioned at the start of the section; the whole section is consumed in one
/// forward sweep, so a streaming caller can hand this its own reader.
#[cfg(not(feature = "compact-matrix"))]
fn parse_matrices<E: CircomCurve, R: Read>(
    reader: &mut R,
    header: &GrothHeader<E>,
    section_size: u64,
) -> Result<ZkeyMatrices<E::ScalarField>, ZkeyError> {
    let num_coeffs = coefficient_count(reader, section_size)?;

    // Instantiate AB
    // Sized from an artifact-controlled field, so fail rather than abort if it
    // cannot be satisfied.
    let mut matrices = Vec::with_capacity(2);
    for _ in 0..2 {
        let mut rows: Vec<Vec<(E::ScalarField, usize)>> = Vec::new();
        rows.try_reserve_exact(header.domain_size)
            .map_err(|_| ZkeyError::Allocation)?;
        rows.resize_with(header.domain_size, Vec::new);
        matrices.push(rows);
    }
    let mut max_constraint_index = None;
    for _ in 0..num_coeffs {
        let (matrix, constraint, signal) = coefficient_indices(reader, header)?;
        let value = coefficient_value::<E, _>(reader)?;
        max_constraint_index = max_constraint_index.max(Some(constraint));
        matrices[matrix as usize][constraint as usize].push((value, signal as usize));
    }

    let num_constraints = header.num_constraints(max_constraint_index)?;
    // Remove the public input constraints, Arkworks adds them later
    matrices.iter_mut().for_each(|m| {
        m.truncate(num_constraints);
    });
    // Move the two rows out instead of cloning them: cloning held a second full
    // copy of every retained coefficient while the source was still live.
    // `shrink_to_fit` then releases the push-growth slack one linear combination
    // at a time, so compaction never doubles the whole matrix either.
    //
    // Measured peak RSS for `Prover::from_zkey_bytes`, macOS release build:
    //   pending(50,30), 882 MiB zkey - 3076.05 -> 2802.61 MiB, load 882 -> 808 ms
    //   pending(5,30),  123 MiB zkey -  430.69 ->  392.81 MiB, load 128 -> 114 ms
    // Load gets faster because 6.46M coefficient entries are no longer copied.
    let mut rows = matrices.into_iter();
    let (Some(mut a), Some(mut b)) = (rows.next(), rows.next()) else {
        return Err(ZkeyError::Allocation);
    };
    for combination in a.iter_mut().chain(b.iter_mut()) {
        combination.shrink_to_fit();
    }

    Ok(ZkeyMatrices {
        num_instance_variables: header.n_public + 1,
        num_constraints,
        matrices: [a, b, vec![]],
    })
}

/// Parse section 4 into two exact CSR matrices.
///
/// Pass one validates every record and turns per-row counts into offsets. Pass
/// two decodes field values into their final allocation. At no point does this
/// path construct arkworks' nested `Vec<Vec<_>>` representation. The two passes
/// mean this needs a seekable source: a streaming caller must buffer the
/// section and hand over a cursor so both passes see identical bytes.
#[cfg(feature = "compact-matrix")]
fn parse_compact_matrices<E: CircomCurve, R: Read + Seek>(
    reader: &mut R,
    section: &Section,
    header: &GrothHeader<E>,
) -> Result<ZkeyMatrices<E::ScalarField>, ZkeyError> {
    const FIELD_BYTES: usize = 32;

    fn filled<T: Clone>(value: T, length: usize) -> Result<Vec<T>, ZkeyError> {
        let mut values = Vec::new();
        values
            .try_reserve_exact(length)
            .map_err(|_| ZkeyError::Allocation)?;
        values.resize(length, value);
        Ok(values)
    }

    reader.seek(SeekFrom::Start(section.position))?;
    let num_coeffs = coefficient_count(reader, section.size)?;

    let mut row_offsets = [
        filled(0_u32, header.domain_size)?,
        filled(0_u32, header.domain_size)?,
    ];
    let mut max_constraint_index = None;
    let mut encoded_value = [0_u8; FIELD_BYTES];
    for _ in 0..num_coeffs {
        let (matrix, constraint, _) = coefficient_indices(reader, header)?;
        // Keep this pass sequential. Seeking through a BufReader discards its
        // buffer and turns one skip per coefficient into an underlying file
        // seek, which is catastrophic for production keys with millions of
        // coefficients. Canonical field validation still happens in pass two.
        reader.read_exact(&mut encoded_value)?;

        let count = &mut row_offsets[matrix as usize][constraint as usize];
        *count = count.checked_add(1).ok_or(ZkeyError::Coefficient)?;
        max_constraint_index = max_constraint_index.max(Some(constraint));
    }

    let num_constraints = header.num_constraints(max_constraint_index)?;

    let mut coefficients = [Vec::new(), Vec::new()];
    let mut signals = [Vec::new(), Vec::new()];
    for matrix in 0..2 {
        row_offsets[matrix].truncate(num_constraints);
        let mut total = 0_u32;
        for count in &mut row_offsets[matrix] {
            let row_count = *count;
            *count = total;
            total = total.checked_add(row_count).ok_or(ZkeyError::Coefficient)?;
        }
        row_offsets[matrix].push(total);
        coefficients[matrix] = filled(E::ScalarField::zero(), total as usize)?;
        signals[matrix] = filled(0, total as usize)?;
    }

    // Keep immutable row ends while pass two advances the insertion cursors.
    // A public unauthenticated reader may change between seeks; equal total
    // counts do not imply equal counts in each row.
    let mut row_ends = [filled(0_u32, 0)?, filled(0_u32, 0)?];
    for (ends, offsets) in row_ends.iter_mut().zip(&row_offsets) {
        ends.try_reserve_exact(num_constraints)
            .map_err(|_| ZkeyError::Allocation)?;
        ends.extend_from_slice(&offsets[1..]);
    }
    reader.seek(SeekFrom::Start(section.position))?;
    if reader.read_u32::<LittleEndian>()? != num_coeffs {
        return Err(ZkeyError::Coefficient);
    }
    for _ in 0..num_coeffs {
        let (matrix, constraint, signal) = coefficient_indices(reader, header)?;
        let value = coefficient_value::<E, _>(reader)?;
        if constraint as usize >= num_constraints {
            continue;
        }

        let matrix = matrix as usize;
        let row = constraint as usize;
        let position = row_offsets[matrix][row] as usize;
        if position >= row_ends[matrix][row] as usize {
            return Err(ZkeyError::Coefficient);
        }
        coefficients[matrix][position] = value;
        signals[matrix][position] = signal;
        row_offsets[matrix][row] = row_offsets[matrix][row]
            .checked_add(1)
            .ok_or(ZkeyError::Coefficient)?;
    }

    for (offsets, ends) in row_offsets.iter_mut().zip(&row_ends) {
        let rows = offsets.len() - 1;
        if offsets[..rows] != ends[..] {
            return Err(ZkeyError::Coefficient);
        }
        offsets.copy_within(0..rows, 1);
        offsets[0] = 0;
    }

    let [a_offsets, b_offsets] = row_offsets;
    let [a_coefficients, b_coefficients] = coefficients;
    let [a_signals, b_signals] = signals;
    Ok(ZkeyMatrices {
        num_instance_variables: header.n_public + 1,
        num_constraints,
        matrices: [
            CompactMatrix::from_parts(a_offsets, a_coefficients, a_signals),
            CompactMatrix::from_parts(b_offsets, b_coefficients, b_signals),
        ],
    })
}

/// A forward-only reader that folds every byte it passes over into a SHA-256
/// digest exactly once.
///
/// It deliberately does not implement `Seek`. Rewinding is what lets a digest
/// cover different bytes than the parse consumed, so making it inexpressible is
/// the whole guarantee.
#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
struct DigestingReader<'a, R> {
    inner: &'a mut R,
    digest: Option<Sha256>,
    position: u64,
}

#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
impl<'a, R: Read> DigestingReader<'a, R> {
    fn new(inner: &'a mut R, hash_bytes: bool) -> Self {
        Self {
            inner,
            digest: hash_bytes.then(Sha256::new),
            position: 0,
        }
    }

    /// Consume and hash forward to `target`, covering bytes the parser had no
    /// reason to read. Moving backwards is rejected rather than silently
    /// leaving a hole in the digest.
    fn advance_to(&mut self, target: u64) -> Result<(), ZkeyError> {
        let mut remaining = target.saturating_sub(self.position);
        let mut buffer = [0_u8; 64 * 1024];
        while remaining > 0 {
            let wanted = remaining.min(buffer.len() as u64) as usize;
            self.inner.read_exact(&mut buffer[..wanted])?;
            if let Some(digest) = &mut self.digest {
                digest.update(&buffer[..wanted]);
            }
            self.position += wanted as u64;
            remaining -= wanted as u64;
        }
        Ok(())
    }

    fn finish(self) -> [u8; 32] {
        self.digest
            .map(|digest| digest.finalize().into())
            .unwrap_or_default()
    }
}

#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
impl<R: Read> Read for DigestingReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        if let Some(digest) = &mut self.digest {
            digest.update(&buffer[..count]);
        }
        self.position += count as u64;
        Ok(count)
    }
}

#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
fn require<T>(slot: &Option<T>, section: u32, requires: u32) -> Result<&T, ZkeyError> {
    slot.as_ref()
        .ok_or(ZkeyError::SectionOrder { section, requires })
}

#[cfg(feature = "bn254")]
/// Parse a zkey in one forward pass, digesting every byte as it goes.
///
/// [`read_zkey`] locates each section by seeking, so authenticating it needs a
/// separate hashing pass over the file. Here the section index is interleaved
/// with the bodies it describes, so walking forward once reaches every section
/// header in file order and can parse each body where it lies. The returned
/// digest therefore covers exactly the bytes that were parsed, and the caller
/// compares it against the pin before using the key.
///
/// This requires the Groth header (section 2) to precede the query sections
/// whose lengths it fixes, which is the order snarkjs emits. A zkey ordered any
/// other way is rejected rather than silently reread. Section ids need not
/// ascend; the test fixture's do not.
///
/// The points it spot-checks are those [`read_zkey`] does.
///
/// This performs **no authentication of its own**: it returns the digest it
/// computed, and the caller must compare it against the pin before using the
/// key. `Prover::from_zkey_reader_single_pass` does exactly that.
#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn read_zkey_sequential<R: Read + Seek>(
    reader: &mut R,
) -> Result<DigestedZkey<Bn254>, ZkeyError> {
    read_zkey_sequential_for::<Bn254, R>(reader)
}

/// A parsed proving key, its matrices and the SHA-256 of the bytes parsed.
#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
pub(crate) type DigestedZkey<E> = (
    ProvingKey<E>,
    ZkeyMatrices<<E as ark_ec::pairing::Pairing>::ScalarField>,
    [u8; 32],
);

/// [`read_zkey_sequential`] for any [`CircomCurve`].
#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
#[cfg(any(feature = "bn254", feature = "zkey-single-pass"))]
pub(crate) fn read_zkey_sequential_for<E: CircomCurve, R: Read + Seek>(
    reader: &mut R,
) -> Result<DigestedZkey<E>, ZkeyError> {
    let file_length = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    read_zkey_forward(reader, file_length, true)
}

/// The caller must authenticate every byte before Read exposes it when
/// `hash_bytes` is false. This entry point is private to the crate.
#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
pub(crate) fn read_zkey_forward<E: CircomCurve, R: Read>(
    reader: &mut R,
    file_length: u64,
    hash_bytes: bool,
) -> Result<DigestedZkey<E>, ZkeyError> {
    let mut reader = DigestingReader::new(reader, hash_bytes);
    let mut walk = Walk::new(Some(file_length));

    let mut magic = [0_u8; FILE_HEADER_BYTES];
    let available = file_length.min(FILE_HEADER_BYTES as u64) as usize;
    reader.read_exact(&mut magic[..available])?;
    if available < FILE_HEADER_BYTES && magic.starts_with(b"zkey") {
        walk.expect_header(FILE_HEADER_BYTES)?;
    }
    walk.file_header(&magic[..available])?;

    let mut header: Option<GrothHeader<E>> = None;
    let mut ic = None;
    let mut matrices = None;
    let mut a_query = None;
    let mut b_g1_query = None;
    let mut b_g2_query = None;
    let mut l_query = None;
    let mut h_query = None;

    // The walk refuses unknown and repeated ids, so each slot is filled once.
    for _ in 0..SECTIONS {
        walk.expect_header(SECTION_HEADER_BYTES)?;
        let mut section_header = [0_u8; SECTION_HEADER_BYTES];
        reader.read_exact(&mut section_header)?;
        let (id, size) = walk.section(&section_header)?;

        match id {
            1 => {
                let mut protocol = [0_u8; 4];
                if size != 4 {
                    return Err(ZkeyError::SectionSize {
                        section: 1,
                        expected: 4,
                        actual: size,
                    });
                }
                reader.read_exact(&mut protocol)?;
                check_protocol(&protocol)?;
            }
            2 => {
                check_groth_header_length::<E>(size)?;
                let mut bytes = vec![0; size as usize];
                reader.read_exact(&mut bytes)?;
                let groth = GrothHeader::<E>::parse(&bytes)?;
                // Bound the declared dimensions before anything allocates from
                // them: section 4 is parsed before section 9 in the layouts
                // snarkjs emits, so waiting for the H query's size check would
                // let a tiny file drive a huge matrix allocation first.
                groth.check_fits(file_length)?;
                header = Some(groth);
            }
            3..=9 => {
                let groth = require(&header, id, 2)?;
                groth.check_section(id, size)?;
                match id {
                    3 => {
                        let count = groth.n_public + 1;
                        ic = Some(deserialize_g1_vec::<E, _>(&mut reader, count, id)?);
                    }
                    4 => matrices = Some(parse_section_four(&mut reader, size, groth)?),
                    5 => {
                        a_query = Some(deserialize_g1_vec::<E, _>(&mut reader, groth.n_vars, id)?);
                    }
                    6 => {
                        b_g1_query =
                            Some(deserialize_g1_vec::<E, _>(&mut reader, groth.n_vars, id)?);
                    }
                    7 => {
                        b_g2_query =
                            Some(deserialize_g2_vec::<E, _>(&mut reader, groth.n_vars, id)?);
                    }
                    8 => {
                        let count = groth.n_vars - groth.n_public - 1;
                        l_query = Some(deserialize_g1_vec::<E, _>(&mut reader, count, id)?);
                    }
                    _ => {
                        let count = groth.domain_size;
                        h_query = Some(deserialize_g1_vec::<E, _>(&mut reader, count, id)?);
                    }
                }
            }
            // Contributions are only digested.
            _ => {}
        }
        reader.advance_to(walk.position())?;
    }
    walk.finish()?;
    let digest = reader.finish();

    let (
        Some(header),
        Some(ic),
        Some(a_query),
        Some(b_g1_query),
        Some(b_g2_query),
        Some(l_query),
        Some(h_query),
        Some(matrices),
    ) = (
        header, ic, a_query, b_g1_query, b_g2_query, l_query, h_query, matrices,
    )
    else {
        unreachable!("the walk accepted all ten sections");
    };
    let proving_key = proving_key(
        &header, ic, a_query, b_g1_query, b_g2_query, l_query, h_query,
    );
    spot_check(&proving_key)?;
    Ok((proving_key, matrices, digest))
}

/// Section 4 for the streaming walk: read the whole section, then parse it from
/// memory.
///
/// The CSR parser needs two passes over the same bytes, and buffering is what
/// lets both see an identical snapshot. It turns out to pay for the nested
/// parser too: a production key carries about 1.6M coefficients, each decoded
/// as four small reads, and pulling those through the buffered reader costs far
/// more than one bulk copy. On a 217 MiB, 391k-constraint key this took the
/// authenticated load from 249 ms to 183 ms. These historical measurements
/// predate the default seekable reader's chunk authentication.
///
/// The buffer is transient and smaller than the matrices parsed out of it.
#[cfg(any(feature = "zkey-single-pass", feature = "zkey-manifest"))]
fn parse_section_four<E: CircomCurve, R: Read>(
    reader: &mut R,
    size: u64,
    header: &GrothHeader<E>,
) -> Result<ZkeyMatrices<E::ScalarField>, ZkeyError> {
    let length = usize::try_from(size).map_err(|_| ZkeyError::Allocation)?;
    let mut buffered = Vec::new();
    buffered
        .try_reserve_exact(length)
        .map_err(|_| ZkeyError::Allocation)?;
    buffered.resize(length, 0);
    reader.read_exact(&mut buffered)?;
    let mut cursor = std::io::Cursor::new(buffered);

    #[cfg(not(feature = "compact-matrix"))]
    return parse_matrices(&mut cursor, header, size);
    #[cfg(feature = "compact-matrix")]
    {
        let section = Section {
            id: 4,
            position: 0,
            size,
        };
        parse_compact_matrices(&mut cursor, &section, header)
    }
}

#[cfg(feature = "bn254")]
/// The six Groth16 anchor points of a BN254 zkey's header, in file order.
#[deprecated(note = "BN254 is removed in a future release")]
#[derive(Default, Clone, Debug, CanonicalDeserialize)]
pub struct ZVerifyingKey {
    alpha_g1: G1Affine,
    beta_g1: G1Affine,
    beta_g2: G2Affine,
    gamma_g2: G2Affine,
    delta_g1: G1Affine,
    delta_g2: G2Affine,
}

// need to divide by R, since snarkjs outputs the zkey with coefficients
// multiplieid by R^2
pub(crate) fn deserialize_scalar<E: CircomCurve, R: Read>(
    reader: &mut R,
) -> IoResult<E::ScalarField> {
    let bigint = BigInt::<4>::deserialize_uncompressed(reader)?;
    if bigint >= E::ScalarField::MODULUS {
        return Err(SerializationError::InvalidData);
    }
    Ok(E::scalar_from_montgomery(
        E::scalar_from_montgomery(bigint).into_bigint(),
    ))
}

// skips the multiplication by R because Circom points are already in Montgomery form
fn deserialize_base<E: CircomCurve, R: Read>(reader: &mut R) -> IoResult<E::BaseField> {
    let bigint = <E::BaseField as PrimeField>::BigInt::deserialize_uncompressed(reader)?;
    // Montgomery residues must be canonical too: values outside the modulus
    // violate arkworks' arithmetic invariants before curve checks can run.
    if bigint >= E::BaseField::MODULUS {
        return Err(SerializationError::InvalidData);
    }
    // if you use Fq::new it multiplies by R
    Ok(E::base_from_montgomery(bigint))
}

#[cfg(feature = "bn254")]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn deserialize_field2<R: Read>(reader: &mut R) -> IoResult<Fq2> {
    deserialize_g2_coordinate::<Bn254, _>(reader)
}

fn deserialize_g2_coordinate<E: CircomCurve, R: Read>(
    reader: &mut R,
) -> IoResult<<E::G2Config as ark_ec::CurveConfig>::BaseField> {
    let c0 = deserialize_base::<E, _>(reader)?;
    let c1 = deserialize_base::<E, _>(reader)?;
    Ok(E::g2_coordinate(c0, c1))
}

#[cfg(feature = "bn254")]
// UNCHECKED point construction (vendored change vs ark-circom): upstream used
// `Affine::new`, which runs an on-curve check per point and a subgroup check
// per G2 point - for a 226k-constraint zkey that is ~1M G1 + ~230k G2 curve
// checks on EVERY load of a static, hash-pinnable artifact, and it dominated
// cold start (23 s in wasm). Integrity belongs on the ARTIFACT (content hash /
// one-time validation), not per point per load; `read_zkey` still spot-checks
// the vk anchor points, which catches gross corruption/misparse for free.
#[cfg(all(test, feature = "compact-zkey"))]
pub(crate) fn deserialize_g1<R: Read>(reader: &mut R) -> IoResult<G1Affine> {
    deserialize_g1_for::<Bn254, _>(reader)
}

#[cfg(feature = "bn254")]
#[cfg(all(test, feature = "compact-zkey"))]
pub(crate) fn deserialize_g2<R: Read>(reader: &mut R) -> IoResult<G2Affine> {
    deserialize_g2_for::<Bn254, _>(reader)
}

pub(crate) fn deserialize_g1_for<E: CircomCurve, R: Read>(
    reader: &mut R,
) -> IoResult<Affine<E::G1Config>> {
    let x = deserialize_base::<E, _>(reader)?;
    let y = deserialize_base::<E, _>(reader)?;
    let infinity = x.is_zero() && y.is_zero();
    if infinity {
        Ok(Affine::identity())
    } else {
        Ok(Affine::new_unchecked(x, y))
    }
}

pub(crate) fn deserialize_g2_for<E: CircomCurve, R: Read>(
    reader: &mut R,
) -> IoResult<Affine<E::G2Config>> {
    let f1 = deserialize_g2_coordinate::<E, _>(reader)?;
    let f2 = deserialize_g2_coordinate::<E, _>(reader)?;
    let infinity = f1.is_zero() && f2.is_zero();
    if infinity {
        Ok(Affine::identity())
    } else {
        Ok(Affine::new_unchecked(f1, f2))
    }
}

// Keep point-section staging bounded. Whole-key zkeys can contain hundreds of
// MiB in one query; duplicating the complete raw section beside its converted
// affine vector is especially costly in WebAssembly linear memory. Rayon builds
// still convert each bounded batch in parallel.
const POINT_PARSE_CHUNK_BYTES: usize = 8 * 1024 * 1024;

fn deserialize_g1_vec<E: CircomCurve, R: Read>(
    reader: &mut R,
    count: usize,
    section: u32,
) -> Result<Vec<Affine<E::G1Config>>, ZkeyError> {
    deserialize_point_vec(reader, count, E::G1_BYTES, |encoded| {
        deserialize_g1_for::<E, _>(&mut &encoded[..]).map_err(|error| field_error(section, error))
    })
}

fn deserialize_g2_vec<E: CircomCurve, R: Read>(
    reader: &mut R,
    count: usize,
    section: u32,
) -> Result<Vec<Affine<E::G2Config>>, ZkeyError> {
    deserialize_point_vec(reader, count, E::G2_BYTES, |encoded| {
        deserialize_g2_for::<E, _>(&mut &encoded[..]).map_err(|error| field_error(section, error))
    })
}

fn deserialize_point_vec<R, P, F>(
    reader: &mut R,
    count: usize,
    encoded_bytes: usize,
    convert: F,
) -> Result<Vec<P>, ZkeyError>
where
    R: Read,
    P: Send,
    F: Fn(&[u8]) -> Result<P, ZkeyError> + Sync,
{
    let mut points = Vec::new();
    points
        .try_reserve_exact(count)
        .map_err(|_| ZkeyError::Allocation)?;
    let chunk_points = (POINT_PARSE_CHUNK_BYTES / encoded_bytes).max(1);
    let buffer_len = count
        .min(chunk_points)
        .checked_mul(encoded_bytes)
        .ok_or(ZkeyError::Allocation)?;
    let mut bytes = vec![0_u8; buffer_len];

    let mut remaining = count;
    while remaining != 0 {
        let batch_points = remaining.min(chunk_points);
        let batch = &mut bytes[..batch_points * encoded_bytes];
        reader.read_exact(batch)?;

        #[cfg(feature = "parallel")]
        {
            let mut converted = batch
                .par_chunks_exact(encoded_bytes)
                .map(&convert)
                .collect::<Result<Vec<_>, _>>()?;
            points.append(&mut converted);
        }
        #[cfg(not(feature = "parallel"))]
        {
            for encoded in batch.chunks_exact(encoded_bytes) {
                points.push(convert(encoded)?);
            }
        }
        remaining -= batch_points;
    }
    Ok(points)
}

#[cfg(test)]
mod canonical_encoding_tests {
    use super::*;
    use crate::test_curves::TestCurve;
    use ark_ff::BigInteger;
    #[cfg(feature = "bn254")]
    use std::io::Cursor;

    fn noncanonical_montgomery_encodings_are_rejected_before_arithmetic<E: TestCurve>() {
        let width = E::FQ_BYTES;
        for bytes in [E::BaseField::MODULUS.to_bytes_le(), vec![255; width]] {
            assert!(deserialize_base::<E, _>(&mut bytes.as_slice()).is_err());
            let mut g1 = vec![0; E::G1_BYTES];
            g1[..width].copy_from_slice(&bytes);
            assert!(deserialize_g1_for::<E, _>(&mut g1.as_slice()).is_err());
            for limb in 0..4 {
                let mut g2 = vec![0; E::G2_BYTES];
                g2[limb * width..(limb + 1) * width].copy_from_slice(&bytes);
                assert!(deserialize_g2_for::<E, _>(&mut g2.as_slice()).is_err());
            }
        }
        assert!(
            deserialize_scalar::<E, _>(&mut E::ScalarField::MODULUS.to_bytes_le().as_slice())
                .is_err()
        );
    }

    #[cfg(feature = "bn254")]
    #[test]
    fn a_key_with_a_noncanonical_g2_coordinate_is_refused() {
        let input = include_bytes!("../testdata/noncanonical-g2.zkey");
        assert!(read_zkey(&mut Cursor::new(input)).is_err());
        #[cfg(feature = "zkey-single-pass")]
        assert!(read_zkey_sequential(&mut Cursor::new(input)).is_err());
    }

    for_each_curve!(noncanonical_montgomery_encodings_are_rejected_before_arithmetic);
}

#[cfg(test)]
mod crs_consistency_tests {
    use crate::test_curves::TestCurve;
    use std::io::Cursor;

    use ark_ec::AffineRepr;
    use ark_groth16::ProvingKey;

    fn key<E: TestCurve>() -> ProvingKey<E> {
        super::read_zkey_for::<E, _>(&mut Cursor::new(E::ZKEY))
            .expect("fixture zkey parses")
            .0
    }

    fn the_fixture_key_is_internally_consistent<E: TestCurve>() {
        let pk = key::<E>();
        super::validate_proving_key(&pk).expect("every point is valid");
        super::validate_crs_consistency(&pk).expect("the CRS is consistent");
    }

    /// The whole point of this check. Negating a B entry leaves it a perfectly
    /// good curve point in the right subgroup, so point validation sees nothing
    /// wrong - but the G1 and G2 queries no longer encode the same values.
    fn an_inconsistent_b_query_passes_point_validation_and_fails_here<E: TestCurve>() {
        let mut pk = key::<E>();
        let index = pk
            .b_g2_query
            .iter()
            .position(|point| !point.is_zero())
            .expect("the fixture has a non-trivial B entry");
        pk.b_g2_query[index] = -pk.b_g2_query[index];

        super::validate_proving_key(&pk).expect("negation keeps every point valid");
        assert!(
            super::validate_crs_consistency(&pk).is_err(),
            "a B query that disagrees across groups must be rejected",
        );
    }

    fn a_delta_that_disagrees_across_groups_is_rejected<E: TestCurve>() {
        let mut pk = key::<E>();
        assert_ne!(pk.delta_g1, pk.beta_g1, "the fixture must distinguish them");
        pk.delta_g1 = pk.beta_g1;

        super::validate_proving_key(&pk).expect("beta_g1 is itself a valid point");
        assert!(super::validate_crs_consistency(&pk).is_err());
    }

    fn mismatched_b_query_lengths_are_rejected<E: TestCurve>() {
        let mut pk = key::<E>();
        pk.b_g2_query.pop();
        assert!(super::validate_crs_consistency(&pk).is_err());
    }

    for_each_curve!(
        the_fixture_key_is_internally_consistent,
        an_inconsistent_b_query_passes_point_validation_and_fails_here,
        a_delta_that_disagrees_across_groups_is_rejected,
        mismatched_b_query_lengths_are_rejected,
    );
}

#[cfg(test)]
mod domain_tests {
    use crate::test_curves::{TestCurve, domain_size_offset};
    use std::io::Cursor;

    /// Re-emit the fixture with `domain_size` in its Groth header and the H
    /// query padded with identity points to match, so every section length
    /// still agrees with the header.
    fn with_domain<E: TestCurve>(domain_size: u32) -> Vec<u8> {
        let count = u32::from_le_bytes(E::ZKEY[8..12].try_into().expect("section count"));
        let mut out = E::ZKEY[..12].to_vec();
        let mut offset = 12;
        for _ in 0..count {
            let id =
                u32::from_le_bytes(E::ZKEY[offset..offset + 4].try_into().expect("section id"));
            let length = u64::from_le_bytes(
                E::ZKEY[offset + 4..offset + 12]
                    .try_into()
                    .expect("section length"),
            ) as usize;
            let mut body = E::ZKEY[offset + 12..offset + 12 + length].to_vec();
            match id {
                2 => {
                    let at = domain_size_offset::<E>();
                    body[at..at + 4].copy_from_slice(&domain_size.to_le_bytes());
                }
                9 => body.resize(domain_size as usize * E::G1_BYTES, 0),
                _ => {}
            }
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&(body.len() as u64).to_le_bytes());
            out.extend_from_slice(&body);
            offset += 12 + length;
        }
        out
    }

    /// A header claiming twice the domain its constraints need is internally consistent with its padded H query, but the
    /// prover would only ever use four of those bases.
    fn a_domain_larger_than_the_constraints_need_is_rejected<E: TestCurve>() {
        let domain = (E::CONSTRAINTS + E::PUBLIC_INPUTS + 1).next_power_of_two() as u32;
        let (pk, _) = super::read_zkey_for::<E, _>(&mut Cursor::new(with_domain::<E>(domain)))
            .expect("re-emitting the fixture's own domain must still parse");
        assert_eq!(pk.h_query.len(), domain as usize);

        let oversized = with_domain::<E>(2 * domain);
        assert!(super::read_zkey_for::<E, _>(&mut Cursor::new(&oversized)).is_err());
        #[cfg(feature = "zkey-single-pass")]
        assert!(super::read_zkey_sequential_for::<E, _>(&mut Cursor::new(&oversized)).is_err());

        use sha2::Digest;
        let pin = sha2::Sha256::digest(&oversized)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(matches!(
            crate::Groth16Prover::<E>::from_zkey_bytes(&oversized, &pin),
            Err(crate::ProverError::InvalidZkey(
                super::ZkeyError::DomainSize
            ))
        ));
    }

    for_each_curve!(a_domain_larger_than_the_constraints_need_is_rejected,);
}

#[cfg(all(test, feature = "zkey-single-pass"))]
mod single_pass_tests {
    use crate::test_curves::{TestCurve, domain_size_offset};
    use std::io::Cursor;

    use sha2::{Digest, Sha256};

    /// The streaming walk and the seeking reader must agree exactly; the walk
    /// additionally returns the digest of what it consumed.
    fn streaming_walk_parses_the_same_key_as_the_seeking_reader<E: TestCurve>() {
        let (expected_key, expected_matrices) =
            super::read_zkey_for::<E, _>(&mut Cursor::new(E::ZKEY))
                .expect("seeking reader parses the fixture");
        let (key, matrices, digest) =
            super::read_zkey_sequential_for::<E, _>(&mut Cursor::new(E::ZKEY))
                .expect("streaming reader parses the fixture");

        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(E::ZKEY)));
        assert_eq!(key.vk.alpha_g1, expected_key.vk.alpha_g1);
        assert_eq!(key.vk.beta_g2, expected_key.vk.beta_g2);
        assert_eq!(key.vk.gamma_g2, expected_key.vk.gamma_g2);
        assert_eq!(key.vk.delta_g2, expected_key.vk.delta_g2);
        assert_eq!(key.vk.gamma_abc_g1, expected_key.vk.gamma_abc_g1);
        assert_eq!(key.beta_g1, expected_key.beta_g1);
        assert_eq!(key.delta_g1, expected_key.delta_g1);
        assert_eq!(key.a_query, expected_key.a_query);
        assert_eq!(key.b_g1_query, expected_key.b_g1_query);
        assert_eq!(key.b_g2_query, expected_key.b_g2_query);
        assert_eq!(key.l_query, expected_key.l_query);
        assert_eq!(key.h_query, expected_key.h_query);

        assert_eq!(matrices.num_constraints, expected_matrices.num_constraints);
        assert_eq!(
            matrices.num_instance_variables,
            expected_matrices.num_instance_variables
        );
        #[cfg(not(feature = "compact-matrix"))]
        assert_eq!(matrices.matrices, expected_matrices.matrices);
        #[cfg(feature = "compact-matrix")]
        for (actual, expected) in matrices.matrices.iter().zip(&expected_matrices.matrices) {
            assert_eq!(actual.to_arkworks(), expected.to_arkworks());
        }
    }

    /// A truncated artifact must fail rather than digest a short file.
    fn streaming_walk_rejects_a_truncated_artifact<E: TestCurve>() {
        let truncated = &E::ZKEY[..E::ZKEY.len() - 64];
        assert!(super::read_zkey_sequential_for::<E, _>(&mut Cursor::new(truncated)).is_err());
    }

    /// Byte offset of the Groth header's `domain_size` field in the key.
    fn domain_size_at<E: TestCurve>() -> usize {
        let mut offset = 12;
        loop {
            let id =
                u32::from_le_bytes(E::ZKEY[offset..offset + 4].try_into().expect("section id"));
            let length = u64::from_le_bytes(
                E::ZKEY[offset + 4..offset + 12]
                    .try_into()
                    .expect("section length"),
            ) as usize;
            if id == 2 {
                return offset + 12 + domain_size_offset::<E>();
            }
            offset += 12 + length;
        }
    }

    /// A header may declare dimensions no artifact of that size could hold. The
    /// streaming walk meets section 4, which allocates from `domain_size`,
    /// before the H query whose length would contradict it, so the dimensions
    /// have to be bounded up front. Either way this must be a rejection and
    /// never an allocation the process cannot satisfy.
    fn streaming_walk_rejects_dimensions_larger_than_the_artifact<E: TestCurve>() {
        for domain_size in [1_u32 << 20, 1_u32 << 31] {
            let mut crafted = E::ZKEY.to_vec();
            let offset = domain_size_at::<E>();
            crafted[offset..offset + 4].copy_from_slice(&domain_size.to_le_bytes());
            assert!(
                super::read_zkey_sequential_for::<E, _>(&mut Cursor::new(crafted)).is_err(),
                "domain_size {domain_size} must be rejected",
            );
        }
    }

    for_each_curve!(
        streaming_walk_parses_the_same_key_as_the_seeking_reader,
        streaming_walk_rejects_a_truncated_artifact,
        streaming_walk_rejects_dimensions_larger_than_the_artifact,
    );
}

#[cfg(all(test, feature = "compact-matrix"))]
mod compact_parser_tests {
    use crate::test_curves::TestCurve;
    use std::io::{Cursor, Read, Seek, SeekFrom};

    fn first_pass_rejects_an_invalid_matrix_index<E: TestCurve>() {
        let section = section_position(E::ZKEY, 4);
        let mut bytes = E::ZKEY.to_vec();
        bytes[section + 4..section + 8].copy_from_slice(&2_u32.to_le_bytes());
        assert!(super::read_zkey_for::<E, _>(&mut Cursor::new(bytes)).is_err());
    }

    fn second_pass_revalidates_coefficient_indices<E: TestCurve>() {
        let section = section_position(E::ZKEY, 4) as u64;
        let mut reader = SecondPassMutation {
            cursor: Cursor::new(E::ZKEY.to_vec()),
            section,
            section_seeks: 0,
            mutation: (section as usize + 4, 2),
        };
        assert!(super::read_zkey_for::<E, _>(&mut reader).is_err());
        assert_eq!(reader.section_seeks, 2, "fixture must exercise both passes");
    }

    fn second_pass_rejects_changed_row_counts_with_the_same_total_and_last_row<E: TestCurve>() {
        let position = section_position(E::ZKEY, 2);
        let size = super::GrothHeader::<E>::parse(
            &E::ZKEY[position..position + crate::zkey_format::groth_header_bytes::<E>()],
        );
        let mut header = size.unwrap();
        header.domain_size = 8;
        header.n_public = 1;
        // Three retained rows and the public-input marker. Moving the middle
        // record to row zero leaves the total and final row count unchanged.
        let mut bytes = 4_u32.to_le_bytes().to_vec();
        for row in [0_u32, 1, 2, 4] {
            bytes.extend_from_slice(&0_u32.to_le_bytes());
            bytes.extend_from_slice(&row.to_le_bytes());
            bytes.extend_from_slice(&0_u32.to_le_bytes());
            bytes.extend_from_slice(&[0; 32]);
        }
        let section = super::Section {
            id: 4,
            position: 0,
            size: bytes.len() as u64,
        };
        super::parse_compact_matrices(&mut Cursor::new(&bytes), &section, &header).unwrap();
        // Both overflow into the preceding row and underfill from moving to a
        // discarded row must fail, even though the last retained row is full.
        for replacement in [0, 4] {
            let mut reader = SecondPassMutation {
                cursor: Cursor::new(bytes.clone()),
                section: 0,
                section_seeks: 0,
                mutation: (4 + 44 + 4, replacement),
            };
            assert!(super::parse_compact_matrices(&mut reader, &section, &header).is_err());
            assert_eq!(reader.section_seeks, 2);
        }
    }

    fn compact_parse_keeps_coefficient_passes_sequential<E: TestCurve>() {
        let mut reader = RejectRelativeSeek(Cursor::new(E::ZKEY));
        super::read_zkey_for::<E, _>(&mut reader)
            .expect("compact fixture should parse without relative seeks");
    }

    fn section_position(bytes: &[u8], wanted: u32) -> usize {
        let sections = u32::from_le_bytes(bytes[8..12].try_into().expect("section count"));
        let mut cursor = 12;
        for _ in 0..sections {
            let id = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().expect("section id"));
            let length = u64::from_le_bytes(
                bytes[cursor + 4..cursor + 12]
                    .try_into()
                    .expect("section length"),
            ) as usize;
            let position = cursor + 12;
            if id == wanted {
                return position;
            }
            cursor = position + length;
        }
        panic!("fixture has no section {wanted}");
    }

    struct SecondPassMutation {
        cursor: Cursor<Vec<u8>>,
        section: u64,
        section_seeks: usize,
        mutation: (usize, u32),
    }

    impl Read for SecondPassMutation {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.cursor.read(buffer)
        }
    }

    impl Seek for SecondPassMutation {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            let new_position = self.cursor.seek(position)?;
            if new_position == self.section {
                self.section_seeks += 1;
                if self.section_seeks == 2 {
                    let (offset, value) = self.mutation;
                    self.cursor.get_mut()[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
            Ok(new_position)
        }
    }

    struct RejectRelativeSeek<R>(R);

    impl<R: Read> Read for RejectRelativeSeek<R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl<R: Seek> Seek for RejectRelativeSeek<R> {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            if matches!(position, SeekFrom::Current(32)) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "compact parsing must read rather than seek over coefficients",
                ));
            }
            self.0.seek(position)
        }
    }

    for_each_curve!(
        first_pass_rejects_an_invalid_matrix_index,
        second_pass_revalidates_coefficient_indices,
        second_pass_rejects_changed_row_counts_with_the_same_total_and_last_row,
        compact_parse_keeps_coefficient_passes_sequential,
    );
}
