//! The BLS12-381 exports: the resident prover and the calldata binding. Field
//! elements cross the boundary canonical: a decimal has no sign or leading zero
//! and is below the scalar-field modulus, a packed element is below it too, and
//! nothing is reduced.

use curvy_core::bls12_381::Fr;
use curvy_prover::bls12_381::Bls12_381;
use napi::Result;
use napi::{
    Env,
    bindgen_prelude::{AsyncTask, Either, Object, ObjectFinalize},
};
use napi_derive::napi;

use crate::{
    ResidentProverOptions,
    calldata::{CalldataBinding, calldata_json, calldata_packed},
    input::Packed,
    resident::{InitializeTask, Resident, ResidentClass, circuit_input},
};

/// HAWK resident prover over BLS12-381. Circuit identity and dimensions come
/// only from the authenticated witness graph and zkey: a snarkjs BLS12-381
/// Groth16 key and a witness graph, SIGNET or compiled SAGE, over the BLS12-381
/// scalar field. A BN254 key or graph is refused.
#[napi(custom_finalize)]
pub struct Bls12381ResidentProver {
    resident: Resident<Bls12_381>,
}

#[napi]
impl Bls12381ResidentProver {
    #[napi(constructor, catch_unwind)]
    pub fn new(env: Env, options: ResidentProverOptions) -> Result<Self> {
        let mut resident = Resident::initialize(options)?;
        resident.report_external_memory(&env);
        Ok(Self { resident })
    }

    /// Authenticate and parse both artifacts on a native task instead of the
    /// JavaScript event loop. The constructor is available when deliberately
    /// synchronous startup is preferable.
    #[napi(ts_return_type = "Promise<Bls12381ResidentProver>", catch_unwind)]
    pub fn create(
        options: ResidentProverOptions,
    ) -> AsyncTask<InitializeTask<Bls12381ResidentProver>> {
        AsyncTask::new(InitializeTask::new(options))
    }

    #[napi(getter)]
    pub fn artifact_load_ms(&self) -> f64 {
        self.resident.info().artifact_load_ms
    }

    #[napi(getter)]
    pub fn artifact_initialization_ms(&self) -> f64 {
        self.resident.info().artifact_initialization_ms
    }

    #[napi(getter)]
    pub fn num_constraints(&self) -> u32 {
        self.resident.info().num_constraints
    }

    #[napi(getter)]
    pub fn num_public(&self) -> u32 {
        self.resident.info().num_public
    }

    #[napi(getter)]
    pub fn threads(&self) -> u32 {
        self.resident.threads()
    }

    #[napi(getter)]
    pub fn mode(&self) -> String {
        self.resident.info().mode.clone()
    }

    #[napi(getter)]
    pub fn profile(&self) -> String {
        self.resident.info().profile.clone()
    }

    #[napi(getter)]
    pub fn witness_backend(&self) -> String {
        self.resident.info().witness_backend.clone()
    }

    /// SHA-256 of the loaded key's verifying key. Compare it against the
    /// deployed verifier before submitting proofs.
    #[napi(getter, js_name = "verifyingKeyDigest")]
    pub fn verifying_key_digest(&self) -> String {
        self.resident.info().verifying_key_digest.clone()
    }

    #[napi(getter, js_name = "r1csSha256")]
    pub fn r1cs_sha256(&self) -> String {
        self.resident.info().r1cs_sha256.clone()
    }

    /// True once `close()` has been called.
    #[napi(getter, catch_unwind)]
    pub fn closed(&self) -> bool {
        self.resident.closed()
    }

    /// Prove one circuit input, JSON as a string or as UTF-8 bytes. An input that
    /// holds a secret belongs in a `Buffer`, which the caller erases with
    /// `fill(0)` once this returns; a string cannot be erased.
    #[napi(
        ts_args_type = "inputJson: string | Buffer",
        ts_return_type = "Promise<ProofResult>",
        catch_unwind
    )]
    pub fn prove<'env>(
        &self,
        env: &'env Env,
        input_json: Either<String, Packed>,
    ) -> Result<Object<'env>> {
        self.resident.prove(env, circuit_input(input_json))
    }

    /// Stop accepting proofs and release the native key and worker pool.
    /// Proofs accepted before `close()` still settle normally; the promise
    /// resolves once the last of them has finished and both are freed. Later
    /// `prove()` calls reject with `prover is closed`; metadata getters keep
    /// returning the values captured at load. Repeated calls are no-ops that
    /// resolve at the same point.
    #[napi(ts_return_type = "Promise<void>", catch_unwind)]
    pub fn close<'env>(&mut self, env: &'env Env) -> Result<Object<'env>> {
        self.resident.close(env)
    }
}

impl ObjectFinalize for Bls12381ResidentProver {
    /// Without `close()`, accepted proofs still run to completion; only the
    /// V8 accounting is returned here.
    fn finalize(mut self, env: Env) -> Result<()> {
        self.resident.release_external_memory(&env);
        Ok(())
    }
}

impl ResidentClass for Bls12381ResidentProver {
    type Curve = Bls12_381;

    fn from_resident(resident: Resident<Bls12_381>) -> Self {
        Self { resident }
    }

    fn resident_mut(&mut self) -> &mut Resident<Bls12_381> {
        &mut self.resident
    }
}

/// Bind calldata words the way the pool's circuits and contract do: `commitment` is the Poseidon chain over the words, `x` is
/// `keccak256(words ‖ commitment) mod r` and `y` the words evaluated at `x`,
/// with `r` the BLS12-381 scalar modulus. `wordsJson` is a JSON array of at
/// most 8,192 canonical decimal strings, each below `r`.
#[napi(js_name = "bls12381BindCalldata", catch_unwind)]
pub fn bls12_381_bind_calldata(words_json: String) -> Result<CalldataBinding> {
    calldata_json::<Fr>(&words_json, "bls12381BindCalldataPacked")
}

/// Packed counterpart to `bls12381BindCalldata`. Each word is a canonical
/// 32-byte big-endian BLS12-381 scalar-field element.
#[napi(js_name = "bls12381BindCalldataPacked", catch_unwind)]
pub fn bls12_381_bind_calldata_packed(
    #[napi(ts_arg_type = "Buffer")] words: Packed,
) -> Result<CalldataBinding> {
    calldata_packed::<Fr>(&words)
}
