//! The resident prover over any curve `curvy-prover` supports: artifact
//! authentication, resource limits, the proof queue and external-memory
//! accounting. Each curve's `#[napi]` class wraps one [`Resident`] and forwards
//! to it.

use std::{fs::File, io::BufReader, marker::PhantomData, sync::Arc, time::Instant};

use curvy_prover::{
    CircomCurve, Groth16Prover, ResidentGroth16Prover,
    artifacts::manifest::ZkeyChunkManifest,
    artifacts::{BoundedReader, read_file_bounded, read_graph_file_bounded},
};
use curvy_witness::{FieldGraph, Limits, sage::FieldSageGraph};
use napi::{
    Env, Error, JsDeferred, Result, Status, Task,
    bindgen_prelude::{Either, Object, ToNapiValue, TypeName},
};
use rayon::ThreadPoolBuilder;
use zeroize::Zeroizing;

use crate::{
    ProofResult, ResidentProverOptions, closed_error, elapsed_ms,
    input::{Packed, option_in_range},
    native_error,
    queue::{self, Rejection, SerialQueue},
};

/// What a prover reports about itself, snapshotted at load so it stays readable
/// after `close()`.
pub struct ProverInfo {
    pub(crate) artifact_load_ms: f64,
    pub(crate) artifact_initialization_ms: f64,
    pub(crate) num_constraints: u32,
    pub(crate) num_public: u32,
    pub(crate) mode: String,
    pub(crate) profile: String,
    pub(crate) witness_backend: String,
    pub(crate) verifying_key_digest: String,
    pub(crate) r1cs_sha256: String,
}

/// A loaded key and graph over the pairing `E`, a Rayon pool and a bounded
/// proof queue.
pub struct Resident<E: CircomCurve> {
    /// `None` after `close()`. Accepted proofs hold their own references, so
    /// the key is freed when the last of them completes.
    prover: Option<Arc<ResidentGroth16Prover<E>>>,
    /// Owns the Rayon pool and releases it once closed and idle.
    proof_queue: Arc<SerialQueue<ProofJob<E>>>,
    threads: u32,
    /// Approximate resident key size: the authenticated zkey's length.
    key_bytes: i64,
    /// Bytes currently reported to V8 as external memory.
    reported_external_memory: i64,
    info: ProverInfo,
}

impl<E: CircomCurve> Resident<E> {
    /// Authenticate and load both artifacts, then start the pool and queue.
    ///
    /// The options are checked in this order: threads, queue size, the Rayon
    /// pool, the zkey file, the manifest pair, the compiled-program pair, the
    /// graph file; then the key and graph are parsed on the pool.
    pub(crate) fn initialize(options: ResidentProverOptions) -> Result<Self> {
        let threads = option_in_range(options.threads, "threads", 1, 64, 1)?;
        let queue_capacity =
            option_in_range(options.max_pending_proofs, "maxPendingProofs", 1, 64, 8)?;
        let limits = if options.batch_profile.unwrap_or(false) {
            Limits::batch_prover()
        } else {
            Limits::client()
        };
        let thread_pool = ThreadPoolBuilder::new()
            .num_threads(threads as usize)
            .thread_name(|index| format!("curvy-resident-prover-{index}"))
            .build()
            .map_err(|error| native_error("create prover thread pool", error))?;

        let load_started = Instant::now();
        let zkey =
            File::open(&options.zkey_path).map_err(|error| native_error("open zkey", error))?;
        let zkey_metadata = zkey
            .metadata()
            .map_err(|error| native_error("stat zkey", error))?;
        if !zkey_metadata.is_file() {
            return Err(Error::new(
                Status::InvalidArg,
                "zkey must be a regular file",
            ));
        }
        let key_bytes = i64::try_from(zkey_metadata.len()).unwrap_or(i64::MAX);
        let mut zkey = BufReader::new(
            BoundedReader::new(zkey, 4 * 1024 * 1024 * 1024)
                .map_err(|error| native_error("bound zkey", error))?,
        );
        let manifest = match (&options.zkey_manifest_path, &options.zkey_manifest_sha256) {
            (Some(path), Some(pin)) => Some(
                ZkeyChunkManifest::from_bytes(
                    &read_file_bounded(path, 4 * 1024 * 1024)
                        .map_err(|error| native_error("read zkey manifest", error))?,
                    pin,
                    &options.zkey_sha256,
                )
                .map_err(|error| native_error("authenticate zkey manifest", error))?,
            ),
            (None, None) => None,
            _ => {
                return Err(Error::new(
                    Status::InvalidArg,
                    "zkeyManifestPath and zkeyManifestSha256 must be supplied together",
                ));
            }
        };
        let compiled = match (&options.sage_program_path, &options.sage_program_sha256) {
            (Some(path), Some(_)) => Some(
                read_file_bounded(path, limits.sage_program_bytes)
                    .map_err(|error| native_error("read SAGE program", error))?,
            ),
            (None, None) => None,
            _ => {
                return Err(Error::new(
                    Status::InvalidArg,
                    "sageProgramPath and sageProgramSha256 must be supplied together",
                ));
            }
        };
        let witness_graph = if compiled.is_none() {
            let path = options.witness_graph_path.as_ref().ok_or_else(|| {
                Error::new(
                    Status::InvalidArg,
                    "witnessGraphPath is required without a compiled SAGE program",
                )
            })?;
            read_graph_file_bounded(path, limits)
                .map_err(|error| native_error("read witness graph", error))?
        } else {
            Vec::new()
        };
        let artifact_load_ms = elapsed_ms(load_started);

        let initialization_started = Instant::now();
        let prover = thread_pool.install(|| -> Result<ResidentGroth16Prover<E>> {
            let prover = match &manifest {
                Some(manifest) => {
                    Groth16Prover::<E>::from_zkey_manifest_reader(&mut zkey, manifest)
                        .map_err(|error| native_error("load manifest-authenticated zkey", error))?
                }
                None => Groth16Prover::<E>::from_zkey_reader(&mut zkey, &options.zkey_sha256)
                    .map_err(|error| native_error("load zkey", error))?,
            };
            let resident = if let Some(program) = &compiled {
                ResidentGroth16Prover::<E>::from_compiled_sage(
                    prover,
                    program,
                    options
                        .sage_program_sha256
                        .as_deref()
                        .expect("validated SAGE digest"),
                    &options.witness_graph_sha256,
                    limits,
                )
            } else if options.use_sage.unwrap_or(false) {
                let graph = FieldSageGraph::<E::ScalarField>::from_bytes_with_limits(
                    &witness_graph,
                    &options.witness_graph_sha256,
                    limits,
                )
                .map_err(|error| native_error("compile SAGE graph", error))?;
                ResidentGroth16Prover::<E>::with_sage(prover, graph)
            } else {
                let graph = FieldGraph::<E::ScalarField>::from_bytes_with_limits(
                    &witness_graph,
                    &options.witness_graph_sha256,
                    limits,
                )
                .map_err(|error| native_error("load witness graph", error))?;
                ResidentGroth16Prover::<E>::with_graph(prover, graph)
            };
            resident.map_err(|error| native_error("initialize native prover", error))
        })?;
        let artifact_initialization_ms = elapsed_ms(initialization_started);

        let info = ProverInfo {
            artifact_load_ms,
            artifact_initialization_ms,
            num_constraints: prover.num_constraints() as u32,
            num_public: prover.num_public() as u32,
            mode: prover.mode().as_str().to_owned(),
            profile: prover.profile().to_owned(),
            witness_backend: prover.witness_backend().to_owned(),
            verifying_key_digest: prover.verifying_key_digest(),
            r1cs_sha256: prover
                .r1cs_sha256()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        };
        let threads = thread_pool.current_num_threads() as u32;
        let proof_queue =
            SerialQueue::new(thread_pool, queue_capacity as usize, ProofJob::<E>::run);
        Ok(Self {
            prover: Some(Arc::new(prover)),
            proof_queue,
            threads,
            key_bytes,
            reported_external_memory: 0,
            info,
        })
    }

    /// Tell V8 about the resident key so its GC pressure reflects the native
    /// allocation. Advisory: a failed adjustment leaves nothing to undo.
    pub(crate) fn report_external_memory(&mut self, env: &Env) {
        if self.reported_external_memory == 0 && env.adjust_external_memory(self.key_bytes).is_ok()
        {
            self.reported_external_memory = self.key_bytes;
        }
    }

    pub(crate) fn release_external_memory(&mut self, env: &Env) {
        let reported = std::mem::take(&mut self.reported_external_memory);
        if reported != 0 {
            let _ = env.adjust_external_memory(-reported);
        }
    }

    fn open(&self) -> Result<&Arc<ResidentGroth16Prover<E>>> {
        self.prover.as_ref().ok_or_else(closed_error)
    }

    pub(crate) fn info(&self) -> &ProverInfo {
        &self.info
    }

    pub(crate) fn threads(&self) -> u32 {
        self.threads
    }

    /// True once `close()` has been called.
    pub(crate) fn closed(&self) -> bool {
        self.prover.is_none()
    }

    /// Queue one proof. A closed prover, an input that is an error or over 16 MiB,
    /// and a full queue each reject the returned promise.
    pub(crate) fn prove<'env>(
        &self,
        env: &'env Env,
        input_json: Result<Zeroizing<String>>,
    ) -> Result<Object<'env>> {
        let (deferred, promise) = env.create_deferred::<ProofResult, ProofResolver>()?;
        let prover = match self.open() {
            Ok(prover) => Arc::clone(prover),
            Err(error) => {
                deferred.reject(error);
                return Ok(promise);
            }
        };
        let input_json = match input_json.and_then(within_input_limit) {
            Ok(input_json) => input_json,
            Err(error) => {
                deferred.reject(error);
                return Ok(promise);
            }
        };
        let job = ProofJob {
            prover,
            input_json,
            deferred,
        };
        if let Err((job, rejection)) = self.proof_queue.submit(job) {
            job.deferred.reject(match rejection {
                Rejection::Full => Error::new(Status::QueueFull, "resident prover queue is full"),
                Rejection::Closed => closed_error(),
            });
        }
        Ok(promise)
    }

    /// Stop accepting proofs and release the key and worker pool once the
    /// accepted proofs have finished. The promise resolves at that point.
    pub(crate) fn close<'env>(&mut self, env: &'env Env) -> Result<Object<'env>> {
        let (deferred, promise) = env.create_deferred::<(), fn(Env) -> Result<()>>()?;
        // An idle prover's key is freed here; otherwise the last running
        // proof frees it on its worker before the queue releases the pool.
        self.prover = None;
        self.release_external_memory(env);
        self.proof_queue
            .close(Box::new(move || deferred.resolve(|_| Ok(()))));
        Ok(promise)
    }
}

/// The circuit input of a call that takes JSON as a string or as UTF-8 bytes.
/// The copy made here is erased with the job.
pub(crate) fn circuit_input(input: Either<String, Packed>) -> Result<Zeroizing<String>> {
    match input {
        Either::A(text) => Ok(Zeroizing::new(text)),
        Either::B(bytes) => {
            if bytes.len() > Limits::client().input_json_bytes {
                return Err(input_too_large());
            }
            std::str::from_utf8(&bytes)
                .map(|text| Zeroizing::new(text.to_owned()))
                .map_err(|_| Error::new(Status::InvalidArg, "proof input is not UTF-8"))
        }
    }
}

fn within_input_limit(input_json: Zeroizing<String>) -> Result<Zeroizing<String>> {
    if input_json.len() > Limits::client().input_json_bytes {
        return Err(input_too_large());
    }
    Ok(input_json)
}

fn input_too_large() -> Error {
    Error::new(Status::InvalidArg, "proof input JSON exceeds 16 MiB")
}

type ProofResolver = Box<dyn FnOnce(Env) -> Result<ProofResult> + Send>;

struct ProofJob<E: CircomCurve> {
    prover: Arc<ResidentGroth16Prover<E>>,
    input_json: Zeroizing<String>,
    deferred: JsDeferred<ProofResult, ProofResolver>,
}

impl<E: CircomCurve> ProofJob<E> {
    fn run(self) -> queue::Completion {
        let Self {
            prover,
            input_json,
            deferred,
        } = self;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let witness_started = Instant::now();
            let assignment = Zeroizing::new(
                prover
                    .calculate_witness_json(&input_json)
                    .map_err(|error| native_error("calculate witness", error))?,
            );
            let witness_calculation_ms = elapsed_ms(witness_started);

            let proof_started = Instant::now();
            let proof = prover
                .prove_assignment(&assignment)
                .map_err(|error| native_error("generate proof", error))?;
            let proof_generation_ms = elapsed_ms(proof_started);

            Ok(ProofResult {
                proof_json: proof.proof_json,
                public_signals_json: proof.public_signals_json,
                witness_calculation_ms,
                proof_generation_ms,
            })
        }))
        .unwrap_or_else(|_| {
            Err(Error::new(
                Status::GenericFailure,
                "proof computation panicked",
            ))
        });
        // Free the private input and this job's key reference on the worker,
        // before the queue can report a closed prover as released.
        drop(input_json);
        drop(prover);
        Box::new(move || match result {
            Ok(output) => deferred.resolve(Box::new(move |_| Ok(output))),
            Err(error) => deferred.reject(error),
        })
    }
}

/// A `#[napi]` class that owns one [`Resident`].
pub trait ResidentClass: Sized + Send + ToNapiValue + TypeName + 'static {
    type Curve: CircomCurve;

    fn from_resident(resident: Resident<Self::Curve>) -> Self;

    fn resident_mut(&mut self) -> &mut Resident<Self::Curve>;
}

/// Authenticates and parses the artifacts on a native task instead of the
/// JavaScript event loop, and resolves to the class instance.
pub struct InitializeTask<C: ResidentClass> {
    options: Option<ResidentProverOptions>,
    class: PhantomData<fn() -> C>,
}

impl<C: ResidentClass> InitializeTask<C> {
    pub(crate) fn new(options: ResidentProverOptions) -> Self {
        Self {
            options: Some(options),
            class: PhantomData,
        }
    }
}

impl<C: ResidentClass> Task for InitializeTask<C> {
    type Output = C;
    type JsValue = C;

    /// Runs inside napi's `extern "C"` execute callback, where an unwind
    /// would abort the process, so panics become a rejection here.
    fn compute(&mut self) -> Result<Self::Output> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let options = self
                .options
                .take()
                .expect("N-API initialization task is computed only once");
            Resident::<C::Curve>::initialize(options).map(C::from_resident)
        }))
        .unwrap_or_else(|_| {
            Err(Error::new(
                Status::GenericFailure,
                "native prover initialization panicked",
            ))
        })
    }

    fn resolve(&mut self, env: Env, mut output: Self::Output) -> Result<Self::JsValue> {
        output.resident_mut().report_external_memory(&env);
        Ok(output)
    }
}
