//! C ABI marshalling and error handling.
//!
//! * Strings use NUL-terminated UTF-8. Free Rust outputs with [`curvy_string_free`].
//! * String arrays use one JSON array string.
//! * Byte buffers use `(ptr, len)`. Free Rust outputs with [`curvy_bytes_free`].
//! * Fallible calls return [`CurvyStatus`] and write through out-pointers, which
//!   [`guard`] sets to nothing before anything else happens. Read the current
//!   thread's error with [`curvy_last_error`] and [`curvy_last_error_code`].
//!
//! Entry points catch panics so they never unwind into C.

use std::cell::{Cell, RefCell};
use std::ffi::{CStr, CString, c_char};
use std::fmt::Display;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;

use zeroize::{Zeroize, Zeroizing};

/// Unwraps a fallible parse, or returns [`CurvyStatus::InvalidArgument`] with the
/// error's message from the enclosing closure. Malformed inputs return before
/// arithmetic and without invoking the process panic hook (`catch_unwind` runs
/// only after that hook).
macro_rules! checked {
    ($value:expr) => {
        match $value {
            Ok(value) => value,
            Err(error) => {
                $crate::abi::set_last_error(error.to_string());
                return $crate::abi::CurvyStatus::InvalidArgument;
            }
        }
    };
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CurvyStatus {
    Ok = 0,
    /// A Rust-side error; call `curvy_last_error` for the message.
    Error = 1,
    /// A null pointer, non-UTF-8 string, or malformed value arrived from the caller.
    InvalidArgument = 2,
    /// A handle was unknown, already freed, or of another object type.
    InvalidHandle = 3,
    /// Rust panicked; call `curvy_last_error`.
    Panic = 4,
}

/// Why the last call of this thread failed, set with [`curvy_last_error`].
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CurvyErrorCode {
    /// The last call succeeded.
    None = 0,
    /// A null or out-of-range pointer, a wrong length, or a value that does not parse.
    InvalidArgument = 1,
    /// An unknown, freed or wrong-type handle.
    UnknownHandle = 2,
    /// A refusal or failure with no code of its own.
    Other = 3,
    /// A recovery phrase without 24 words; the value is the count found.
    WordCount = 4,
    /// A word outside the English list; the value is its 1-based position.
    UnknownWord = 5,
    /// Every word is known and the checksum does not match.
    Checksum = 6,
    /// An account secret or `prf` output of all zeros.
    ZeroSecret = 7,
    /// The passkey opens another account than the expected one.
    OtherAccount = 8,
    /// A passkey blob or address record of a newer version; the value is its version byte.
    UnknownVersion = 9,
    /// The passkey blob is of another passkey, or was altered.
    UnwrapFailed = 10,
    /// The system generator failed.
    Randomness = 11,
    /// The view public key fails the FIPS 203 encapsulation key check.
    InvalidViewPublicKey = 12,
    /// An address record's `pkHash` is 0 or not below the scalar modulus.
    InvalidPkHash = 13,
    /// An address record of another length; the value is the length found.
    InvalidLength = 14,
    /// A spend without an input note.
    NoInputs = 15,
    /// The circuit has no input slot left.
    TooManyInputs = 16,
    /// The note is already an input.
    RepeatedInput = 17,
    /// The path does not lead from the note to the notes root.
    NoteNotUnderRoot = 18,
    /// Slot 3 is the protocol fee note's.
    FeeSlot = 19,
    /// Two output notes have one owner hash.
    RepeatedOwnerHash = 20,
    /// A note without an owner.
    NoOwner = 21,
    /// The outputs and the protocol fee do not add up to the inputs.
    Unbalanced = 22,
    /// The fee note is missing, is not of the protocol fee, or is set when the fee is 0.
    FeeNoteMismatch = 23,
    /// A slot's note and record do not go together; the value is the slot.
    RecordMismatch = 24,
    /// A withdrawal with output notes.
    WithdrawalHasOutputs = 25,
    /// A fee rate, amount, network fee or destination that no spend has.
    OutOfRange = 26,
    /// The note ids of a block are not held; the value is the block.
    MissingBlock = 27,
    /// The note ids are not those of the full block; the value is the block.
    WrongBlock = 28,
    /// The notes tree never had this many notes.
    UnknownCount = 29,
    /// The note is not under this root.
    UnknownLeaf = 30,
    /// A note id is 0.
    ZeroNoteId = 31,
    /// An unfinished block of 64 notes or more.
    UnfinishedBlock = 32,
    /// The notes tree is full.
    Full = 33,
    /// The opened output does not make the posted note id.
    NotPosted = 34,
    /// A note with this id was counted before.
    RepeatedNote = 35,
}

/// An owned byte buffer handed to the caller. Free with [`curvy_bytes_free`].
#[repr(C)]
pub struct CurvyBytes {
    pub ptr: *mut u8,
    pub len: usize,
}

impl CurvyBytes {
    pub fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
        }
    }

    /// Converts a vector to an exact-layout allocation for [`curvy_bytes_free`].
    /// An empty vector gives [`CurvyBytes::empty`].
    ///
    /// Outputs can carry private tree data. Boxing a vector with spare capacity
    /// shrinks it in place or reallocates, which may free an unwiped copy, so
    /// such vectors are copied into an exact-size buffer and wiped instead.
    pub fn from_vec(mut vec: Vec<u8>) -> Self {
        if vec.is_empty() {
            vec.zeroize();
            return Self::empty();
        }
        if vec.len() != vec.capacity() {
            let exact = vec.as_slice().to_vec();
            vec.zeroize();
            vec = exact;
        }
        debug_assert_eq!(vec.len(), vec.capacity());
        let boxed = vec.into_boxed_slice();
        let len = boxed.len();
        let ptr = Box::into_raw(boxed).cast::<u8>();
        Self { ptr, len }
    }
}

// Hosts can call in from thread-local destructors (C++ `thread_local` RAII,
// Swift teardown) after these slots are destroyed. `LocalKey::with` panics then,
// outside any `catch_unwind`, so every access uses `try_with` and drops the
// message instead.
/// The last failure of a thread.
struct LastError {
    message: Option<CString>,
    code: CurvyErrorCode,
    value: u64,
}

impl LastError {
    const NONE: Self = Self {
        message: None,
        code: CurvyErrorCode::None,
        value: 0,
    };
}

thread_local! {
    static GUARD_DEPTH: Cell<usize> = const { Cell::new(0) };
    static LAST_ERROR: RefCell<LastError> = const { RefCell::new(LastError::NONE) };
}

fn with_last_error(body: impl FnOnce(&mut LastError)) {
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            body(&mut slot);
        }
    });
}

fn read_last_error<T>(body: impl FnOnce(&LastError) -> T) -> Option<T> {
    LAST_ERROR
        .try_with(|slot| slot.try_borrow().ok().map(|slot| body(&slot)))
        .ok()
        .flatten()
}

/// Records a message and its code.
pub fn set_coded_error(code: CurvyErrorCode, value: u64, message: impl Into<String>) {
    let message = message.into();
    // A NUL inside an error message would truncate it; replace rather than drop.
    let sanitised = message.replace('\0', "\\0");
    with_last_error(|slot| {
        *slot = LastError {
            message: CString::new(sanitised).ok(),
            code,
            value,
        };
    });
}

/// Records a message without a code of its own: [`guard`] gives it the code of
/// the status it returns.
pub fn set_last_error(message: impl Into<String>) {
    set_coded_error(CurvyErrorCode::None, 0, message);
}

/// Records a coded failure and returns `status`.
pub fn refuse(
    status: CurvyStatus,
    code: CurvyErrorCode,
    value: u64,
    message: impl Display,
) -> CurvyStatus {
    set_coded_error(code, value, message.to_string());
    status
}

/// Returns this thread's last error, or null. Copy it before the next fallible call.
///
/// # Safety
/// The returned pointer is owned by Rust and must not be freed by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_last_error() -> *const c_char {
    read_last_error(|error| error.message.as_ref().map(|message| message.as_ptr()))
        .flatten()
        .unwrap_or(std::ptr::null())
}

/// Returns why this thread's last call failed, or `CurvyErrorCode_None` when it
/// succeeded. Read it before the next fallible call.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_last_error_code() -> CurvyErrorCode {
    read_last_error(|error| error.code).unwrap_or(CurvyErrorCode::None)
}

/// Returns the number that goes with `curvy_last_error_code`: a word count or
/// position, a version byte, a length, a note slot or a block. 0 for every other
/// code.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_last_error_value() -> u64 {
    read_last_error(|error| error.value).unwrap_or(0)
}

/// # Safety
/// `ptr` must have come from this library and not been freed already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: the caller guarantees `ptr` came from `CString::into_raw` in this
    // library and was not freed.
    unsafe { CString::from_raw(ptr) }
        .into_bytes_with_nul()
        .zeroize();
}

/// # Safety
/// `bytes` must have come from this library and not been freed already.
///
/// A zero length means no allocation was made.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bytes_free(bytes: CurvyBytes) {
    if bytes.ptr.is_null() || bytes.len == 0 {
        return;
    }
    // SAFETY: `from_vec` made this allocation as a boxed slice of `len` bytes,
    // and the caller guarantees it was not freed.
    let mut owned =
        unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(bytes.ptr, bytes.len)) };
    owned.zeroize();
}

// Failures

/// Why a call body failed; selects the returned status.
pub enum Failure {
    /// Malformed caller input: a null or non-UTF-8 pointer, or a value that does
    /// not parse. Returns [`CurvyStatus::InvalidArgument`].
    Invalid(String),
    /// Well-formed input the core rejected, or an internal failure. Returns
    /// [`CurvyStatus::Error`].
    Error(String),
    /// [`CurvyStatus::Error`] whose message and code are already recorded.
    Coded,
}

impl Failure {
    /// Records the message and returns the matching status.
    pub fn report(self) -> CurvyStatus {
        let (status, message) = match self {
            Self::Invalid(message) => (CurvyStatus::InvalidArgument, message),
            Self::Error(message) => (CurvyStatus::Error, message),
            Self::Coded => return CurvyStatus::Error,
        };
        set_last_error(message);
        status
    }
}

/// A malformed caller input.
pub fn invalid(message: impl Display) -> Failure {
    Failure::Invalid(message.to_string())
}

/// A core rejection or internal failure.
pub fn failed(error: impl Display) -> Failure {
    Failure::Error(error.to_string())
}

/// Rejects a null output pointer. Early returns outside [`guard`] use this too,
/// so callers never read a stale message.
pub fn null_output() -> CurvyStatus {
    set_last_error("null output pointer");
    CurvyStatus::InvalidArgument
}

/// The status of an object `*_free` call.
pub fn free_status(removed: bool) -> CurvyStatus {
    if removed {
        CurvyStatus::Ok
    } else {
        set_last_error("unknown, freed, or wrong-type handle");
        CurvyStatus::InvalidHandle
    }
}

// Input helpers

/// # Safety
/// `ptr` must be null or a valid NUL-terminated UTF-8 string.
pub unsafe fn str_in<'a>(ptr: *const c_char) -> Result<&'a str, CurvyStatus> {
    if ptr.is_null() {
        set_last_error("null string argument");
        return Err(CurvyStatus::InvalidArgument);
    }
    // SAFETY: `ptr` is not null, and the caller guarantees a NUL-terminated string.
    unsafe { CStr::from_ptr(ptr) }.to_str().map_err(|_| {
        set_last_error("string argument is not UTF-8");
        CurvyStatus::InvalidArgument
    })
}

/// # Safety
/// `ptr`/`len` must describe a readable region, or `ptr` may be null when `len` is 0.
pub unsafe fn bytes_in<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], CurvyStatus> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize || (ptr as usize).checked_add(len).is_none() {
        set_last_error("null or out-of-range byte buffer argument");
        return Err(CurvyStatus::InvalidArgument);
    }
    // SAFETY: `ptr` is not null and the range does not wrap or pass `isize::MAX`;
    // the caller guarantees `len` readable bytes for the call.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Parses the JSON string-array ABI.
///
/// # Safety
/// `ptr` must be null or a valid NUL-terminated UTF-8 string.
pub unsafe fn str_vec_in(ptr: *const c_char) -> Result<Zeroizing<Vec<String>>, CurvyStatus> {
    // SAFETY: the caller's contract is that of `str_in`.
    let json = unsafe { str_in(ptr) }?;
    serde_json::from_str(json).map(Zeroizing::new).map_err(|_| {
        set_last_error("expected a JSON array of strings");
        CurvyStatus::InvalidArgument
    })
}

// Output helpers

/// What an out-pointer holds before its call writes a result, and after a failed call.
pub trait Nothing {
    const NOTHING: Self;
}

impl Nothing for CurvyBytes {
    const NOTHING: Self = Self {
        ptr: std::ptr::null_mut(),
        len: 0,
    };
}

impl Nothing for *mut c_char {
    const NOTHING: Self = std::ptr::null_mut();
}

impl Nothing for u64 {
    const NOTHING: Self = 0;
}

impl Nothing for u32 {
    const NOTHING: Self = 0;
}

impl Nothing for i64 {
    const NOTHING: Self = 0;
}

impl Nothing for std::ffi::c_int {
    const NOTHING: Self = 0;
}

/// The out-pointers of one call. Each is null or points to writable storage.
pub trait Outputs: Copy {
    /// Writes nothing to each pointer that is not null.
    fn clear(self);

    /// Whether a required pointer is null.
    fn missing(self) -> bool;
}

impl Outputs for () {
    fn clear(self) {}

    fn missing(self) -> bool {
        false
    }
}

impl<T: Nothing> Outputs for *mut T {
    fn clear(self) {
        write_if_not_null(self, T::NOTHING);
    }

    fn missing(self) -> bool {
        self.is_null()
    }
}

impl<A: Outputs, B: Outputs> Outputs for (A, B) {
    fn clear(self) {
        self.0.clear();
        self.1.clear();
    }

    fn missing(self) -> bool {
        self.0.missing() || self.1.missing()
    }
}

impl<A: Outputs, B: Outputs, C: Outputs> Outputs for (A, B, C) {
    fn clear(self) {
        self.0.clear();
        self.1.clear();
        self.2.clear();
    }

    fn missing(self) -> bool {
        self.0.missing() || self.1.missing() || self.2.missing()
    }
}

/// An out-pointer to an array of `N` lengths.
#[derive(Clone, Copy)]
pub struct LengthsOut<const N: usize>(pub *mut usize);

impl<const N: usize> Outputs for LengthsOut<N> {
    fn clear(self) {
        if !self.0.is_null() {
            write_if_not_null(self.0.cast::<[usize; N]>(), [0; N]);
        }
    }

    fn missing(self) -> bool {
        self.0.is_null()
    }
}

fn write_if_not_null<T>(out: *mut T, value: T) -> bool {
    if out.is_null() {
        return false;
    }
    // SAFETY: an out-pointer that is not null points to writable storage for a
    // `T`, which every export requires of its caller. The write needs no
    // alignment.
    unsafe { std::ptr::write_unaligned(out, value) };
    true
}

/// Writes `value` to `out`. A null `out` is an invalid argument.
pub fn write_out<T>(out: *mut T, value: T) -> CurvyStatus {
    if write_if_not_null(out, value) {
        CurvyStatus::Ok
    } else {
        null_output()
    }
}

/// Hands a NUL-terminated buffer to the caller as a C string.
///
/// The length must equal the capacity: `CString` boxes the vector, and shrinking
/// spare capacity reallocates, leaving an unwiped copy in the freed block.
fn c_string_out(bytes: Vec<u8>, out: *mut *mut c_char) -> CurvyStatus {
    debug_assert_eq!(bytes.len(), bytes.capacity());
    match CString::from_vec_with_nul(bytes) {
        Ok(owned) => write_out(out, owned.into_raw()),
        Err(error) => {
            error.into_bytes().zeroize();
            set_last_error("result contained an interior NUL byte");
            CurvyStatus::Error
        }
    }
}

/// Copies `value` into an exact-size C string and wipes the original.
pub fn string_out(value: String, out: *mut *mut c_char) -> CurvyStatus {
    let value = Zeroizing::new(value);
    if out.is_null() {
        return null_output();
    }
    // `Vec::with_capacity` allocates exactly the requested capacity, so neither
    // these writes nor the `CString` conversion reallocate.
    let mut bytes = Vec::with_capacity(value.len() + 1);
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    c_string_out(bytes, out)
}

/// Counts serialized bytes without storing them.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Encodes a JSON string array. Outputs can carry private keys, so the JSON is
/// sized first and written once into the buffer handed to the caller: a growing
/// buffer would free partial copies without wiping them.
pub fn str_vec_out(values: Vec<String>, out: *mut *mut c_char) -> CurvyStatus {
    let values = Zeroizing::new(values);
    if out.is_null() {
        return null_output();
    }
    let mut size = ByteCount(0);
    if let Err(error) = serde_json::to_writer(&mut size, &*values) {
        set_last_error(format!("could not encode result array: {error}"));
        return CurvyStatus::Error;
    }
    let mut json = Zeroizing::new(Vec::with_capacity(size.0 + 1));
    if let Err(error) = serde_json::to_writer(&mut *json, &*values) {
        set_last_error(format!("could not encode result array: {error}"));
        return CurvyStatus::Error;
    }
    json.push(0);
    c_string_out(std::mem::take(&mut *json), out)
}

pub fn bytes_out(mut value: Vec<u8>, out: *mut CurvyBytes) -> CurvyStatus {
    if out.is_null() {
        value.zeroize();
        return null_output();
    }
    write_out(out, CurvyBytes::from_vec(value))
}

// A process hook is necessary because Rust runs it before catch_unwind. Chain
// the host hook outside our guarded calls; inside them, retain only a location.
// Hosts replacing the panic hook later must preserve this redaction behavior.
fn install_panic_hook() {
    let host_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // An inaccessible depth means thread teardown; redact rather than risk
        // forwarding a payload from a guarded call.
        if GUARD_DEPTH
            .try_with(|depth| depth.get() != 0)
            .unwrap_or(true)
        {
            let message = info.location().map_or_else(
                || "panic in curvy native core".to_string(),
                |location| {
                    format!(
                        "panic in curvy native core at {}:{}",
                        location.file(),
                        location.line()
                    )
                },
            );
            set_last_error(message);
        } else {
            host_hook(info);
        }
    }));
}

fn enter_guard() -> impl Drop {
    static HOOK: Once = Once::new();
    // `set_hook` panics on a panicking thread, e.g. a host `Drop` calling a free
    // during unwinding. Install on a later call instead.
    if !std::thread::panicking() {
        HOOK.call_once(install_panic_hook);
    }
    let _ = GUARD_DEPTH.try_with(|depth| depth.set(depth.get() + 1));
    struct ActiveGuard;
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            let _ = GUARD_DEPTH.try_with(|depth| depth.set(depth.get().saturating_sub(1)));
        }
    }
    ActiveGuard
}

/// Runs an export: invalidates the previous error, writes nothing to `outputs`,
/// refuses a null one, runs `body` and converts a panic into [`CurvyStatus::Panic`] without retaining
/// its payload. A failure that names no code gets the code of its status.
pub fn guard(outputs: impl Outputs, body: impl FnOnce() -> CurvyStatus) -> CurvyStatus {
    let status = catch_unwind(AssertUnwindSafe(|| {
        let _active = enter_guard();
        with_last_error(|error| *error = LastError::NONE);
        outputs.clear();
        if outputs.missing() {
            return null_output();
        }
        body()
    }))
    .unwrap_or(CurvyStatus::Panic);
    let default = match status {
        CurvyStatus::Ok => return status,
        CurvyStatus::InvalidArgument => CurvyErrorCode::InvalidArgument,
        CurvyStatus::InvalidHandle => CurvyErrorCode::UnknownHandle,
        CurvyStatus::Error | CurvyStatus::Panic => CurvyErrorCode::Other,
    };
    with_last_error(|error| {
        if error.code == CurvyErrorCode::None {
            error.code = default;
        }
    });
    status
}

#[cfg(feature = "bn254")]
/// Runs a predicate under [`guard`]. A failed or panicking predicate is false.
pub fn guard_bool(body: impl FnOnce() -> bool) -> std::ffi::c_int {
    let mut valid = false;
    let _ = guard((), || {
        valid = body();
        CurvyStatus::Ok
    });
    std::ffi::c_int::from(valid)
}

/// [`guard`] for bodies that leave early with `?` over a status.
pub fn guard_call(
    outputs: impl Outputs,
    body: impl FnOnce() -> Result<CurvyStatus, CurvyStatus>,
) -> CurvyStatus {
    guard(outputs, || body().unwrap_or_else(|status| status))
}

/// `guard` for call bodies that report a [`Failure`].
pub fn guard_result<T>(
    outputs: impl Outputs,
    body: impl FnOnce() -> Result<T, Failure>,
    finish: impl FnOnce(T) -> CurvyStatus,
) -> CurvyStatus {
    guard(outputs, || body().map_or_else(Failure::report, finish))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_impossible_slice_lengths_before_dereferencing() {
        let byte = 0_u8;
        // SAFETY: each call is refused before `bytes_in` reads anything.
        assert_eq!(
            // SAFETY: the length is refused before the pointer is used.
            unsafe { bytes_in(&byte, isize::MAX as usize + 1) },
            Err(CurvyStatus::InvalidArgument)
        );
        // SAFETY: as above.
        assert_eq!(
            // SAFETY: the range is refused before the pointer is used.
            unsafe { bytes_in(usize::MAX as *const u8, 2) },
            Err(CurvyStatus::InvalidArgument)
        );
        // SAFETY: a null pointer with length 0 is allowed.
        assert!(unsafe { bytes_in(std::ptr::null(), 0) }.unwrap().is_empty());
    }
    #[test]
    fn panic_payload_is_redacted_and_success_clears_the_error() {
        assert_eq!(guard((), || panic!("PRIVATE_SENTINEL")), CurvyStatus::Panic);
        assert_eq!(curvy_last_error_code(), CurvyErrorCode::Other);
        // SAFETY: a failed call leaves a NUL-terminated message.
        let message = unsafe { CStr::from_ptr(curvy_last_error()) }
            .to_str()
            .unwrap();
        assert!(message.contains("panic in curvy native core at"));
        assert!(!message.contains("PRIVATE_SENTINEL"));
        assert_eq!(guard((), || CurvyStatus::Ok), CurvyStatus::Ok);
        assert!(curvy_last_error().is_null());
        assert_eq!(curvy_last_error_code(), CurvyErrorCode::None);
    }
    #[test]
    fn string_outputs_are_exact_size_allocations() {
        let take = |status: CurvyStatus, out: *mut c_char| {
            assert_eq!(status, CurvyStatus::Ok);
            // SAFETY: `out` is a string this module just made.
            let owned = unsafe { CString::from_raw(out) };
            let bytes = owned.into_bytes_with_nul();
            // Exact capacity means no reallocation happened on the way out.
            assert_eq!(bytes.len(), bytes.capacity());
            String::from_utf8(bytes[..bytes.len() - 1].to_vec()).unwrap()
        };
        let values = vec!["0x01".repeat(40), String::new(), "a\"b".into()];
        let mut out = std::ptr::null_mut();
        let json = take(str_vec_out(values.clone(), &mut out), out);
        assert_eq!(json, serde_json::to_string(&values).unwrap());
        let json = take(string_out("x".repeat(1000), &mut out), out);
        assert_eq!(json, "x".repeat(1000));
        assert_eq!(
            str_vec_out(values, std::ptr::null_mut()),
            CurvyStatus::InvalidArgument
        );
        assert_eq!(string_out("a\0b".into(), &mut out), CurvyStatus::Error);
    }

    #[test]
    fn byte_outputs_keep_contents_with_or_without_spare_capacity() {
        for capacity in [0, 3, 64] {
            let mut value = Vec::with_capacity(capacity);
            value.extend_from_slice(&[7, 8, 9]);
            let mut out = CurvyBytes::empty();
            assert_eq!(bytes_out(value, &mut out), CurvyStatus::Ok);
            // SAFETY: `out` holds the three bytes `bytes_out` made, freed once.
            assert_eq!(
                // SAFETY: `out` holds `out.len` bytes until it is freed.
                unsafe { std::slice::from_raw_parts(out.ptr, out.len) },
                [7, 8, 9]
            );
            // SAFETY: as above.
            unsafe { curvy_bytes_free(out) };
        }
        let empty = CurvyBytes::from_vec(Vec::with_capacity(8));
        assert!(empty.ptr.is_null() && empty.len == 0);
    }
}
