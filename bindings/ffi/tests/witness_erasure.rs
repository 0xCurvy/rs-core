//! A witness is private: the calls that evaluate one free no memory that still
//! holds a value of it, once their output is freed. This test is the only one in
//! its binary, since its allocator searches every block of the process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::{CString, c_char};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use curvy_ffi::*;
use sha2::{Digest, Sha256};

/// The product of the two inputs, which no input holds: 10^30 + 7 times 10^30 + 9.
const DECIMAL: &str = "1000000000000000000000000000016000000000000000000000000000063";

static SEARCHING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);
static PATTERN: OnceLock<Vec<u8>> = OnceLock::new();

struct Searching;

// SAFETY: every call is that of the system allocator; `dealloc` only reads the
// block before it frees it.
unsafe impl GlobalAlloc for Searching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is that of `System`. Zeroed blocks keep
        // the search from reading uninitialised memory.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if SEARCHING.load(Ordering::SeqCst)
            && let Some(pattern) = PATTERN.get()
        {
            // SAFETY: `ptr` holds `layout.size()` bytes until the call below.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(pattern.len()).any(|window| window == pattern) {
                FOUND.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: the caller's contract is that of `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

/// A BLS12-381 graph of `c = a * b`, whose assignment is `[1, c, a, b]`.
fn multiplier_graph() -> Vec<u8> {
    let fnv1a = |name: &str| {
        name.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01B3)
        })
    };
    let mut graph = b"CVYWIT01".to_vec();
    graph.extend(1_u16.to_le_bytes());
    graph.extend(2_u16.to_le_bytes());
    graph.extend(64_u32.to_le_bytes());
    graph.extend([0; 32]);
    for count in [4_u32, 4, 2, 3] {
        graph.extend(count.to_le_bytes());
    }
    for input in 0_u32..=2 {
        graph.push(0);
        graph.extend(input.to_le_bytes());
    }
    graph.extend([2, 0]);
    graph.extend(1_u32.to_le_bytes());
    graph.extend(2_u32.to_le_bytes());
    for signal in [0_u32, 3, 1, 2] {
        graph.extend(signal.to_le_bytes());
    }
    for (name, signal) in [("a", 1_u32), ("b", 2_u32)] {
        graph.extend(fnv1a(name).to_le_bytes());
        graph.extend(signal.to_le_bytes());
        graph.extend(1_u32.to_le_bytes());
    }
    graph
}

/// The number of blocks freed with `pattern` in them while `body` runs.
fn residue(body: impl FnOnce()) -> usize {
    FOUND.store(0, Ordering::SeqCst);
    SEARCHING.store(true, Ordering::SeqCst);
    body();
    SEARCHING.store(false, Ordering::SeqCst);
    FOUND.load(Ordering::SeqCst)
}

#[test]
fn evaluating_a_witness_frees_no_copy_of_it() {
    PATTERN.set(DECIMAL.as_bytes().to_vec()).unwrap();
    let graph = multiplier_graph();
    let sha = Sha256::digest(&graph)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let sha = CString::new(sha).unwrap();
    let mut handle = 0;
    // SAFETY: the graph and its digest are live for the call.
    let status = unsafe {
        curvy_bls12_381_witness_graph_new(
            graph.as_ptr(),
            graph.len(),
            sha.as_ptr(),
            false,
            &mut handle,
        )
    };
    assert_eq!(status, CurvyStatus::Ok);
    let input = CString::new(
        r#"{"a":"1000000000000000000000000000007","b":"1000000000000000000000000000009"}"#,
    )
    .unwrap();

    let mut held = false;
    let found = residue(|| {
        let mut out: *mut c_char = std::ptr::null_mut();
        // SAFETY: `input` is live and `out` is writable.
        let status =
            unsafe { curvy_bls12_381_witness_graph_calculate(handle, input.as_ptr(), &mut out) };
        assert_eq!(status, CurvyStatus::Ok);
        // SAFETY: a successful call wrote a string, freed once.
        unsafe {
            held = std::ffi::CStr::from_ptr(out)
                .to_str()
                .unwrap()
                .contains(DECIMAL);
            curvy_string_free(out);
        }
    });
    assert!(held, "the assignment does not hold the product");
    assert_eq!(found, 0, "the decimal form left copies of the witness");
    assert_eq!(curvy_bls12_381_witness_graph_free(handle), CurvyStatus::Ok);
}
