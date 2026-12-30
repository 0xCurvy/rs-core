//! Bit, shift, modulus and division operations free no heap block that still
//! holds a secret witness value.
//!
//! Keep this binary to one `#[test]`: the allocator watches every thread.
#![allow(unsafe_code)]
#![allow(deprecated)]
#![cfg(any(feature = "bn254", feature = "bls12-381"))]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use curvy_witness::{FieldGraph, FieldWorkspace, GraphField, wire};
use sha2::{Digest, Sha256};

/// The secret as little-endian bytes, also its decimal input below.
const SECRET: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf1, 0x02,
    0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe1, 0xf2, 0x03,
];

static WATCHING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);

struct Scanning;

// SAFETY: every method forwards to `System` with the caller's arguments.
// `dealloc` reads the block before it is released, and `realloc` keeps the
// default, which goes through `alloc` and `dealloc`.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: zeroed, so that the scan never reads uninitialized bytes.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::SeqCst) {
            // SAFETY: the block is live for `layout.size()` bytes, all of
            // them written by `alloc` above.
            let block = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            if block.windows(32).any(|window| window == SECRET) {
                FOUND.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

fn found(work: impl FnOnce()) -> usize {
    FOUND.store(0, Ordering::SeqCst);
    WATCHING.store(true, Ordering::SeqCst);
    work();
    WATCHING.store(false, Ordering::SeqCst);
    FOUND.load(Ordering::SeqCst)
}

/// `secret op 5` for every operation that works on the integer form.
fn graph<F: GraphField>() -> Vec<u8> {
    let operations = [
        wire::SHL,
        wire::SHR,
        wire::BIT_AND,
        wire::BIT_OR,
        wire::BIT_XOR,
        wire::MOD,
        wire::INTEGER_DIV,
    ];
    let nodes = 3 + operations.len() as u32;
    let mut bytes = b"SIGNET01".to_vec();
    bytes.extend_from_slice(&1_u16.to_le_bytes());
    bytes.extend_from_slice(&F::FIELD_ID.to_le_bytes());
    bytes.extend_from_slice(&64_u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 32]);
    for count in [nodes, 2, 1, 2] {
        bytes.extend_from_slice(&count.to_le_bytes());
    }
    for input in 0_u32..2 {
        bytes.push(0);
        bytes.extend_from_slice(&input.to_le_bytes());
    }
    bytes.push(1);
    let mut five = [0_u8; 32];
    five[0] = 5;
    bytes.extend_from_slice(&five);
    for operation in operations {
        bytes.extend_from_slice(&[2, operation]);
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());
    }
    for signal in [0_u32, 3] {
        bytes.extend_from_slice(&signal.to_le_bytes());
    }
    let hash = (0xCBF29CE484222325_u64 ^ u64::from(b'x')).wrapping_mul(0x100000001B3);
    bytes.extend_from_slice(&hash.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes
}

fn check<F: GraphField>() {
    let bytes = graph::<F>();
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let graph = FieldGraph::<F>::from_bytes(&bytes, &digest).unwrap();
    let input = format!(
        r#"{{"x":"{}"}}"#,
        num_bigint::BigUint::from_bytes_le(&SECRET)
    );
    let mut workspace = FieldWorkspace::<F>::new(1 << 20);
    let evaluation = found(|| {
        graph
            .with_witness_json(&input, &mut workspace, |assignment| assignment.len())
            .unwrap();
    });
    assert_eq!(evaluation, 0);
}

#[test]
fn integer_operations_leave_no_secret_in_freed_memory() {
    assert_eq!(found(|| drop(std::hint::black_box(SECRET.to_vec()))), 1);
    #[cfg(feature = "bn254")]
    check::<ark_bn254::Fr>();
    #[cfg(feature = "bls12-381")]
    check::<ark_bls12_381::Fr>();
}
