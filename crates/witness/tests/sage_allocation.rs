//! A SAGE program's header counts do not size its buffers before the records
//! arrive.
//!
//! Keep this binary to one `#[test]`: the allocator watches every thread.
#![allow(unsafe_code)]
#![cfg(all(feature = "sage", any(feature = "bn254", feature = "bls12-381")))]
#![allow(deprecated)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use curvy_witness::sage::FieldSageGraph;
use curvy_witness::{GraphField, Limits, WitnessError};
use sha2::{Digest, Sha256};

static LARGEST: AtomicUsize = AtomicUsize::new(0);

struct Measuring;

// SAFETY: every method forwards to `System` with the caller's arguments.
unsafe impl GlobalAlloc for Measuring {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Measuring = Measuring;

/// A program header declaring a million instructions and no records, in a zstd
/// frame that does not state its content size.
fn truncated_program<F: GraphField>() -> Vec<u8> {
    let mut program = F::SAGE_PROGRAM_MAGIC.to_vec();
    program.extend_from_slice(&1_u32.to_le_bytes());
    program.extend_from_slice(&108_u32.to_le_bytes());
    program.extend_from_slice(&[0; 64]);
    // instructions, constants, outputs, mappings, inputs, signals, slots
    for count in [1_000_000_u32, 0, 1, 0, 1, 1, 1_000_000] {
        program.extend_from_slice(&count.to_le_bytes());
    }
    assert_eq!(program.len(), 108);

    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    // One last, raw block.
    let header = (program.len() as u32) << 3 | 1;
    frame.extend_from_slice(&header.to_le_bytes()[..3]);
    frame.extend_from_slice(&program);
    frame
}

fn check<F: GraphField>() {
    let frame = truncated_program::<F>();
    let digest: String = Sha256::digest(&frame)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    LARGEST.store(0, Ordering::SeqCst);
    let result = FieldSageGraph::<F>::from_compiled_bytes_with_limits(
        &frame,
        &digest,
        &"00".repeat(32),
        Limits::client(),
    );
    let largest = LARGEST.load(Ordering::SeqCst);

    assert!(
        matches!(result, Err(WitnessError::InvalidSageProgram("truncated"))),
        "{:?}",
        result.err()
    );
    assert!(
        largest <= 4 * 1024 * 1024,
        "allocated {largest} bytes at once"
    );
}

#[test]
fn a_truncated_program_reserves_little() {
    #[cfg(feature = "bn254")]
    check::<ark_bn254::Fr>();
    #[cfg(feature = "bls12-381")]
    check::<ark_bls12_381::Fr>();
}
