//! A global allocator that looks for a secret in every block that is freed.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static PATTERNS: OnceLock<Vec<[u8; 32]>> = OnceLock::new();
static WATCHING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);

pub struct Scanning;

// SAFETY: every method forwards to `System` with the caller's arguments.
// `dealloc` reads the block before it is released, and `realloc` keeps the
// default, which goes through `alloc` and `dealloc`.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: zeroed, so that the scan never reads uninitialized bytes.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::SeqCst)
            && let Some(patterns) = PATTERNS.get()
        {
            // SAFETY: the block is live for `layout.size()` bytes, all of
            // them written by `alloc` above.
            let block = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            if block
                .windows(32)
                .any(|window| patterns.iter().any(|pattern| window == pattern))
            {
                FOUND.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(pointer, layout) }
    }
}

/// The byte strings to look for; set once.
pub fn set_patterns(patterns: Vec<[u8; 32]>) {
    PATTERNS.set(patterns).expect("patterns are set once");
}

/// Freed blocks that still held a pattern while `work` ran.
pub fn freed_with_secret(work: impl FnOnce()) -> usize {
    FOUND.store(0, Ordering::SeqCst);
    WATCHING.store(true, Ordering::SeqCst);
    work();
    WATCHING.store(false, Ordering::SeqCst);
    FOUND.load(Ordering::SeqCst)
}
