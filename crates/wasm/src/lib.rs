#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;

mod account_secret;
#[cfg(feature = "bls12-381")]
pub mod bls12_381;
#[cfg(feature = "bn254")]
mod bn254;
mod common;
mod mlkem_delivery;

#[cfg(feature = "bn254")]
#[allow(deprecated)]
pub use bn254::*;

// Threaded builds export `initThreadPool(n)` - call it once (after `init()`)
// on a cross-origin-isolated page before scans or bulk tree construction.
#[cfg(feature = "wasm-threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
