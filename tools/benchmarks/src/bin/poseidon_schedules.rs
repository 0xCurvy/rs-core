//! Release-mode A/B harness for the direct and optimized Poseidon schedules.
//! Build once normally and once with `--features poseidon-optimized`.
//!
//! ```text
//! poseidon_schedules [--field bn254|bls12-381] [--cold-only | ITERATIONS [SAMPLES]]
//! ```
//!
//! `--field` selects the hash and defaults to `bn254`. `--cold-only` times the
//! first hash, which includes parameter decoding, and exits. Otherwise each
//! arity reports the per-hash time over `SAMPLES` runs of `ITERATIONS` hashes
//! (defaults 10000 and 7).
#![allow(deprecated)]

use std::{env, fmt::Debug, hint::black_box, ops::AddAssign, time::Instant};

use ark_bn254::Fr as Bn254Fr;
use curvy_core::{
    poseidon::poseidon as poseidon_bn254,
    poseidon_bls12_381::{Fr as Bls12381Fr, poseidon as poseidon_bls12_381},
};

fn main() {
    let mut field = "bn254".to_owned();
    let mut cold_only = false;
    let mut positional = Vec::new();
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--field" => field = arguments.next().expect("--field requires a field name"),
            "--cold-only" => cold_only = true,
            _ => positional.push(argument),
        }
    }
    let iterations = if cold_only {
        1
    } else {
        argument(&positional, 0, 10_000)
    };
    let samples = if cold_only {
        1
    } else {
        argument(&positional, 1, 7)
    };
    assert!(iterations != 0 && samples != 0);

    match field.as_str() {
        "bn254" => run(
            &field,
            cold_only,
            iterations,
            samples,
            poseidon_bn254,
            Bn254Fr::from,
        ),
        "bls12-381" => run(
            &field,
            cold_only,
            iterations,
            samples,
            poseidon_bls12_381,
            Bls12381Fr::from,
        ),
        other => panic!("unknown field {other}; expected bn254 or bls12-381"),
    }
}

fn run<F: Copy + Debug + AddAssign>(
    field: &str,
    cold_only: bool,
    iterations: usize,
    samples: usize,
    hash: fn(&[F]) -> F,
    from_u64: fn(u64) -> F,
) {
    let cold_started = Instant::now();
    let cold_digest = hash(black_box(&[from_u64(1), from_u64(2)]));
    let cold_init_us = cold_started.elapsed().as_secs_f64() * 1_000_000.0;
    println!(
        "field={field}, schedule={}, iterations={iterations}, samples={samples}, cold_init_us={cold_init_us:.1}, cold_digest={cold_digest:?}",
        if cfg!(feature = "poseidon-optimized") {
            "optimized"
        } else {
            "reference"
        },
    );
    if cold_only {
        return;
    }
    println!("arity,min_ns,median_ns,max_ns,mean_ns,stdev_ns,digest");

    for arity in 1..=16 {
        let mut times = Vec::with_capacity(samples);
        let mut digest = from_u64(arity as u64);
        for sample in 0..samples {
            let mut inputs = (0..arity)
                .map(|index| from_u64((index + sample + 1) as u64))
                .collect::<Vec<_>>();
            for _ in 0..32 {
                digest = hash(black_box(&inputs));
                inputs[0] = digest;
            }
            let start = Instant::now();
            for iteration in 0..iterations {
                inputs[iteration % arity] += digest;
                digest = hash(black_box(&inputs));
            }
            times.push(start.elapsed().as_nanos() as f64 / iterations as f64);
        }
        times.sort_by(f64::total_cmp);
        let mean = times.iter().sum::<f64>() / samples as f64;
        let stdev = if samples == 1 {
            0.0
        } else {
            (times
                .iter()
                .map(|sample| (sample - mean).powi(2))
                .sum::<f64>()
                / (samples - 1) as f64)
                .sqrt()
        };
        println!(
            "{arity},{:.1},{:.1},{:.1},{mean:.1},{stdev:.1},{digest:?}",
            times[0],
            times[times.len() / 2],
            times[times.len() - 1],
        );
    }
}

fn argument(positional: &[String], index: usize, default: usize) -> usize {
    positional
        .get(index)
        .map(|value| value.parse().expect("arguments must be positive integers"))
        .unwrap_or(default)
}
