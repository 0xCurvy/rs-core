//! Time Curvy's BLS12-381 MSMs and Groth16 proofs against arkworks' on the
//! same deterministic inputs and the same Rayon pool.
//!
//! `msm` compares `VariableBaseMSM::msm_bigint` with Curvy's production MSM
//! for G1 and G2. `proof` compares `ark-groth16` with the Circom reduction
//! (as `ark-circom` proves) with Curvy's proof on a synthetic Circom-shaped
//! circuit (`curvy_prover::bls12_381::bench`). Each sample alternates which
//! side runs first; the medians and the arkworks/Curvy ratio are printed.
//! Results are checked equal: MSM sums directly, proofs on a shared domain.
//!
//! Build with `--release --features bls12-381`.

use std::{env, hint::black_box, time::Instant};

use ark_bls12_381::Fr;
use curvy_prover::bls12_381::bench::{MsmInputs, ProofInputs, Scalars};
use rayon::{ThreadPool, ThreadPoolBuilder};

const USAGE: &str = "usage:
  bls12_381_vs_arkworks msm <g1|g2> <log-sizes,...> <threads,...> [samples=5] [uniform|witness]
  bls12_381_vs_arkworks proof <log-domains,...> <threads,...> [samples=3]
  bls12_381_vs_arkworks widths <g1|g2> <log-size> <threads> <widths,...> [samples=5] [uniform|witness]
  bls12_381_vs_arkworks phases <log-domain> <threads> [snarkjs|arkworks]
      the QAP domain's roots of unity; Curvy proves on snarkjs's";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        Some("msm") if (4..=6).contains(&args.len()) => msm(&args),
        Some("proof") if (3..=4).contains(&args.len()) => proof(&args),
        Some("phases") if (3..=4).contains(&args.len()) => phases(&args),
        Some("widths") if (5..=7).contains(&args.len()) => widths(&args),
        _ => Err(USAGE.into()),
    }
}

fn list(value: &str) -> Result<Vec<usize>, Box<dyn std::error::Error>> {
    Ok(value
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()?)
}

fn pool(threads: usize) -> Result<ThreadPool, Box<dyn std::error::Error>> {
    Ok(ThreadPoolBuilder::new().num_threads(threads).build()?)
}

fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

/// Median milliseconds of `curvy` and `arkworks`, alternating which runs first.
fn compare<T>(samples: usize, curvy: impl Fn() -> T, arkworks: impl Fn() -> T) -> (f64, f64) {
    let time = |run: &dyn Fn() -> T| {
        let started = Instant::now();
        black_box(run());
        started.elapsed().as_secs_f64() * 1e3
    };
    let (mut ours, mut theirs) = (Vec::new(), Vec::new());
    for sample in 0..samples {
        if sample % 2 == 0 {
            ours.push(time(&curvy));
            theirs.push(time(&arkworks));
        } else {
            theirs.push(time(&arkworks));
            ours.push(time(&curvy));
        }
    }
    (median(&mut ours), median(&mut theirs))
}

fn report(label: &str, size: usize, threads: usize, (ours, theirs): (f64, f64)) {
    println!(
        "{label}\t{size}\t{threads}\tcurvy_ms={ours:.2}\tarkworks_ms={theirs:.2}\tspeedup={:.2}",
        theirs / ours
    );
}

fn msm(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let g2 = match args[1].as_str() {
        "g1" => false,
        "g2" => true,
        _ => return Err(USAGE.into()),
    };
    let samples = args.get(4).map(|v| v.parse()).transpose()?.unwrap_or(5);
    let scalars = match args.get(5).map(String::as_str) {
        None | Some("uniform") => Scalars::Uniform,
        Some("witness") => Scalars::Witness,
        _ => return Err(USAGE.into()),
    };
    println!("group\tpoints\tthreads\tcurvy\tarkworks\tspeedup ({scalars:?} scalars)");
    for log_size in list(&args[2])? {
        let inputs = MsmInputs::new(log_size as u32, scalars, g2);
        for threads in list(&args[3])? {
            pool(threads)?.install(|| {
                if g2 {
                    assert_eq!(inputs.curvy_g2(), inputs.arkworks_g2());
                    let times = compare(samples, || inputs.curvy_g2(), || inputs.arkworks_g2());
                    report("G2", inputs.points(), threads, times);
                } else {
                    assert_eq!(inputs.curvy_g1(), inputs.arkworks_g1());
                    let times = compare(samples, || inputs.curvy_g1(), || inputs.arkworks_g1());
                    report("G1", inputs.points(), threads, times);
                }
            });
        }
    }
    Ok(())
}

fn proof(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let samples = args.get(3).map(|v| v.parse()).transpose()?.unwrap_or(3);
    let (r, s) = (Fr::from(17_u64), Fr::from(29_u64));
    println!("proof\tconstraints\tthreads\tcurvy\tarkworks\tspeedup");
    for log_domain in list(&args[1])? {
        let inputs = ProofInputs::new(log_domain as u32);
        for threads in list(&args[2])? {
            pool(threads)?.install(|| {
                assert_eq!(inputs.curvy_on_arkworks_domain(r, s), inputs.arkworks(r, s));
                let times = compare(samples, || inputs.curvy(r, s), || inputs.arkworks(r, s));
                report("proof", inputs.constraints(), threads, times);
            });
        }
    }
    Ok(())
}

/// Curvy's proof phases for one warm proof, in completion order.
fn phases(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let inputs = ProofInputs::new(args[1].parse()?);
    let (r, s) = (Fr::from(17_u64), Fr::from(29_u64));
    let prove = match args.get(3).map(String::as_str) {
        None | Some("snarkjs") => ProofInputs::curvy,
        Some("arkworks") => ProofInputs::curvy_on_arkworks_domain,
        _ => return Err(USAGE.into()),
    };
    pool(args[2].parse()?)?.install(|| {
        black_box(prove(&inputs, r, s));
        curvy_prover::phase_timing::take();
        black_box(prove(&inputs, r, s));
        for (name, ms) in curvy_prover::phase_timing::take() {
            println!("{name}\t{ms:.2}");
        }
    });
    Ok(())
}

/// Curvy's MSM at each window width against arkworks' default.
fn widths(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let g2 = match args[1].as_str() {
        "g1" => false,
        "g2" => true,
        _ => return Err(USAGE.into()),
    };
    let samples = args.get(5).map(|v| v.parse()).transpose()?.unwrap_or(5);
    let scalars = match args.get(6).map(String::as_str) {
        None | Some("uniform") => Scalars::Uniform,
        Some("witness") => Scalars::Witness,
        _ => return Err(USAGE.into()),
    };
    let inputs = MsmInputs::new(args[2].parse()?, scalars, g2);
    let threads = args[3].parse()?;
    let widths = list(&args[4])?;
    pool(threads)?.install(|| {
        for width in widths {
            let times = if g2 {
                compare(
                    samples,
                    || inputs.curvy_g2_with_window(width),
                    || inputs.arkworks_g2(),
                )
            } else {
                compare(
                    samples,
                    || inputs.curvy_g1_with_window(width),
                    || inputs.arkworks_g1(),
                )
            };
            report(&format!("w={width}"), inputs.points(), threads, times);
        }
    });
    Ok(())
}
