//! ML-KEM-1024 delivery timings: view key generation, payer calls, and scans of
//! announcements and portal records in both scan modes, single-threaded.
//!
//! Prints one line per operation (median of the runs, in microseconds per
//! operation) and a JSON summary on the last line.
//!
//! Run: `cargo run --release -p curvy-benchmarks --bin mlkem_delivery_scan [runs] [page]`

use std::hint::black_box;
use std::time::Instant;

use curvy_core::mlkem_delivery::{
    MlKem1024ViewKey, PaymentOutput, ScanMode, send_payment, send_portal_record,
};

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

/// Median over `runs` of the mean time per call, in microseconds.
fn time(runs: usize, calls: usize, mut body: impl FnMut()) -> f64 {
    for _ in 0..calls.min(64) {
        body();
    }
    median(
        (0..runs)
            .map(|_| {
                let start = Instant::now();
                for _ in 0..calls {
                    body();
                }
                start.elapsed().as_secs_f64() * 1e6 / calls as f64
            })
            .collect(),
    )
}

fn main() {
    let mut args = std::env::args().skip(1);
    let runs: usize = args.next().map_or(9, |value| value.parse().expect("runs"));
    let page: usize = args
        .next()
        .map_or(10_000, |value| value.parse().expect("page"));

    let mut me = MlKem1024ViewKey::from_view_key_seed(&[1; 64]);
    let other = MlKem1024ViewKey::from_view_key_seed(&[2; 64]);
    let one = [PaymentOutput {
        amount: 1_000_000,
        token_id: 1,
    }];
    let mine = send_payment(me.view_public_key(), &one)
        .unwrap()
        .announcement;
    let foreign = send_payment(other.view_public_key(), &one)
        .unwrap()
        .announcement;
    let mine_record = send_portal_record(me.view_public_key())
        .unwrap()
        .portal_record;
    let foreign_record = send_portal_record(other.view_public_key())
        .unwrap()
        .portal_record;
    // A page with 1% of its announcements addressed to `me`.
    let stream: Vec<Vec<u8>> = (0..page)
        .map(|i| {
            let recipient = if i % 100 == 0 { &me } else { &other };
            send_payment(recipient.view_public_key(), &one)
                .unwrap()
                .announcement
        })
        .collect();
    let stream_refs: Vec<&[u8]> = stream.iter().map(Vec::as_slice).collect();

    let mut results: Vec<(String, f64)> = Vec::new();
    let mut record = |name: &str, micros: f64| {
        println!("{name:<48} {micros:>10.2} µs");
        results.push((name.to_owned(), micros));
    };

    record(
        "view key from seed",
        time(runs, 50, || {
            black_box(MlKem1024ViewKey::from_view_key_seed(black_box(&[3; 64])));
        }),
    );
    record(
        "send_payment, 1 output",
        time(runs, 500, || {
            black_box(send_payment(other.view_public_key(), &one).unwrap());
        }),
    );
    record(
        "send_portal_record",
        time(runs, 500, || {
            black_box(send_portal_record(other.view_public_key()).unwrap());
        }),
    );

    for mode in [ScanMode::Conformant, ScanMode::Fast] {
        me.set_scan_mode(mode);
        let label = match mode {
            ScanMode::Conformant => "conformant",
            ScanMode::Fast => "fast",
        };
        record(
            &format!("{label}: announcement not mine"),
            time(runs, 2000, || {
                black_box(me.scan_announcement(black_box(&foreign)).unwrap());
            }),
        );
        record(
            &format!("{label}: announcement mine, 1 output"),
            time(runs, 2000, || {
                black_box(me.scan_announcement(black_box(&mine)).unwrap());
            }),
        );
        record(
            &format!("{label}: portal record not mine"),
            time(runs, 2000, || {
                black_box(me.scan_portal_record(black_box(&foreign_record)));
            }),
        );
        record(
            &format!("{label}: portal record mine"),
            time(runs, 2000, || {
                black_box(me.scan_portal_record(black_box(&mine_record)));
            }),
        );
        let mut found = 0;
        let per_announcement = time(runs.min(5), 1, || {
            found = me.scan_announcements(black_box(&stream_refs)).len();
        }) / page as f64;
        assert_eq!(found, page.div_ceil(100));
        record(
            &format!("{label}: page of {page}, 1% mine, per announcement"),
            per_announcement,
        );
    }

    let summary: serde_json::Map<String, serde_json::Value> = results
        .into_iter()
        .map(|(name, micros)| (name, serde_json::json!((micros * 100.0).round() / 100.0)))
        .collect();
    println!("{}", serde_json::Value::Object(summary));
}
