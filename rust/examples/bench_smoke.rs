//! Offline B1/B3 Rust benchmark harness matching `benchmarks/rust-vs-python/smoke.py` (ADR-012, I-19).
//!
//! Usage: `bench_smoke <B1|B3> <samples>`
//! Reads payload bytes from stdin, writes exact result bytes to stdout
//! (`B1`: raw payload; `B3`: `<frame_count>\n`), and emits one JSON metrics line on stderr.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::time::Instant;

use kairem_ir::Route;
use kairem_sse::FrameTap;

#[derive(Clone, Copy)]
enum BenchCase {
    B1,
    B3,
}

impl BenchCase {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "B1" => Some(Self::B1),
            "B3" => Some(Self::B3),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::B1 => "B1",
            Self::B3 => "B3",
        }
    }
}

fn peak_rss_kib() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:")
            && let Some(token) = rest.split_whitespace().next()
            && let Ok(kib) = token.parse::<u64>()
        {
            return kib;
        }
    }
    0
}

fn p99_ns(latencies: &mut [u64]) -> u64 {
    if latencies.is_empty() {
        return 0;
    }
    latencies.sort_unstable();
    let idx = ((latencies.len().saturating_mul(99)).saturating_sub(1) / 100)
        .min(latencies.len().saturating_sub(1));
    latencies[idx]
}

fn run(case: BenchCase, samples: usize) -> Result<(), String> {
    let mut payload = Vec::new();
    io::stdin()
        .read_to_end(&mut payload)
        .map_err(|err| format!("failed to read stdin: {err}"))?;

    let mut latencies = Vec::with_capacity(samples);
    let output_bytes: Vec<u8>;
    let total_ns: u128;

    match case {
        BenchCase::B1 => {
            let route = Route {
                ingress: "chat",
                egress: "chat",
                profile_rewrite: false,
                content_middleware: false,
                stream_rewrite: false,
            };
            let mut last = route
                .passthrough(black_box(payload.as_slice()))
                .ok_or_else(|| String::from("route ineligible for lossless fast-path"))?;

            let start = Instant::now();
            for _ in 0..samples {
                let iter_start = Instant::now();
                let out = route
                    .passthrough(black_box(payload.as_slice()))
                    .ok_or_else(|| String::from("route ineligible for lossless fast-path"))?;
                last = black_box(out);
                let elapsed = u64::try_from(iter_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                latencies.push(elapsed);
            }
            total_ns = start.elapsed().as_nanos().max(1);
            output_bytes = last.to_vec();
        }
        BenchCase::B3 => {
            let mut last_count = {
                let mut tap = FrameTap::new();
                tap.observe(black_box(payload.as_slice()))
            };

            let start = Instant::now();
            for _ in 0..samples {
                let iter_start = Instant::now();
                let mut tap = FrameTap::new();
                let count = tap.observe(black_box(payload.as_slice()));
                last_count = black_box(count);
                let elapsed = u64::try_from(iter_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                latencies.push(elapsed);
            }
            total_ns = start.elapsed().as_nanos().max(1);
            output_bytes = format!("{last_count}\n").into_bytes();
        }
    }

    let ops_per_sec = (samples as f64) * 1_000_000_000.0 / (total_ns as f64);
    let p99 = p99_ns(&mut latencies);
    let rss_kib = peak_rss_kib();

    eprintln!(
        r#"{{"impl":"rust","case":"{}","ops_per_sec":{ops_per_sec:.2},"p99_ns":{p99},"peak_rss_kib":{rss_kib}}}"#,
        case.as_str()
    );

    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&output_bytes)
        .map_err(|err| format!("failed to write stdout: {err}"))?;
    stdout
        .flush()
        .map_err(|err| format!("failed to flush stdout: {err}"))?;
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("ERROR: usage: bench_smoke <B1|B3> <samples>");
        return ExitCode::FAILURE;
    }

    let Some(case) = BenchCase::parse(&args[1]) else {
        eprintln!("ERROR: invalid case '{}'; expected B1 or B3", args[1]);
        return ExitCode::FAILURE;
    };

    let Ok(samples) = args[2].parse::<usize>() else {
        eprintln!(
            "ERROR: invalid samples '{}'; expected integer >= 1",
            args[2]
        );
        return ExitCode::FAILURE;
    };
    if samples == 0 {
        eprintln!("ERROR: samples must be >= 1");
        return ExitCode::FAILURE;
    }

    match run(case, samples) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ERROR: {message}");
            ExitCode::FAILURE
        }
    }
}
