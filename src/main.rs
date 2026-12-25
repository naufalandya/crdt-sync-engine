//! CLI entrypoint for `crdt-sync-engine`.
//!
//! Commands:
//! - `simulate` — Runs the 5-region WAN split-brain partition-and-heal simulation
//!   and writes `reports/crdt_convergence_report.md` & `.json`.
//! - `verify-laws` — Runs randomized Commutativity, Associativity, and Idempotence
//!   checks across all 5 Delta-State CRDT types.
//! - `bench` — Measures local CRDT merge, HLC tick/observe, and Merkle diff throughput.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use crdt_sync_engine::crdt::{DeltaCrdt, GCounter, MvRegister, OrSet};
use crdt_sync_engine::gossip::{
    SimulationConfig, compare_sync_protocols, format_json_report, format_markdown_report,
    verify_all_crdt_laws,
};
use crdt_sync_engine::hlc::{HlcClock, NodeId};
use crdt_sync_engine::merkle::{MerkleTree, Sha256};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };

    match cmd {
        "simulate" => run_simulate(&args[1..]),
        "verify-laws" => run_verify_laws(&args[1..]),
        "bench" => run_bench(&args[1..]),
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("Unknown command: '{other}'\n");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(concat!(
        "crdt-sync-engine — Delta-State CRDTs, HLC & Merkle Anti-Entropy CLI\n\n",
        "USAGE:\n",
        "  crdt-sync-engine simulate [--out-dir <path>] [--seed <u64>] [--keys <n>] [--rounds <n>]\n",
        "  crdt-sync-engine verify-laws [--trials <n>] [--seed <u64>]\n",
        "  crdt-sync-engine bench [--keys <n>]\n"
    ));
}

fn parse_u64_flag(args: &[String], flag: &str, default: u64) -> Result<u64, String> {
    for window in args.windows(2) {
        if window[0] == flag {
            return window[1]
                .parse::<u64>()
                .map_err(|e| format!("invalid value for {flag}: {e}"));
        }
    }
    Ok(default)
}

fn parse_usize_flag(args: &[String], flag: &str, default: usize) -> Result<usize, String> {
    for window in args.windows(2) {
        if window[0] == flag {
            return window[1]
                .parse::<usize>()
                .map_err(|e| format!("invalid value for {flag}: {e}"));
        }
    }
    Ok(default)
}

fn parse_string_flag(args: &[String], flag: &str, default: &str) -> String {
    for window in args.windows(2) {
        if window[0] == flag {
            return window[1].clone();
        }
    }
    default.to_string()
}

fn run_simulate(args: &[String]) -> ExitCode {
    let mut cfg = SimulationConfig::default();
    match parse_u64_flag(args, "--seed", cfg.seed) {
        Ok(v) => cfg.seed = v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    }
    match parse_usize_flag(args, "--keys", cfg.baseline_keys) {
        Ok(v) => cfg.baseline_keys = v.max(5),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    }
    match parse_usize_flag(args, "--rounds", cfg.write_rounds) {
        Ok(v) => {
            cfg.write_rounds = v.max(10);
            cfg.partition_start_round = cfg.write_rounds / 4;
            cfg.partition_end_round = (cfg.write_rounds * 2) / 3;
            cfg.max_total_rounds = cfg.write_rounds + 150;
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    }
    let out_dir = PathBuf::from(parse_string_flag(args, "--out-dir", "reports"));

    let started = Instant::now();
    let comp = compare_sync_protocols(&cfg);
    let elapsed = started.elapsed();

    if let Err(err) = fs::create_dir_all(&out_dir) {
        eprintln!(
            "Failed to create output directory {}: {err}",
            out_dir.display()
        );
        return ExitCode::FAILURE;
    }

    let md_path = out_dir.join("crdt_convergence_report.md");
    let json_path = out_dir.join("crdt_convergence_report.json");

    if let Err(err) = fs::write(&md_path, format_markdown_report(&comp)) {
        eprintln!("Failed to write {}: {err}", md_path.display());
        return ExitCode::FAILURE;
    }
    if let Err(err) = fs::write(&json_path, format_json_report(&comp)) {
        eprintln!("Failed to write {}: {err}", json_path.display());
        return ExitCode::FAILURE;
    }

    println!("=== 5-Region WAN Partition & Heal Simulation ({elapsed:.2?}) ===");
    println!(
        "Full-State Gossip    : converged={} | rounds={} (post-write={}) | wire={} B ({:.2} KB)",
        comp.full_state.converged,
        comp.full_state.total_rounds,
        comp.full_state.rounds_to_converge_post_writes,
        comp.full_state.total_bytes_transferred,
        comp.full_state.total_bytes_transferred as f64 / 1024.0,
    );
    println!(
        "Delta-State + Merkle : converged={} | rounds={} (post-write={}) | wire={} B ({:.2} KB)",
        comp.delta_merkle.converged,
        comp.delta_merkle.total_rounds,
        comp.delta_merkle.rounds_to_converge_post_writes,
        comp.delta_merkle.total_bytes_transferred,
        comp.delta_merkle.total_bytes_transferred as f64 / 1024.0,
    );
    println!(
        "Bandwidth Reduction  : {:.2}% ({:.2}x smaller wire traffic)",
        comp.bandwidth_reduction_pct, comp.bandwidth_savings_factor
    );
    println!(
        "Faults Absorbed      : drops={} dups={} reordered={} ntp_backward_jumps={}",
        comp.delta_merkle.messages_dropped,
        comp.delta_merkle.messages_duplicated,
        comp.delta_merkle.messages_reordered,
        comp.delta_merkle.ntp_skew_events_absorbed
    );
    println!(
        "Reports written      : {}, {}",
        md_path.display(),
        json_path.display()
    );

    if comp.full_state.converged && comp.delta_merkle.converged {
        ExitCode::SUCCESS
    } else {
        eprintln!("ERROR: One or more regions failed to converge within max_total_rounds.");
        ExitCode::FAILURE
    }
}

fn run_verify_laws(args: &[String]) -> ExitCode {
    let trials = match parse_usize_flag(args, "--trials", 500) {
        Ok(v) => v.max(1),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let seed = match parse_u64_flag(args, "--seed", 20_261_225) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let started = Instant::now();
    let summary = verify_all_crdt_laws(trials, seed);
    let elapsed = started.elapsed();

    println!(
        "=== Algebraic Semilattice Law Verification ({trials} trials/CRDT, {elapsed:.2?}) ==="
    );
    for (crdt_name, checks) in &summary.per_crdt_passed {
        println!(
            "  [PASS] {crdt_name:<12} : {checks} law checks (Idempotence, Commutativity, Associativity)"
        );
    }
    println!(
        "Total: {} passed, {} failed",
        summary.total_checks_passed, summary.total_failures
    );

    if summary.total_failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_bench(args: &[String]) -> ExitCode {
    let key_count = match parse_usize_flag(args, "--keys", 1_000) {
        Ok(v) => v.max(10),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    println!("=== Microbenchmarks (pure Rust std, keys={key_count}) ===");
    bench_hlc_and_crdts();
    bench_merkle(key_count);
    ExitCode::SUCCESS
}

fn bench_hlc_and_crdts() {
    // 1. HLC tick throughput
    let hlc_iters = 500_000u64;
    let mut clock = HlcClock::new(NodeId(1));
    let t0 = Instant::now();
    let mut last_ts = clock.current();
    for i in 0..hlc_iters {
        let wall = 1_700_000_000_000 + (i / 4) - if i % 97 == 0 { 500 } else { 0 };
        if let Ok(ts) = clock.tick(wall) {
            last_ts = ts;
        }
    }
    let hlc_dt = t0.elapsed();
    let hlc_ops_sec = (hlc_iters as f64) / hlc_dt.as_secs_f64().max(1e-9);
    println!(
        "  HLC tick()                 : {hlc_ops_sec:>10.0} ops/sec ({hlc_dt:.2?} for {hlc_iters}, last={last_ts})"
    );

    // 2. GCounter delta merge throughput
    let gc_iters = 200_000usize;
    let mut g_src = GCounter::new();
    let mut g_dst = GCounter::new();
    let t1 = Instant::now();
    for i in 0..gc_iters {
        let delta = g_src.increment(NodeId((i % 5) as u32 + 1), 1);
        g_dst.merge_delta(&delta);
    }
    let gc_dt = t1.elapsed();
    let gc_ops_sec = (gc_iters as f64) / gc_dt.as_secs_f64().max(1e-9);
    let gc_val = g_dst.value();
    println!(
        "  GCounter inc+merge_delta   : {gc_ops_sec:>10.0} ops/sec ({gc_dt:.2?}, val={gc_val})"
    );

    // 3. ORSet delta add+merge throughput
    let or_iters = 50_000usize;
    let mut o_src = OrSet::new();
    let mut o_dst = OrSet::new();
    let t2 = Instant::now();
    for i in 0..or_iters {
        let item = format!("item-{}", i % 256);
        let delta = o_src.add(NodeId(1), item);
        o_dst.merge_delta(&delta);
    }
    let or_dt = t2.elapsed();
    let or_ops_sec = (or_iters as f64) / or_dt.as_secs_f64().max(1e-9);
    let or_len = o_dst.len();
    println!(
        "  ORSet add+merge_delta      : {or_ops_sec:>10.0} ops/sec ({or_dt:.2?}, len={or_len})"
    );

    // 4. MVRegister concurrent write + conflict resolution throughput
    let mv_iters = 50_000usize;
    let mut mv_a = MvRegister::new();
    let mut mv_b = MvRegister::new();
    let t3 = Instant::now();
    for i in 0..mv_iters {
        let d_a = mv_a.set(NodeId(1), i as u64);
        let d_b = mv_b.set(NodeId(2), (i as u64).wrapping_add(1));
        mv_a.merge_delta(&d_b);
        mv_b.merge_delta(&d_a);
    }
    let mv_dt = t3.elapsed();
    let mv_ops_sec = (mv_iters as f64) / mv_dt.as_secs_f64().max(1e-9);
    let siblings = mv_a.sibling_count();
    println!(
        "  MVRegister conflict+merge  : {mv_ops_sec:>10.0} ops/sec ({mv_dt:.2?}, siblings={siblings})"
    );
}

fn bench_merkle(key_count: usize) {
    let mut entries = BTreeMap::new();
    for i in 0..key_count {
        let key = format!("tenant:shard:{i:05}");
        let digest = Sha256::digest(format!("payload-{i}").as_bytes());
        entries.insert(key, digest);
    }

    let t4 = Instant::now();
    let mut tree_a = MerkleTree::from_digests(&entries, MerkleTree::DEFAULT_DEPTH);
    let build_dt = t4.elapsed();
    let mut tree_b = tree_a.clone();
    tree_a.upsert(
        "tenant:shard:00001".to_string(),
        Sha256::digest(b"diff-a-1"),
    );
    tree_b.upsert(
        format!("tenant:shard:{:05}", key_count / 2),
        Sha256::digest(b"diff-b-mid"),
    );
    tree_b.upsert(
        format!("tenant:shard:{:05}", key_count - 1),
        Sha256::digest(b"diff-b-end"),
    );

    let diff_iters = 5_000usize;
    let t5 = Instant::now();
    let mut last_report = tree_a.diff_with(&tree_b);
    for _ in 1..diff_iters {
        last_report = tree_a.diff_with(&tree_b);
    }
    let diff_dt = t5.elapsed();
    let diff_us = (diff_dt.as_secs_f64() * 1_000_000.0) / (diff_iters as f64);
    let depth = tree_a.depth();
    let buckets = tree_a.leaf_count();
    let rtts = last_report.round_trips;
    let leaf_buckets = last_report.leaf_buckets_inspected;
    let wire = last_report.wire_bytes;
    println!(
        "  Merkle build ({key_count} keys)  : {build_dt:.2?} (depth={depth}, buckets={buckets})"
    );
    println!(
        "  Merkle diff (3/{key_count} keys) : {diff_us:>10.2} us/diff (RTTs={rtts}, leaf_buckets={leaf_buckets}, wire={wire} B)"
    );
}
