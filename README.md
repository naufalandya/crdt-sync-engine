# crdt-sync-engine

Zero-dependency Rust (`std`-only) Delta-State CRDT replication engine, Hybrid Logical Clock (HLC), and Merkle anti-entropy gossip simulator for multi-region active-active systems.

## The Problem

Globally distributed active-active systems (collaborative editors like Figma, multi-region stores like Amazon Dynamo and Redis Enterprise) serve local writes in single-digit milliseconds across continents. Coordinating every write through a cross-ocean Raft/Paxos leader adds 150–300 ms of WAN RTT and stalls local availability whenever a subsea link partitions.

Naive replication workarounds fail in two subtle ways:
1. **Wall-clock Last-Write-Wins (LWW) silently loses data.** An NTP step adjustment or 50 ms clock skew lets an older write overwrite a causally newer one, and concurrent updates on two continents collapse into a single arbitrary winner without alerting the application.
2. **Full-state gossip does not scale.** Shipping the entire keyspace on every gossip tick burns megabytes of WAN egress even when only a handful of keys changed, while naive delta shipping permanently diverges whenever a UDP/gossip packet is dropped or a partition heals.

`crdt-sync-engine` solves both in pure Rust `std` (`#![forbid(unsafe_code)]`, zero external crates, zero `unwrap()` in library code):
- **Hybrid Logical Clocks (`src/hlc.rs`)** preserve strict causal monotonicity even across sudden `-5,000 ms` backward NTP jumps, while rejecting pathological forward clock skew.
- **Delta-State Join-Semilattice CRDTs (`src/crdt.rs`)** ship only compact mutation deltas that coalesce associatively and remain safe under duplicate or out-of-order delivery.
- **Anti-Entropy Binary Merkle Trees (`src/merkle.rs`)** use pure-Rust FIPS 180-4 SHA-256 over hash-partitioned leaf buckets to pinpoint the exact divergent keys in $O(\log B)$ round-trips when packets drop or partitions heal.

## Architecture & Semilattice Guarantees

```text
                    Local Writes (us-east / eu-west / ap-southeast / ap-northeast / sa-east)
                                                 │
                                                 ▼
                 ┌──────────────────────────────────────────────────────────────┐
                 │                      ReplicaStore                            │
                 │  ┌────────────────────┐     ┌─────────────────────────────┐  │
                 │  │   HlcClock (HLC)   │     │   Delta-State CRDT Store    │  │
                 │  │  (wall, ctr, node) │────▶│ GCounter | PNCounter | ORSet│  │
                 │  └────────────────────┘     │ LwwRegister | MvRegister    │  │
                 │                             └──────────────┬──────────────┘  │
                 │                                            │ on mutation     │
                 │                  ┌─────────────────────────┴──────────────┐  │
                 │                  ▼                                        ▼  │
                 │    ┌──────────────────────────┐          ┌────────────────┐  │
                 │    │ Per-Peer Coalesced Delta │          │  Binary Merkle │  │
                 │    │ Buffer (join_delta: ⊔)   │          │  Digest Tree   │  │
                 │    └─────────────┬────────────┘          └───────┬────────┘  │
                 └──────────────────┼───────────────────────────────┼───────────┘
                                    │ Steady-state gossip           │ Anti-entropy repair
                                    ▼ (compact deltas)              ▼ (O(log B) RTT diff)
                        Unreliable WAN (partitions, drops, duplicates, reordering)
```

### Join-Semilattice Contract (`DeltaCrdt`)

Every replicated data type implements `DeltaCrdt` (`merge`, `merge_delta`, `join_delta`) and satisfies all three join-semilattice axioms:

- **Commutativity**: $a \sqcup b = b \sqcup a$
- **Associativity**: $(a \sqcup b) \sqcup c = a \sqcup (b \sqcup c)$
- **Idempotence**: $a \sqcup a = a$

| Type | Module | Conflict Semantics | Why It Exists |
| --- | --- | --- | --- |
| `GCounter` / `PNCounter` | `src/crdt.rs` | Per-node pointwise `max` vectors | Lock-free distributed metrics, quotas, and inventory balances |
| `OrSet<T>` | `src/crdt.rs` | Causal dot-context `(NodeId, seq)` + dot cloud | **Add-wins** on concurrent add vs. remove; clean re-add after remove without 2P-Set permanent tombstones |
| `LwwRegister<T>` | `src/crdt.rs` | HLC `(physical_ms, logical, node_id)` total order | Deterministic single-value config/profile fields immune to backward NTP jumps |
| `MvRegister<T>` | `src/crdt.rs` | Version Vector dominance antichain | Preserves all concurrent conflicting siblings (Dynamo shopping-cart semantics) until causally resolved |
| `HlcClock` | `src/hlc.rs` | Kulkarni et al. (2014) send/receive rules | Bounded-drift physical+logical total ordering without NTP-drift corruption |
| `MerkleTree` | `src/merkle.rs` | 256-bucket SHA-256 binary digest tree | Identifies exact divergent keys (e.g., 3 out of 1,000 keys) in $O(\log B)$ RTTs |

## Measured Convergence & Bandwidth Savings

Measured directly with `cargo run --release -- simulate` (seed `20260501`, 500 warm CRDT keys + 2 split-brain sentinels, 30 write rounds × 12 ops/round across 5 WAN regions, Atlantic vs. APAC split-brain partition during rounds `7..20`, 15% packet drops, 20% duplicates, up to 3-round out-of-order delay, and a `-5,000 ms` backward NTP jump on `eu-west`):

| Metric | Full-State Gossip | Delta-State + Merkle | Improvement |
| --- | ---: | ---: | ---: |
| All 5 Regions Bit-Identical (`SHA-256`) | `true` (1 unique digest) | `true` (1 unique digest) | 100% parity |
| Total WAN Wire Bytes Transferred | 9,406,944 B (9,186.47 KB) | 662,119 B (646.60 KB) | **92.96% less (14.21x)** |
| Post-Write Rounds to Converge | 10 rounds | 7 rounds | 30% faster heal |
| Dropped / Duplicated / Reordered Packets | 45 / 37 / 113 | 48 / 41 / 132 | Absorbed cleanly |
| Merkle Anti-Entropy Sweeps (Handshake Wire) | 0 (0 B) | 25 (316,964 B) | 885 divergent keys repaired |
| Backward `-5,000 ms` NTP Jumps Absorbed | 10 | 10 | Zero causality violation |
| Split-Brain `OrSet` Add-Wins Sentinel | `true` | `true` | Verified |
| `MvRegister` Concurrent Siblings Preserved | 5 keys | 4 keys | Zero silent drops |
| Aggregate `GCounter` / `PNCounter` Totals | `2873` / `14057` | `2873` / `14057` | Exact match |

Full reproducible outputs are saved in [reports/crdt_convergence_report.md](reports/crdt_convergence_report.md) and [reports/crdt_convergence_report.json](reports/crdt_convergence_report.json).

### Local Microbenchmarks (`cargo run --release -- bench --keys 1000`)

| Operation | Measured Throughput / Latency | Details |
| --- | ---: | --- |
| `HlcClock::tick()` | 858.8M ops/sec | 500,000 ticks with periodic backward wall jumps (`582 µs`) |
| `GCounter` increment + `merge_delta` | 18.5M ops/sec | 200,000 delta merges across 5 nodes |
| `MvRegister` concurrent conflict + `merge_delta` | 868k ops/sec | 50,000 dual-replica concurrent writes |
| `MerkleTree::from_digests` (1,000 keys) | `510 µs` | Depth 8 (256 buckets), pure-Rust SHA-256 |
| `MerkleTree::diff_with` (3 / 1,000 divergent) | `0.95 µs` / diff | 10 RTTs, 3 leaf buckets inspected, 2,112 B wire |

## Quickstart

Requires only a standard Rust toolchain (`cargo`, `rustc`, `clippy`, `rustfmt`). Builds and tests 100% offline with zero external crates.

```bash
# Format check, strict Clippy lints, and full unit + integration + doc test suite
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc

# Verify algebraic semilattice laws across 500 randomized trials per CRDT (7,500 checks)
cargo run --release -- verify-laws --trials 500

# Run the 5-region WAN partition-and-heal comparison and regenerate reports/
cargo run --release -- simulate

# Run microbenchmarks (HLC, Delta-CRDTs, 1,000-key Merkle anti-entropy diff)
cargo run --release -- bench --keys 1000
```

## Documentation & Security

- **[Architecture Guide](docs/ARCHITECTURE.md)** — Module layering, HLC/semilattice invariants, Merkle anti-entropy complexity, and fault-recovery semantics.
- **[Security Policy](SECURITY.md)** — Supported versions, drift-guard and cryptographic scope assumptions, and vulnerability disclosure.

## Repository Layout

```text
crdt-sync-engine/
├── Cargo.toml                         # Zero external dependencies, strict Rust/Clippy lints
├── LICENSE                            # MIT License
├── SECURITY.md                        # Security model and vulnerability reporting
├── docs/
│   └── ARCHITECTURE.md                # Layering diagram, invariants, complexity & fault semantics
├── .github/workflows/ci.yml           # Cross-platform CI (ubuntu-latest + windows-latest)
├── src/
│   ├── lib.rs                         # Crate exports, doctest & #![forbid(unsafe_code)]
│   ├── hlc.rs                         # Hybrid Logical Clock (wall + logical + node tie-breaker)
│   ├── crdt.rs                        # DeltaCrdt trait, GCounter, PNCounter, OrSet, LwwRegister, MvRegister
│   ├── merkle.rs                      # Pure-Rust FIPS 180-4 SHA-256 & Binary Merkle Digest Tree
│   ├── gossip.rs                      # 5-region WAN fault-injection simulator & report generators
│   └── main.rs                        # CLI (simulate, verify-laws, bench)
├── tests/
│   ├── integration_tests.rs           # Integration tests (laws, HLC skew, Merkle 3/1000, 5-region WAN)
│   └── architecture_tests.rs          # Layering, purity, zero-unsafe, and zero-panic boundary checks
└── reports/
    ├── crdt_convergence_report.md     # Generated Markdown convergence & bandwidth table
    └── crdt_convergence_report.json   # Generated machine-readable simulation metrics
```

## License

MIT — see [LICENSE](LICENSE).
