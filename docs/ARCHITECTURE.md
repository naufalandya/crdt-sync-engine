# Architecture — `crdt-sync-engine`

This document describes the module layering, algebraic invariants, complexity bounds, and fault-recovery semantics of `crdt-sync-engine`.

## Module Layering

`crdt-sync-engine` enforces a strict acyclic four-layer dependency hierarchy with zero external crates and `#![forbid(unsafe_code)]`. All core replication, hashing, and simulation logic is pure in-memory Rust `std`; filesystem, environment, wall-clock, and terminal I/O are confined strictly to `src/main.rs`.

```mermaid
flowchart TD
    subgraph L3["Layer 3 — CLI Binary Adapter"]
        MAIN["src/main.rs (CLI, fs reports, timing)"]
    end

    subgraph L2["Layer 2 — Simulation & Orchestration (Pure In-Memory)"]
        GOSSIP["src/gossip.rs (ReplicaStore, 5-Region WAN Simulator, Law Verifier)"]
    end

    subgraph L1["Layer 1 — Algebraic Domain Core (Pure In-Memory)"]
        CRDT["src/crdt.rs (DeltaCrdt, GCounter, PNCounter, OrSet, LwwRegister, MvRegister)"]
    end

    subgraph L0["Layer 0 — Pure Primitives (Zero I/O, Zero Crate Deps)"]
        HLC["src/hlc.rs (NodeId, HlcTimestamp, HlcClock)"]
        MERKLE["src/merkle.rs (FIPS 180-4 Sha256, MerkleTree)"]
    end

    MAIN --> GOSSIP
    MAIN --> CRDT
    MAIN --> HLC
    MAIN --> MERKLE
    GOSSIP --> CRDT
    GOSSIP --> HLC
    GOSSIP --> MERKLE
    CRDT --> HLC
    CRDT --> MERKLE
```

Boundary discipline is continuously verified by [`tests/architecture_tests.rs`](../tests/architecture_tests.rs):
- Layer 0 (`hlc`, `merkle`) has zero internal crate dependencies and zero `std::fs` / `std::env` / `std::process` / `std::net` / `std::time` usage.
- Layer 1 (`crdt`) depends only on `hlc` and `merkle`.
- Layer 2 (`gossip`) remains 100% deterministic in-memory (no wall-clock, filesystem, or stdio calls), guaranteeing bit-for-bit reproducible simulations from any seed.
- Layer 3 (`main`) owns CLI argument parsing, `Instant` benchmarking, stdout/stderr formatting, and report file emission.

## Core Invariants

### 1. Hybrid Logical Clock (`src/hlc.rs`)

An `HlcTimestamp` is totally ordered lexicographically by `(physical_ms, logical, node_id)` and serialized canonically as 16 big-endian bytes.

- **Strict local monotonicity**: `HlcClock::tick(wall_ms)` advances `last_physical_ms = max(last_physical_ms, wall_ms)`. When physical time regresses (e.g., `-5,000 ms` NTP step correction), `last_physical_ms` stays pinned and `logical` increments strictly.
- **Causal happens-before preservation**: `HlcClock::observe(wall_ms, remote)` guarantees the returned timestamp is strictly greater than both the prior local timestamp and `remote`.
- **Bounded forward drift guard**: Remote timestamps exceeding `local_wall_ms + max_drift_ms` (default `60,000 ms`) are rejected with `HlcError::ClockDriftExceeded`, preventing a misconfigured or adversarial clock from poisoning cluster time.
- **Overflow safety**: Logical counter increments use `checked_add`, returning `HlcError::LogicalCounterOverflow` rather than wrapping.

### 2. Join-Semilattice CRDTs (`src/crdt.rs`)

Every replicated data type implements `DeltaCrdt` (`merge`, `merge_delta`, `join_delta`, `state_digest`) and satisfies all three join-semilattice axioms:

- **Idempotence**: $a \sqcup a = a$ (duplicate packets are harmless).
- **Commutativity**: $a \sqcup b = b \sqcup a$ (reordered packets converge identically).
- **Associativity**: $(a \sqcup b) \sqcup c = a \sqcup (b \sqcup c)$ (coalesced delta buffers `join_delta` produce the exact same state regardless of batching boundaries).
- **Canonical digest equivalence**: Equal states always yield identical SHA-256 `state_digest()` outputs because all internal maps and sets use deterministic `BTreeMap` / `BTreeSet` iteration order and length-prefixed big-endian framing.

#### Causal Context Compaction (`OrSet<T>`)

`CausalContext` stores a contiguous per-node version vector `vv: BTreeMap<NodeId, u64>` alongside a sparse `cloud: BTreeSet<Dot>` for out-of-order arrivals. When deltas arrive with gaps (e.g., dot `(n, 5)` before `(n, 4)`), the sparse dot stays in `cloud` without falsely claiming `(n, 4)` was observed. Once `(n, 4)` arrives, `compact()` absorbs contiguous dots into `vv` so metadata stays bounded and canonical. Concurrent `add(x)` vs `remove(x)` resolves **add-wins** because the concurrent add allocates a fresh `Dot` absent from the remover's `CausalContext`.

#### Conflict Preservation (`MvRegister<T>`)

`MvRegister` maintains an antichain of `(VersionVector, T)` siblings. On merge, any entry strictly dominated by another (`other.strictly_dominates(entry)`) is pruned while all causally concurrent siblings survive until an application write observes them and emits a dominating version vector.

### 3. Anti-Entropy Binary Merkle Tree (`src/merkle.rs`)

- **Fixed-depth heap layout**: 1-indexed binary heap of $2 \cdot B$ SHA-256 digests where $B = 2^{\text{depth}}$ (`DEFAULT_DEPTH = 8`, 256 leaf buckets; clamped to `[1, 16]`).
- **Domain separation**: Leaf hashes prefix `"merkle-leaf-v1:"` with key count and length-prefixed `(key, digest)` pairs; internal nodes prefix `"merkle-node-v1:"`. This prevents second-preimage ambiguity between internal and leaf nodes.
- **Incremental maintenance**: `upsert` and `remove` rehash only the target bucket and its $\text{depth}$ ancestors to root.

## Complexity & Trade-Off Analysis

| Component / Operation | Time Complexity | Space / Wire Complexity | Design Trade-Off |
| --- | --- | --- | --- |
| `HlcClock::tick` / `observe` | $O(1)$ | 16 B wire (`HlcTimestamp`) | Bounded drift rejects extreme future timestamps instead of silently accepting arbitrary jumps |
| `GCounter` / `PNCounter` delta | $O(1)$ mutate, $O(R)$ full merge | $O(1)$ slot per delta vs $O(R)$ full state ($R$ = replicas) | Monotonic slots grow with distinct replica count |
| `OrSet<T>` `add` / `remove` / `merge` | $O(\log |E| + |D|)$ | $O(1)$ dots per delta; $O(R)$ compacted context | Out-of-order `cloud` temporarily holds gaps until causal holes arrive |
| `LwwRegister<T>` `set` / `merge` | $O(1)$ | $O(|T| + 16\text{ B})$ | Simple single-value semantics; concurrent writes pick deterministic HLC winner |
| `MvRegister<T>` `merge` | $O(S^2 \cdot R)$ ($S$ = active siblings) | $O(S \cdot (R + |T|))$ | Preserves every concurrent conflict; requires application-level resolution write to collapse siblings |
| `MerkleTree::upsert` | $O(N/B + \log B)$ | $O(B)$ digests + $O(N)$ bucket entries | Fixed bucket count trades slight false-positive bucket sharing for $O(1)$ incremental rebalancing |
| `MerkleTree::diff_with` ($k$ divergent keys) | $O(k \log B + k \cdot N/B)$ | $\text{depth} + 2$ RTTs; $O(k \log B + k \cdot N/B)$ wire bytes | Identical replicas terminate in 1 RTT (64 B); mismatched depths safely fall back to full scan |

## Fault-Tolerance & Convergence Semantics

`ReplicaStore` and the WAN simulator (`src/gossip.rs`) combine two complementary dissemination layers:

1. **Fast Path — Per-Peer Coalesced Delta Gossip**: Local mutations and newly learned remote deltas are coalesced per peer via `CrdtDelta::join` and drained on gossip ticks. Under steady-state traffic, wire cost scales with *mutated* keys rather than total keyspace size.
2. **Repair Path — Periodic & Post-Heal Merkle Anti-Entropy**: Because gossip links drop, duplicate, and reorder packets—and split-brain partitions discard cross-hemisphere deltas—delta shipping alone cannot guarantee eventual delivery. Periodic and partition-heal Merkle diffs compare root hashes (64 B) and descend only mismatched branches in $O(\log B)$ RTTs, exchanging full CRDT values solely for divergent keys and clearing redundant pending deltas.

Because every merge operation is idempotent, commutative, and associative, **all reachable replicas are guaranteed to converge to a bit-identical SHA-256 `state_digest()`** once partitions heal, regardless of packet loss rate, duplication, reordering, or backward NTP steps.
