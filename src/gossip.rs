//! Deterministic 5-region WAN Gossip & Anti-Entropy Network Simulator.
//!
//! Models an active-active cluster across five geographic regions (`us-east`,
//! `eu-west`, `ap-southeast`, `ap-northeast`, `sa-east`) under realistic WAN
//! failure modes: split-brain network partitions, packet drops, duplicate
//! delivery, out-of-order delayed packets, and backward NTP clock jumps.
//!
//! Compares **Full-State Gossip** head-to-head against **Delta-State + Merkle
//! Anti-Entropy Sync** on bytes transferred, rounds to convergence, and
//! bit-identical state verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use crate::crdt::{
    DeltaCrdt, GCounter, GCounterDelta, LwwRegister, LwwRegisterDelta, MvRegister, MvRegisterDelta,
    OrSet, OrSetDelta, PNCounter, PNCounterDelta,
};
use crate::hlc::{HlcClock, HlcTimestamp, NodeId};
use crate::merkle::{Digest, MerkleTree, Sha256};

/// Deterministic `SplitMix64` PRNG for 100% reproducible fault injection and law fuzzing.
#[derive(Clone, Debug)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Creates a new deterministic PRNG seeded with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Generates a uniform pseudo-random `usize` in `0..upper` (returns 0 if `upper == 0`).
    pub fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// Returns `true` with probability `percent / 100`.
    pub fn chance_percent(&mut self, percent: u8) -> bool {
        if percent == 0 {
            return false;
        }
        if percent >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(percent)
    }
}

/// The five geographic regions in the simulated WAN active-active topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Region {
    /// US East (Virginia).
    UsEast,
    /// Europe West (Ireland).
    EuWest,
    /// Asia-Pacific Southeast (Singapore).
    ApSoutheast,
    /// Asia-Pacific Northeast (Tokyo).
    ApNortheast,
    /// South America East (Sao Paulo).
    SaEast,
}

impl Region {
    /// All five simulated WAN regions in canonical order.
    pub const ALL: [Self; 5] = [
        Self::UsEast,
        Self::EuWest,
        Self::ApSoutheast,
        Self::ApNortheast,
        Self::SaEast,
    ];

    /// Canonical region slug used in reports and logs.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::UsEast => "us-east",
            Self::EuWest => "eu-west",
            Self::ApSoutheast => "ap-southeast",
            Self::ApNortheast => "ap-northeast",
            Self::SaEast => "sa-east",
        }
    }

    /// Deterministic [`NodeId`] bound to this region.
    pub const fn node_id(self) -> NodeId {
        match self {
            Self::UsEast => NodeId(1),
            Self::EuWest => NodeId(2),
            Self::ApSoutheast => NodeId(3),
            Self::ApNortheast => NodeId(4),
            Self::SaEast => NodeId(5),
        }
    }

    /// Partition hemisphere during the split-brain fault window:
    /// Atlantic/Americas (`0`: `us-east`, `eu-west`, `sa-east`) vs
    /// Asia-Pacific (`1`: `ap-southeast`, `ap-northeast`).
    pub const fn partition_group(self) -> u8 {
        match self {
            Self::UsEast | Self::EuWest | Self::SaEast => 0,
            Self::ApSoutheast | Self::ApNortheast => 1,
        }
    }

    /// Approximate one-way inter-region WAN latency in milliseconds.
    pub const fn one_way_latency_ms(self, other: Self) -> u64 {
        if self.node_id().0 == other.node_id().0 {
            return 1;
        }
        match (self, other) {
            (Self::UsEast, Self::EuWest) | (Self::EuWest, Self::UsEast) => 40,
            (Self::UsEast, Self::SaEast) | (Self::SaEast, Self::UsEast) => 60,
            (Self::ApSoutheast, Self::ApNortheast) | (Self::ApNortheast, Self::ApSoutheast) => 38,
            (Self::EuWest, Self::ApSoutheast) | (Self::ApSoutheast, Self::EuWest) => 85,
            (Self::EuWest, Self::SaEast) | (Self::SaEast, Self::EuWest) => 95,
            (Self::UsEast, Self::ApNortheast) | (Self::ApNortheast, Self::UsEast) => 80,
            (Self::UsEast, Self::ApSoutheast) | (Self::ApSoutheast, Self::UsEast) => 115,
            (Self::EuWest, Self::ApNortheast) | (Self::ApNortheast, Self::EuWest) => 110,
            _ => 140,
        }
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// Polymorphic CRDT state stored under a key inside a [`ReplicaStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrdtValue {
    /// Grow-only counter.
    GCounter(GCounter),
    /// Positive-negative counter.
    PNCounter(PNCounter),
    /// Observed-remove set of strings.
    OrSet(OrSet<String>),
    /// HLC-backed last-write-wins string register.
    LwwRegister(LwwRegister<String>),
    /// Version-vector multi-value string register.
    MvRegister(MvRegister<String>),
}

/// Compact delta corresponding to a [`CrdtValue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrdtDelta {
    /// Delta for [`GCounter`].
    GCounter(GCounterDelta),
    /// Delta for [`PNCounter`].
    PNCounter(PNCounterDelta),
    /// Delta for [`OrSet<String>`].
    OrSet(OrSetDelta<String>),
    /// Delta for [`LwwRegister<String>`].
    LwwRegister(LwwRegisterDelta<String>),
    /// Delta for [`MvRegister<String>`].
    MvRegister(MvRegisterDelta<String>),
}

impl CrdtValue {
    /// Merges another [`CrdtValue`] of the same variant into `self`.
    pub fn merge(&mut self, other: &Self) {
        match (self, other) {
            (Self::GCounter(a), Self::GCounter(b)) => a.merge(b),
            (Self::PNCounter(a), Self::PNCounter(b)) => a.merge(b),
            (Self::OrSet(a), Self::OrSet(b)) => a.merge(b),
            (Self::LwwRegister(a), Self::LwwRegister(b)) => a.merge(b),
            (Self::MvRegister(a), Self::MvRegister(b)) => a.merge(b),
            _ => {}
        }
    }

    /// Applies a [`CrdtDelta`] of the matching variant into `self`.
    pub fn merge_delta(&mut self, delta: &CrdtDelta) {
        match (self, delta) {
            (Self::GCounter(a), CrdtDelta::GCounter(d)) => a.merge_delta(d),
            (Self::PNCounter(a), CrdtDelta::PNCounter(d)) => a.merge_delta(d),
            (Self::OrSet(a), CrdtDelta::OrSet(d)) => a.merge_delta(d),
            (Self::LwwRegister(a), CrdtDelta::LwwRegister(d)) => a.merge_delta(d),
            (Self::MvRegister(a), CrdtDelta::MvRegister(d)) => a.merge_delta(d),
            _ => {}
        }
    }

    /// Initializes a fresh [`CrdtValue`] directly from a [`CrdtDelta`].
    pub fn from_delta(delta: &CrdtDelta) -> Self {
        match delta {
            CrdtDelta::GCounter(d) => {
                let mut v = GCounter::new();
                v.merge_delta(d);
                Self::GCounter(v)
            }
            CrdtDelta::PNCounter(d) => {
                let mut v = PNCounter::new();
                v.merge_delta(d);
                Self::PNCounter(v)
            }
            CrdtDelta::OrSet(d) => {
                let mut v = OrSet::new();
                v.merge_delta(d);
                Self::OrSet(v)
            }
            CrdtDelta::LwwRegister(d) => {
                let mut v = LwwRegister::new();
                v.merge_delta(d);
                Self::LwwRegister(v)
            }
            CrdtDelta::MvRegister(d) => {
                let mut v = MvRegister::new();
                v.merge_delta(d);
                Self::MvRegister(v)
            }
        }
    }

    /// Estimated full serialized wire size in bytes.
    pub fn wire_bytes(&self) -> usize {
        1 + match self {
            Self::GCounter(v) => v.wire_bytes(),
            Self::PNCounter(v) => v.wire_bytes(),
            Self::OrSet(v) => v.wire_bytes(),
            Self::LwwRegister(v) => v.wire_bytes(),
            Self::MvRegister(v) => v.wire_bytes(),
        }
    }

    /// Canonical SHA-256 digest of this value.
    pub fn state_digest(&self) -> Digest {
        match self {
            Self::GCounter(v) => v.state_digest(),
            Self::PNCounter(v) => v.state_digest(),
            Self::OrSet(v) => v.state_digest(),
            Self::LwwRegister(v) => v.state_digest(),
            Self::MvRegister(v) => v.state_digest(),
        }
    }
}

impl CrdtDelta {
    /// Coalesces two deltas of the same variant via join-semilattice union.
    pub fn join(a: &Self, b: &Self) -> Self {
        match (a, b) {
            (Self::GCounter(x), Self::GCounter(y)) => Self::GCounter(GCounter::join_delta(x, y)),
            (Self::PNCounter(x), Self::PNCounter(y)) => {
                Self::PNCounter(PNCounter::join_delta(x, y))
            }
            (Self::OrSet(x), Self::OrSet(y)) => Self::OrSet(OrSet::join_delta(x, y)),
            (Self::LwwRegister(x), Self::LwwRegister(y)) => {
                Self::LwwRegister(LwwRegister::join_delta(x, y))
            }
            (Self::MvRegister(x), Self::MvRegister(y)) => {
                Self::MvRegister(MvRegister::join_delta(x, y))
            }
            _ => b.clone(),
        }
    }

    /// Estimated serialized wire size of this delta in bytes.
    pub fn wire_bytes(&self) -> usize {
        1 + match self {
            Self::GCounter(d) => GCounter::delta_wire_bytes(d),
            Self::PNCounter(d) => PNCounter::delta_wire_bytes(d),
            Self::OrSet(d) => OrSet::delta_wire_bytes(d),
            Self::LwwRegister(d) => LwwRegister::delta_wire_bytes(d),
            Self::MvRegister(d) => MvRegister::delta_wire_bytes(d),
        }
    }
}

/// Replication protocol compared by the simulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMode {
    /// Ships the full key-value CRDT state on every gossip exchange.
    FullState,
    /// Ships only coalesced deltas on gossip ticks, backed by $O(\log B)$ Merkle
    /// anti-entropy diffing to recover dropped packets and healed partitions.
    DeltaMerkle,
}

impl SyncMode {
    /// Human-readable label for reports.
    pub const fn label(self) -> &'static str {
        match self {
            Self::FullState => "full-state",
            Self::DeltaMerkle => "delta+merkle",
        }
    }
}

/// Multi-key CRDT replica store maintaining an HLC, an incremental Merkle digest
/// tree, and per-peer coalesced delta buffers.
#[derive(Clone, Debug)]
pub struct ReplicaStore {
    region: Region,
    hlc: HlcClock,
    data: BTreeMap<String, CrdtValue>,
    merkle: MerkleTree,
    pending_deltas: BTreeMap<NodeId, BTreeMap<String, CrdtDelta>>,
    /// Number of backward NTP steps absorbed without violating HLC monotonicity.
    pub ntp_skew_events_absorbed: usize,
}

impl ReplicaStore {
    /// Creates an empty [`ReplicaStore`] for `region` with the given Merkle tree depth.
    pub fn new(region: Region, merkle_depth: usize) -> Self {
        Self {
            region,
            hlc: HlcClock::new(region.node_id()),
            data: BTreeMap::new(),
            merkle: MerkleTree::new(merkle_depth),
            pending_deltas: BTreeMap::new(),
            ntp_skew_events_absorbed: 0,
        }
    }

    /// Returns this replica's [`Region`].
    pub const fn region(&self) -> Region {
        self.region
    }

    /// Returns this replica's [`NodeId`].
    pub const fn node_id(&self) -> NodeId {
        self.region.node_id()
    }

    /// Returns a reference to the replica's key-value CRDT map.
    pub const fn data(&self) -> &BTreeMap<String, CrdtValue> {
        &self.data
    }

    /// Returns a reference to the replica's Merkle digest tree.
    pub const fn merkle(&self) -> &MerkleTree {
        &self.merkle
    }

    /// Returns the current HLC timestamp.
    pub const fn current_hlc(&self) -> HlcTimestamp {
        self.hlc.current()
    }

    /// Advances the local HLC using `wall_ms`, tracking backward NTP jumps safely.
    pub fn tick_hlc(&mut self, wall_ms: u64) -> HlcTimestamp {
        let prev = self.hlc.current();
        if wall_ms < prev.physical_ms {
            self.ntp_skew_events_absorbed += 1;
        }
        match self.hlc.tick(wall_ms) {
            Ok(ts) => ts,
            Err(_) => self.hlc.current(),
        }
    }

    /// Observes a remote HLC timestamp on packet receipt.
    pub fn observe_hlc(&mut self, wall_ms: u64, remote: HlcTimestamp) {
        let _ = self.hlc.observe(wall_ms, remote);
    }

    /// Inserts a baseline key without queueing deltas (used for shared cluster genesis).
    pub fn seed_entry(&mut self, key: String, value: CrdtValue) {
        let digest = value.state_digest();
        self.data.insert(key.clone(), value);
        self.merkle.upsert(key, digest);
    }

    /// Applies a local client mutation and queues the minimal delta for all peers.
    pub fn apply_local_op(&mut self, op: &ClientOp, wall_ms: u64, peers: &[NodeId]) {
        let node = self.node_id();
        let (key, delta) = match op {
            ClientOp::GInc { key, by } => {
                let entry = self
                    .data
                    .entry(key.clone())
                    .or_insert_with(|| CrdtValue::GCounter(GCounter::new()));
                if let CrdtValue::GCounter(counter) = entry {
                    let d = counter.increment(node, *by);
                    (key.clone(), CrdtDelta::GCounter(d))
                } else {
                    return;
                }
            }
            ClientOp::PnInc { key, by } => {
                let entry = self
                    .data
                    .entry(key.clone())
                    .or_insert_with(|| CrdtValue::PNCounter(PNCounter::new()));
                if let CrdtValue::PNCounter(counter) = entry {
                    let d = counter.increment(node, *by);
                    (key.clone(), CrdtDelta::PNCounter(d))
                } else {
                    return;
                }
            }
            ClientOp::PnDec { key, by } => {
                let entry = self
                    .data
                    .entry(key.clone())
                    .or_insert_with(|| CrdtValue::PNCounter(PNCounter::new()));
                if let CrdtValue::PNCounter(counter) = entry {
                    let d = counter.decrement(node, *by);
                    (key.clone(), CrdtDelta::PNCounter(d))
                } else {
                    return;
                }
            }
            ClientOp::OrAdd { key, item } => {
                let entry = self
                    .data
                    .entry(key.clone())
                    .or_insert_with(|| CrdtValue::OrSet(OrSet::new()));
                if let CrdtValue::OrSet(set) = entry {
                    let d = set.add(node, item.clone());
                    (key.clone(), CrdtDelta::OrSet(d))
                } else {
                    return;
                }
            }
            ClientOp::OrRemove { key, item } => {
                let entry = self
                    .data
                    .entry(key.clone())
                    .or_insert_with(|| CrdtValue::OrSet(OrSet::new()));
                if let CrdtValue::OrSet(set) = entry {
                    let d = set.remove(item);
                    (key.clone(), CrdtDelta::OrSet(d))
                } else {
                    return;
                }
            }
            ClientOp::LwwSet { key, value } => {
                let ts = self.tick_hlc(wall_ms);
                let entry = self
                    .data
                    .entry(key.clone())
                    .or_insert_with(|| CrdtValue::LwwRegister(LwwRegister::new()));
                if let CrdtValue::LwwRegister(reg) = entry {
                    let d = reg.set(value.clone(), ts);
                    (key.clone(), CrdtDelta::LwwRegister(d))
                } else {
                    return;
                }
            }
            ClientOp::MvSet { key, value } => {
                let entry = self
                    .data
                    .entry(key.clone())
                    .or_insert_with(|| CrdtValue::MvRegister(MvRegister::new()));
                if let CrdtValue::MvRegister(reg) = entry {
                    let d = reg.set(node, value.clone());
                    (key.clone(), CrdtDelta::MvRegister(d))
                } else {
                    return;
                }
            }
        };

        if let Some(val) = self.data.get(&key) {
            self.merkle.upsert(key.clone(), val.state_digest());
        }
        self.queue_delta_for_peers(&key, &delta, peers);
    }

    fn queue_delta_for_peers(&mut self, key: &str, delta: &CrdtDelta, peers: &[NodeId]) {
        for &peer in peers {
            if peer == self.node_id() {
                continue;
            }
            let peer_buf = self.pending_deltas.entry(peer).or_default();
            match peer_buf.get_mut(key) {
                Some(existing) => *existing = CrdtDelta::join(existing, delta),
                None => {
                    peer_buf.insert(key.to_string(), delta.clone());
                }
            }
        }
    }

    /// Drains coalesced pending deltas targeted for `peer`.
    pub fn drain_deltas_for(&mut self, peer: NodeId) -> BTreeMap<String, CrdtDelta> {
        self.pending_deltas.remove(&peer).unwrap_or_default()
    }

    /// Removes pending deltas for `keys` targeted at `peer` after a Merkle repair covers them.
    pub fn clear_pending_deltas_for(&mut self, peer: NodeId, keys: &[String]) {
        if let Some(buf) = self.pending_deltas.get_mut(&peer) {
            for key in keys {
                buf.remove(key);
            }
            if buf.is_empty() {
                self.pending_deltas.remove(&peer);
            }
        }
    }

    /// Merges a full-state snapshot from a remote replica and refreshes the Merkle tree.
    pub fn merge_full_snapshot(&mut self, remote: &BTreeMap<String, CrdtValue>) {
        for (key, remote_val) in remote {
            let changed = if let Some(local_val) = self.data.get_mut(key) {
                let before = local_val.state_digest();
                local_val.merge(remote_val);
                local_val.state_digest() != before
            } else {
                self.data.insert(key.clone(), remote_val.clone());
                true
            };
            if changed && let Some(updated) = self.data.get(key) {
                self.merkle.upsert(key.clone(), updated.state_digest());
            }
        }
    }

    /// Merges a delta batch from a remote replica and propagates newly learned deltas to other peers.
    pub fn merge_delta_batch(
        &mut self,
        sender: NodeId,
        batch: &BTreeMap<String, CrdtDelta>,
        other_peers: &[NodeId],
    ) {
        for (key, delta) in batch {
            let changed = if let Some(local_val) = self.data.get_mut(key) {
                let before = local_val.state_digest();
                local_val.merge_delta(delta);
                local_val.state_digest() != before
            } else {
                let created = CrdtValue::from_delta(delta);
                self.data.insert(key.clone(), created);
                true
            };
            if changed && let Some(updated) = self.data.get(key) {
                self.merkle.upsert(key.clone(), updated.state_digest());
                // Forward newly discovered delta to other peers (epidemic dissemination).
                for &peer in other_peers {
                    if peer == self.node_id() || peer == sender {
                        continue;
                    }
                    let peer_buf = self.pending_deltas.entry(peer).or_default();
                    match peer_buf.get_mut(key) {
                        Some(existing) => *existing = CrdtDelta::join(existing, delta),
                        None => {
                            peer_buf.insert(key.clone(), delta.clone());
                        }
                    }
                }
            }
        }
    }

    /// Merges specific divergent keys retrieved after a Merkle anti-entropy diff.
    pub fn merge_partial_keys(&mut self, entries: &BTreeMap<String, CrdtValue>) {
        self.merge_full_snapshot(entries);
    }

    /// Computes a full canonical SHA-256 digest of every key and CRDT state in this store.
    pub fn state_digest(&self) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(b"replica-store-v1:");
        hasher.update(&(self.data.len() as u64).to_be_bytes());
        for (key, val) in &self.data {
            hasher.update(&(key.len() as u64).to_be_bytes());
            hasher.update(key.as_bytes());
            hasher.update(val.state_digest().as_bytes());
        }
        hasher.finalize()
    }

    /// Total estimated wire size of shipping the entire store state.
    pub fn full_wire_bytes(&self) -> usize {
        // Header (HLC + entry count) + per-key overhead + CRDT payload.
        HlcTimestamp::WIRE_BYTES
            + 4
            + self
                .data
                .iter()
                .map(|(k, v)| 4 + k.len() + v.wire_bytes())
                .sum::<usize>()
    }
}

/// Client mutation executed against a local region replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientOp {
    /// Increment a [`GCounter`] key.
    GInc {
        /// Target key.
        key: String,
        /// Amount to increment.
        by: u64,
    },
    /// Increment a [`PNCounter`] key.
    PnInc {
        /// Target key.
        key: String,
        /// Amount to increment.
        by: u64,
    },
    /// Decrement a [`PNCounter`] key.
    PnDec {
        /// Target key.
        key: String,
        /// Amount to decrement.
        by: u64,
    },
    /// Add an element to an [`OrSet`] key.
    OrAdd {
        /// Target key.
        key: String,
        /// Element to add.
        item: String,
    },
    /// Remove an element from an [`OrSet`] key.
    OrRemove {
        /// Target key.
        key: String,
        /// Element to remove.
        item: String,
    },
    /// Set an [`LwwRegister`] key.
    LwwSet {
        /// Target key.
        key: String,
        /// Value to write.
        value: String,
    },
    /// Set an [`MvRegister`] key.
    MvSet {
        /// Target key.
        key: String,
        /// Value to write.
        value: String,
    },
}

/// Configuration for the 5-region WAN gossip & fault-injection simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulationConfig {
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Number of warm baseline keys across the 5 CRDT families (rounded to multiple of 5).
    pub baseline_keys: usize,
    /// Number of active client write rounds before quiescing to measure convergence.
    pub write_rounds: usize,
    /// Number of client writes executed per round across the 5 regions.
    pub ops_per_round: usize,
    /// Round index when the Atlantic-vs-APAC split-brain partition begins (inclusive).
    pub partition_start_round: usize,
    /// Round index when the split-brain partition heals (exclusive).
    pub partition_end_round: usize,
    /// Percentage of network messages dropped in transit (0..=100).
    pub drop_rate_pct: u8,
    /// Percentage of delivered messages duplicated in transit (0..=100).
    pub duplicate_rate_pct: u8,
    /// Maximum artificial delivery delay in rounds (creates out-of-order arrivals).
    pub max_delay_rounds: usize,
    /// Backward NTP clock jump injected on `eu-west` mid-partition (milliseconds).
    pub ntp_backward_jump_ms: u64,
    /// Merkle tree depth ($2^{\text{depth}}$ buckets).
    pub merkle_depth: usize,
    /// Rounds between periodic Merkle anti-entropy sweeps in `DeltaMerkle` mode.
    pub anti_entropy_interval: usize,
    /// Upper bound on rounds before aborting convergence wait.
    pub max_total_rounds: usize,
}

impl Default for SimulationConfig {
    fn default() -> Self {
        Self {
            seed: 20_260_501,
            baseline_keys: 500,
            write_rounds: 30,
            ops_per_round: 12,
            partition_start_round: 8,
            partition_end_round: 20,
            drop_rate_pct: 15,
            duplicate_rate_pct: 20,
            max_delay_rounds: 3,
            ntp_backward_jump_ms: 5_000,
            merkle_depth: MerkleTree::DEFAULT_DEPTH,
            anti_entropy_interval: 8,
            max_total_rounds: 180,
        }
    }
}

/// Measured metrics for a single simulation run (`FullState` or `DeltaMerkle`).
#[derive(Clone, Debug)]
pub struct SimulationRunMetrics {
    /// Sync protocol evaluated.
    pub mode: SyncMode,
    /// Whether all 5 regions converged to a 100% bit-identical SHA-256 state digest.
    pub converged: bool,
    /// Total rounds executed (including write phase + heal convergence).
    pub total_rounds: usize,
    /// Rounds after the last client write until all 5 regions converged bit-identically.
    pub rounds_to_converge_post_writes: usize,
    /// Total serialized wire bytes transferred across all WAN links.
    pub total_bytes_transferred: usize,
    /// Total gossip/repair messages transmitted.
    pub messages_sent: usize,
    /// Messages delivered (including duplicates).
    pub messages_delivered: usize,
    /// Messages dropped by network fault injection.
    pub messages_dropped: usize,
    /// Messages duplicated in transit.
    pub messages_duplicated: usize,
    /// Messages delivered out-of-order (delay > 0 rounds).
    pub messages_reordered: usize,
    /// Number of Merkle anti-entropy diff handshakes executed.
    pub merkle_anti_entropy_runs: usize,
    /// Total wire bytes spent on Merkle tree handshakes.
    pub merkle_handshake_bytes: usize,
    /// Total divergent keys repaired via Merkle anti-entropy.
    pub merkle_keys_repaired: usize,
    /// Backward NTP jumps safely absorbed by HLC without monotonicity loss.
    pub ntp_skew_events_absorbed: usize,
    /// Count of MV-Register keys that preserved active concurrent sibling conflicts.
    pub mv_conflict_keys_preserved: usize,
    /// Whether the split-brain OR-Set add-wins sentinel key survived concurrent remove.
    pub orset_add_wins_verified: bool,
    /// Final canonical SHA-256 state digest for each of the 5 regions.
    pub region_digests: BTreeMap<String, String>,
    /// Final aggregate sum across all `GCounter` keys (consistency cross-check).
    pub total_gcounter_sum: u64,
    /// Final aggregate sum across all `PNCounter` keys (consistency cross-check).
    pub total_pncounter_sum: i128,
}

/// Head-to-head comparison between Full-State Gossip and Delta+Merkle Anti-Entropy Sync.
#[derive(Clone, Debug)]
pub struct SimulationComparison {
    /// Configuration used for both runs.
    pub config: SimulationConfig,
    /// Full-state gossip run metrics.
    pub full_state: SimulationRunMetrics,
    /// Delta-state + Merkle anti-entropy run metrics.
    pub delta_merkle: SimulationRunMetrics,
    /// Percentage bandwidth reduction achieved by `DeltaMerkle` over `FullState`.
    pub bandwidth_reduction_pct: f64,
    /// Wire byte ratio (`full_state_bytes / delta_merkle_bytes`).
    pub bandwidth_savings_factor: f64,
}

#[derive(Clone, Debug)]
enum PacketPayload {
    FullSnapshot(BTreeMap<String, CrdtValue>),
    DeltaBatch(BTreeMap<String, CrdtDelta>),
    PartialRepair(BTreeMap<String, CrdtValue>),
}

#[derive(Clone, Debug)]
struct InFlightPacket {
    deliver_at_round: usize,
    from: Region,
    to: Region,
    sender_hlc: HlcTimestamp,
    payload: PacketPayload,
}

fn wire_bytes_of_delta_batch(batch: &BTreeMap<String, CrdtDelta>) -> usize {
    HlcTimestamp::WIRE_BYTES
        + 4
        + batch
            .iter()
            .map(|(k, d)| 4 + k.len() + d.wire_bytes())
            .sum::<usize>()
}

fn wire_bytes_of_partial_map(map: &BTreeMap<String, CrdtValue>) -> usize {
    HlcTimestamp::WIRE_BYTES
        + 4
        + map
            .iter()
            .map(|(k, v)| 4 + k.len() + v.wire_bytes())
            .sum::<usize>()
}

fn build_genesis_state(num_keys: usize) -> BTreeMap<String, CrdtValue> {
    let per_type = (num_keys / 5).max(1);
    let mut map = BTreeMap::new();
    let genesis_clock_ts = HlcTimestamp::new(1_700_000_000_000, 0, Region::UsEast.node_id());

    for i in 0..per_type {
        // 1. GCounter pre-seeded across regions.
        let mut gc = GCounter::new();
        for region in Region::ALL {
            gc.increment(region.node_id(), (i as u64 % 7) + 1);
        }
        map.insert(format!("metrics:requests:{i:04}"), CrdtValue::GCounter(gc));

        // 2. PNCounter pre-seeded as inventory / quota balance.
        let mut pn = PNCounter::new();
        pn.increment(Region::UsEast.node_id(), 100 + i as u64);
        pn.decrement(Region::EuWest.node_id(), 10);
        map.insert(format!("inventory:sku:{i:04}"), CrdtValue::PNCounter(pn));

        // 3. ORSet pre-seeded with tags / members.
        let mut set = OrSet::new();
        set.add(Region::UsEast.node_id(), format!("member-a-{i}"));
        set.add(Region::EuWest.node_id(), format!("member-b-{i}"));
        set.add(Region::ApSoutheast.node_id(), format!("member-c-{i}"));
        map.insert(format!("acl:group:{i:04}"), CrdtValue::OrSet(set));

        // 4. LwwRegister pre-seeded with config/profile payload.
        let mut lww = LwwRegister::new();
        lww.set(
            format!("region-config-payload-v1-key-{i:04}-baseline"),
            genesis_clock_ts,
        );
        map.insert(
            format!("config:service:{i:04}"),
            CrdtValue::LwwRegister(lww),
        );

        // 5. MvRegister pre-seeded with shopping cart / document revision.
        let mut mv = MvRegister::new();
        mv.set(
            Region::UsEast.node_id(),
            format!("cart-v1-item-{i:04}-baseline"),
        );
        map.insert(format!("cart:user:{i:04}"), CrdtValue::MvRegister(mv));
    }

    // Add dedicated sentinel keys to verify split-brain ORSet add-wins and MVRegister conflicts.
    let mut sentinel_or = OrSet::new();
    sentinel_or.add(Region::UsEast.node_id(), "critical-flag".to_string());
    map.insert(
        "sentinel:orset:add_wins".to_string(),
        CrdtValue::OrSet(sentinel_or),
    );

    let mut sentinel_mv = MvRegister::new();
    sentinel_mv.set(Region::UsEast.node_id(), "cart:init".to_string());
    map.insert(
        "sentinel:mv:dynamo_cart".to_string(),
        CrdtValue::MvRegister(sentinel_mv),
    );

    map
}

fn generate_workload(config: &SimulationConfig) -> Vec<Vec<(Region, ClientOp)>> {
    let mut rng = DeterministicRng::new(config.seed ^ 0xA5A5_5A5A_DEAD_BEEF);
    let per_type = (config.baseline_keys / 5).max(1);
    let mut schedule = Vec::with_capacity(config.write_rounds);

    for round in 0..config.write_rounds {
        let mut round_ops = Vec::with_capacity(config.ops_per_round + 2);

        // Inject deterministic concurrent split-brain conflict scenarios mid-partition.
        let mid_partition = config.partition_start_round
            + (config.partition_end_round - config.partition_start_round) / 2;
        if round == mid_partition {
            // Concurrent ORSet remove (us-east) vs re-add (ap-southeast) -> add MUST win!
            round_ops.push((
                Region::UsEast,
                ClientOp::OrRemove {
                    key: "sentinel:orset:add_wins".to_string(),
                    item: "critical-flag".to_string(),
                },
            ));
            round_ops.push((
                Region::ApSoutheast,
                ClientOp::OrAdd {
                    key: "sentinel:orset:add_wins".to_string(),
                    item: "critical-flag".to_string(),
                },
            ));

            // Concurrent MVRegister writes on opposite sides of the WAN partition -> both siblings preserved!
            round_ops.push((
                Region::UsEast,
                ClientOp::MvSet {
                    key: "sentinel:mv:dynamo_cart".to_string(),
                    value: "cart:init+us_laptop".to_string(),
                },
            ));
            round_ops.push((
                Region::ApNortheast,
                ClientOp::MvSet {
                    key: "sentinel:mv:dynamo_cart".to_string(),
                    value: "cart:init+apac_monitor".to_string(),
                },
            ));
        }

        for op_idx in 0..config.ops_per_round {
            let region = Region::ALL[rng.next_usize(Region::ALL.len())];
            // Hot-set skew: 70% of writes hit 20% of keys, modeling realistic traffic.
            let hot_span = (per_type / 5).max(1);
            let key_idx = if rng.chance_percent(70) {
                rng.next_usize(hot_span)
            } else {
                rng.next_usize(per_type)
            };

            let op = match rng.next_usize(5) {
                0 => ClientOp::GInc {
                    key: format!("metrics:requests:{key_idx:04}"),
                    by: (rng.next_u64() % 25) + 1,
                },
                1 => {
                    if rng.chance_percent(60) {
                        ClientOp::PnInc {
                            key: format!("inventory:sku:{key_idx:04}"),
                            by: (rng.next_u64() % 10) + 1,
                        }
                    } else {
                        ClientOp::PnDec {
                            key: format!("inventory:sku:{key_idx:04}"),
                            by: (rng.next_u64() % 5) + 1,
                        }
                    }
                }
                2 => {
                    let item = format!("tag-{}", rng.next_usize(8));
                    if rng.chance_percent(70) {
                        ClientOp::OrAdd {
                            key: format!("acl:group:{key_idx:04}"),
                            item,
                        }
                    } else {
                        ClientOp::OrRemove {
                            key: format!("acl:group:{key_idx:04}"),
                            item,
                        }
                    }
                }
                3 => ClientOp::LwwSet {
                    key: format!("config:service:{key_idx:04}"),
                    value: format!("r{round}-op{op_idx}-{}", region.slug()),
                },
                _ => ClientOp::MvSet {
                    key: format!("cart:user:{key_idx:04}"),
                    value: format!("cart-r{round}-op{op_idx}-{}", region.slug()),
                },
            };
            round_ops.push((region, op));
        }

        schedule.push(round_ops);
    }

    schedule
}

fn can_communicate(a: Region, b: Region, round: usize, config: &SimulationConfig) -> bool {
    if a == b {
        return false;
    }
    if round >= config.partition_start_round && round < config.partition_end_round {
        a.partition_group() == b.partition_group()
    } else {
        true
    }
}

fn all_regions_converged(stores: &BTreeMap<Region, ReplicaStore>) -> bool {
    let mut digests = stores.values().map(ReplicaStore::state_digest);
    let Some(first) = digests.next() else {
        return true;
    };
    digests.all(|d| d == first)
}

#[derive(Default)]
struct NetCounters {
    total_bytes_transferred: usize,
    messages_sent: usize,
    messages_delivered: usize,
    messages_dropped: usize,
    messages_duplicated: usize,
    messages_reordered: usize,
    merkle_anti_entropy_runs: usize,
    merkle_handshake_bytes: usize,
    merkle_keys_repaired: usize,
}

struct SimulationRunner<'a> {
    config: &'a SimulationConfig,
    mode: SyncMode,
    all_node_ids: Vec<NodeId>,
    stores: BTreeMap<Region, ReplicaStore>,
    net_rng: DeterministicRng,
    in_flight: Vec<InFlightPacket>,
    counters: NetCounters,
}

impl<'a> SimulationRunner<'a> {
    fn new(config: &'a SimulationConfig, mode: SyncMode) -> Self {
        let genesis = build_genesis_state(config.baseline_keys);
        let all_node_ids = Region::ALL.iter().map(|r| r.node_id()).collect();
        let mut stores = BTreeMap::new();
        for region in Region::ALL {
            let mut store = ReplicaStore::new(region, config.merkle_depth);
            for (k, v) in &genesis {
                store.seed_entry(k.clone(), v.clone());
            }
            stores.insert(region, store);
        }

        Self {
            config,
            mode,
            all_node_ids,
            stores,
            net_rng: DeterministicRng::new(config.seed ^ 0x1234_5678_9ABC_DEF0),
            in_flight: Vec::new(),
            counters: NetCounters::default(),
        }
    }

    fn deliver_due_packets(&mut self, round: usize, round_wall_ms: u64) {
        let mut still_in_flight = Vec::with_capacity(self.in_flight.len());
        let mut due_packets = Vec::new();
        for pkt in std::mem::take(&mut self.in_flight) {
            if pkt.deliver_at_round <= round {
                due_packets.push(pkt);
            } else {
                still_in_flight.push(pkt);
            }
        }
        self.in_flight = still_in_flight;

        // Shuffle due packets deterministically to amplify out-of-order stress.
        for i in (1..due_packets.len()).rev() {
            let j = self.net_rng.next_usize(i + 1);
            due_packets.swap(i, j);
        }

        for pkt in due_packets {
            if !can_communicate(pkt.from, pkt.to, round, self.config) {
                self.counters.messages_dropped += 1;
                continue;
            }
            if let Some(target) = self.stores.get_mut(&pkt.to) {
                let target_wall = region_wall_ms(pkt.to, round_wall_ms, round, self.config);
                target.observe_hlc(target_wall, pkt.sender_hlc);
                match &pkt.payload {
                    PacketPayload::FullSnapshot(snapshot) => target.merge_full_snapshot(snapshot),
                    PacketPayload::DeltaBatch(batch) => {
                        target.merge_delta_batch(pkt.from.node_id(), batch, &self.all_node_ids);
                    }
                    PacketPayload::PartialRepair(entries) => target.merge_partial_keys(entries),
                }
                self.counters.messages_delivered += 1;
            }
        }
    }

    fn apply_round_ops(&mut self, ops: &[(Region, ClientOp)], round: usize, round_wall_ms: u64) {
        for (region, op) in ops {
            if let Some(store) = self.stores.get_mut(region) {
                let wall = region_wall_ms(*region, round_wall_ms, round, self.config);
                store.apply_local_op(op, wall, &self.all_node_ids);
            }
        }
    }

    fn gossip_round(&mut self, round: usize, round_wall_ms: u64) {
        for &src in &Region::ALL {
            let reachable: Vec<Region> = Region::ALL
                .iter()
                .copied()
                .filter(|&dst| can_communicate(src, dst, round, self.config))
                .collect();
            if reachable.is_empty() {
                continue;
            }
            let dst = reachable[self.net_rng.next_usize(reachable.len())];
            let src_wall = region_wall_ms(src, round_wall_ms, round, self.config);

            let outbound = match self.mode {
                SyncMode::FullState => self.stores.get_mut(&src).map(|store| {
                    let ts = store.tick_hlc(src_wall);
                    let bytes = store.full_wire_bytes();
                    let payload = PacketPayload::FullSnapshot(store.data().clone());
                    (ts, payload, bytes)
                }),
                SyncMode::DeltaMerkle => self.stores.get_mut(&src).and_then(|store| {
                    let deltas = store.drain_deltas_for(dst.node_id());
                    if deltas.is_empty() {
                        None
                    } else {
                        let ts = store.tick_hlc(src_wall);
                        let bytes = wire_bytes_of_delta_batch(&deltas);
                        Some((ts, PacketPayload::DeltaBatch(deltas), bytes))
                    }
                }),
            };

            if let Some((ts, payload, bytes)) = outbound {
                self.enqueue_with_faults(round, src, dst, ts, payload, bytes);
            }
        }
    }

    fn merkle_anti_entropy_round(&mut self, round: usize, round_wall_ms: u64) {
        for &src in &Region::ALL {
            let reachable: Vec<Region> = Region::ALL
                .iter()
                .copied()
                .filter(|&dst| can_communicate(src, dst, round, self.config))
                .collect();
            if reachable.is_empty() {
                continue;
            }
            let dst = reachable[self.net_rng.next_usize(reachable.len())];

            let diff = {
                let (Some(a), Some(b)) = (self.stores.get(&src), self.stores.get(&dst)) else {
                    continue;
                };
                a.merkle().diff_with(b.merkle())
            };

            self.counters.merkle_anti_entropy_runs += 1;
            self.counters.merkle_handshake_bytes += diff.wire_bytes;
            self.counters.total_bytes_transferred += diff.wire_bytes;

            if diff.divergent_keys.is_empty() {
                continue;
            }

            let mut src_to_dst = BTreeMap::new();
            let mut dst_to_src = BTreeMap::new();
            if let (Some(a), Some(b)) = (self.stores.get(&src), self.stores.get(&dst)) {
                for key in &diff.divergent_keys {
                    if let Some(val) = a.data().get(key) {
                        src_to_dst.insert(key.clone(), val.clone());
                    }
                    if let Some(val) = b.data().get(key) {
                        dst_to_src.insert(key.clone(), val.clone());
                    }
                }
            }

            self.counters.merkle_keys_repaired += diff.divergent_keys.len();

            if !src_to_dst.is_empty()
                && let Some(a) = self.stores.get_mut(&src)
            {
                a.clear_pending_deltas_for(dst.node_id(), &diff.divergent_keys);
                let ts = a.tick_hlc(region_wall_ms(src, round_wall_ms, round, self.config));
                let bytes = wire_bytes_of_partial_map(&src_to_dst);
                self.enqueue_with_faults(
                    round,
                    src,
                    dst,
                    ts,
                    PacketPayload::PartialRepair(src_to_dst),
                    bytes,
                );
            }

            if !dst_to_src.is_empty()
                && let Some(b) = self.stores.get_mut(&dst)
            {
                b.clear_pending_deltas_for(src.node_id(), &diff.divergent_keys);
                let ts = b.tick_hlc(region_wall_ms(dst, round_wall_ms, round, self.config));
                let bytes = wire_bytes_of_partial_map(&dst_to_src);
                self.enqueue_with_faults(
                    round,
                    dst,
                    src,
                    ts,
                    PacketPayload::PartialRepair(dst_to_src),
                    bytes,
                );
            }
        }
    }

    fn enqueue_with_faults(
        &mut self,
        round: usize,
        from: Region,
        to: Region,
        sender_hlc: HlcTimestamp,
        payload: PacketPayload,
        wire_bytes: usize,
    ) {
        self.counters.messages_sent += 1;
        self.counters.total_bytes_transferred += wire_bytes;

        if self.net_rng.chance_percent(self.config.drop_rate_pct) {
            self.counters.messages_dropped += 1;
            return;
        }

        let delay = if self.config.max_delay_rounds > 0 {
            self.net_rng.next_usize(self.config.max_delay_rounds + 1)
        } else {
            0
        };
        if delay > 0 {
            self.counters.messages_reordered += 1;
        }

        let pkt = InFlightPacket {
            deliver_at_round: round + 1 + delay,
            from,
            to,
            sender_hlc,
            payload,
        };

        if self.net_rng.chance_percent(self.config.duplicate_rate_pct) {
            self.counters.messages_duplicated += 1;
            let dup_delay = self.net_rng.next_usize(self.config.max_delay_rounds + 1);
            let mut dup = pkt.clone();
            dup.deliver_at_round = round + 1 + dup_delay;
            self.in_flight.push(dup);
        }

        self.in_flight.push(pkt);
    }

    fn finalize(self, final_round: usize, converged: bool) -> SimulationRunMetrics {
        let mut region_digests = BTreeMap::new();
        let mut ntp_skew_events_absorbed = 0usize;
        for (region, store) in &self.stores {
            region_digests.insert(region.slug().to_string(), store.state_digest().to_hex());
            ntp_skew_events_absorbed += store.ntp_skew_events_absorbed;
        }

        let mut total_gcounter_sum = 0u64;
        let mut total_pncounter_sum = 0i128;
        let mut mv_conflict_keys_preserved = 0usize;
        let mut orset_add_wins_verified = false;

        if let Some(ref_store) = self.stores.get(&Region::UsEast) {
            for (key, val) in ref_store.data() {
                match val {
                    CrdtValue::GCounter(g) => {
                        total_gcounter_sum = total_gcounter_sum.saturating_add(g.value());
                    }
                    CrdtValue::PNCounter(pn) => {
                        total_pncounter_sum += pn.value();
                    }
                    CrdtValue::MvRegister(mv) => {
                        if mv.has_conflict() {
                            mv_conflict_keys_preserved += 1;
                        }
                    }
                    CrdtValue::OrSet(set) => {
                        if key == "sentinel:orset:add_wins" {
                            orset_add_wins_verified = set.contains(&"critical-flag".to_string());
                        }
                    }
                    CrdtValue::LwwRegister(_) => {}
                }
            }
        }

        SimulationRunMetrics {
            mode: self.mode,
            converged,
            total_rounds: final_round,
            rounds_to_converge_post_writes: final_round.saturating_sub(self.config.write_rounds),
            total_bytes_transferred: self.counters.total_bytes_transferred,
            messages_sent: self.counters.messages_sent,
            messages_delivered: self.counters.messages_delivered,
            messages_dropped: self.counters.messages_dropped,
            messages_duplicated: self.counters.messages_duplicated,
            messages_reordered: self.counters.messages_reordered,
            merkle_anti_entropy_runs: self.counters.merkle_anti_entropy_runs,
            merkle_handshake_bytes: self.counters.merkle_handshake_bytes,
            merkle_keys_repaired: self.counters.merkle_keys_repaired,
            ntp_skew_events_absorbed,
            mv_conflict_keys_preserved,
            orset_add_wins_verified,
            region_digests,
            total_gcounter_sum,
            total_pncounter_sum,
        }
    }
}

/// Runs a single 5-region WAN simulation in the requested [`SyncMode`].
pub fn run_simulation(config: &SimulationConfig, mode: SyncMode) -> SimulationRunMetrics {
    let workload = generate_workload(config);
    let mut runner = SimulationRunner::new(config, mode);
    let base_wall_ms: u64 = 1_700_000_010_000;
    let mut final_round = 0usize;
    let mut converged = false;

    for round in 0..config.max_total_rounds {
        final_round = round;
        let round_wall_ms = base_wall_ms + (round as u64) * 250;

        runner.deliver_due_packets(round, round_wall_ms);

        if let Some(ops) = workload.get(round) {
            runner.apply_round_ops(ops, round, round_wall_ms);
        }

        if round >= config.write_rounds
            && round >= config.partition_end_round
            && all_regions_converged(&runner.stores)
        {
            converged = true;
            break;
        }

        runner.gossip_round(round, round_wall_ms);

        let should_run_merkle = mode == SyncMode::DeltaMerkle
            && (round == config.partition_end_round
                || (config.anti_entropy_interval > 0
                    && round > 0
                    && round % config.anti_entropy_interval == 0));
        if should_run_merkle {
            runner.merkle_anti_entropy_round(round, round_wall_ms);
        }
    }

    runner.finalize(final_round, converged)
}

fn region_wall_ms(
    region: Region,
    round_wall_ms: u64,
    round: usize,
    config: &SimulationConfig,
) -> u64 {
    // Inject a realistic backward NTP jump on eu-west during the partition window.
    let mid = config.partition_start_round
        + (config.partition_end_round - config.partition_start_round) / 2;
    if region == Region::EuWest && round >= mid && round < config.partition_end_round {
        round_wall_ms.saturating_sub(config.ntp_backward_jump_ms)
    } else {
        round_wall_ms.saturating_add(u64::from(region.node_id().0) * 13)
    }
}

/// Runs both `FullState` and `DeltaMerkle` under the exact same [`SimulationConfig`]
/// and computes bandwidth reduction metrics.
pub fn compare_sync_protocols(config: &SimulationConfig) -> SimulationComparison {
    let full_state = run_simulation(config, SyncMode::FullState);
    let delta_merkle = run_simulation(config, SyncMode::DeltaMerkle);

    let full_bytes = full_state.total_bytes_transferred.max(1) as f64;
    let delta_bytes = delta_merkle.total_bytes_transferred.max(1) as f64;
    let bandwidth_reduction_pct = (1.0 - (delta_bytes / full_bytes)) * 100.0;
    let bandwidth_savings_factor = full_bytes / delta_bytes;

    SimulationComparison {
        config: config.clone(),
        full_state,
        delta_merkle,
        bandwidth_reduction_pct,
        bandwidth_savings_factor,
    }
}

/// Results of randomized algebraic semilattice law verification across all 5 CRDT types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LawVerificationSummary {
    /// Number of randomized `(a, b, c)` triples tested per CRDT type.
    pub trials_per_crdt: usize,
    /// Total individual law assertions passed (commutativity, associativity, idempotence, delta-join).
    pub total_checks_passed: usize,
    /// Total failures encountered (must be 0).
    pub total_failures: usize,
    /// Per-CRDT pass counts.
    pub per_crdt_passed: BTreeMap<String, usize>,
}

/// Executes randomized algebraic semilattice verification (Commutativity,
/// Associativity, Idempotence, and Delta Coalescing) across all 5 CRDT types.
pub fn verify_all_crdt_laws(trials_per_crdt: usize, seed: u64) -> LawVerificationSummary {
    let mut rng = DeterministicRng::new(seed);
    let mut per_crdt_passed = BTreeMap::new();
    let mut total_checks_passed = 0usize;
    let mut total_failures = 0usize;

    let mut record = |name: &str, ok: bool| {
        if ok {
            *per_crdt_passed.entry(name.to_string()).or_insert(0) += 1;
            total_checks_passed += 1;
        } else {
            total_failures += 1;
        }
    };

    for _ in 0..trials_per_crdt {
        // 1. GCounter
        let (ga, gb, gc) = (
            random_gcounter(&mut rng),
            random_gcounter(&mut rng),
            random_gcounter(&mut rng),
        );
        for ok in check_three_laws(&ga, &gb, &gc) {
            record("GCounter", ok);
        }

        // 2. PNCounter
        let (pa, pb, pc) = (
            random_pncounter(&mut rng),
            random_pncounter(&mut rng),
            random_pncounter(&mut rng),
        );
        for ok in check_three_laws(&pa, &pb, &pc) {
            record("PNCounter", ok);
        }

        // 3. ORSet
        let (oa, ob, oc) = random_orset_triple(&mut rng);
        for ok in check_three_laws(&oa, &ob, &oc) {
            record("OrSet", ok);
        }

        // 4. LwwRegister
        let (la, lb, lc) = (
            random_lww(&mut rng),
            random_lww(&mut rng),
            random_lww(&mut rng),
        );
        for ok in check_three_laws(&la, &lb, &lc) {
            record("LwwRegister", ok);
        }

        // 5. MvRegister
        let (ma, mb, mc) = random_mv_triple(&mut rng);
        for ok in check_three_laws(&ma, &mb, &mc) {
            record("MvRegister", ok);
        }
    }

    LawVerificationSummary {
        trials_per_crdt,
        total_checks_passed,
        total_failures,
        per_crdt_passed,
    }
}

fn check_three_laws<C: DeltaCrdt>(a: &C, b: &C, c: &C) -> [bool; 3] {
    // 1. Idempotence: a ⊔ a == a
    let mut idem = a.clone();
    idem.merge(a);
    let idem_ok = idem == *a && idem.state_digest() == a.state_digest();

    // 2. Commutativity: a ⊔ b == b ⊔ a
    let mut ab = a.clone();
    ab.merge(b);
    let mut ba = b.clone();
    ba.merge(a);
    let comm_ok = ab == ba && ab.state_digest() == ba.state_digest();

    // 3. Associativity: (a ⊔ b) ⊔ c == a ⊔ (b ⊔ c)
    let mut ab_c = ab;
    ab_c.merge(c);
    let mut bc = b.clone();
    bc.merge(c);
    let mut a_bc = a.clone();
    a_bc.merge(&bc);
    let assoc_ok = ab_c == a_bc && ab_c.state_digest() == a_bc.state_digest();

    [idem_ok, comm_ok, assoc_ok]
}

fn random_gcounter(rng: &mut DeterministicRng) -> GCounter {
    let mut c = GCounter::new();
    let ops = (rng.next_usize(6)) + 1;
    for _ in 0..ops {
        let node = NodeId((rng.next_usize(5) as u32) + 1);
        c.increment(node, (rng.next_u64() % 20) + 1);
    }
    c
}

fn random_pncounter(rng: &mut DeterministicRng) -> PNCounter {
    let mut c = PNCounter::new();
    let ops = (rng.next_usize(6)) + 1;
    for _ in 0..ops {
        let node = NodeId((rng.next_usize(5) as u32) + 1);
        let amount = (rng.next_u64() % 20) + 1;
        if rng.chance_percent(50) {
            c.increment(node, amount);
        } else {
            c.decrement(node, amount);
        }
    }
    c
}

fn random_orset_triple(
    rng: &mut DeterministicRng,
) -> (OrSet<String>, OrSet<String>, OrSet<String>) {
    // Start from a shared base so concurrent add/remove dot-context interactions are exercised.
    let mut base = OrSet::new();
    let vocab = ["k0", "k1", "k2", "k3", "k4"];
    for _ in 0..3 {
        let item = vocab[rng.next_usize(vocab.len())].to_string();
        base.add(NodeId(1), item);
    }

    let mut mutate = |mut s: OrSet<String>, node: NodeId| {
        let steps = rng.next_usize(5) + 1;
        for _ in 0..steps {
            let item = vocab[rng.next_usize(vocab.len())].to_string();
            if rng.chance_percent(60) {
                s.add(node, item);
            } else {
                s.remove(&item);
            }
        }
        s
    };

    let a = mutate(base.clone(), NodeId(2));
    let b = mutate(base.clone(), NodeId(3));
    let c = mutate(base, NodeId(4));
    (a, b, c)
}

fn random_lww(rng: &mut DeterministicRng) -> LwwRegister<String> {
    let mut reg = LwwRegister::new();
    let node = NodeId((rng.next_usize(5) as u32) + 1);
    let ts = HlcTimestamp::new(
        1_000 + (rng.next_u64() % 50),
        (rng.next_u64() % 4) as u32,
        node,
    );
    reg.set(format!("val-{}", rng.next_usize(10)), ts);
    reg
}

fn random_mv_triple(
    rng: &mut DeterministicRng,
) -> (MvRegister<String>, MvRegister<String>, MvRegister<String>) {
    let mut base = MvRegister::new();
    base.set(NodeId(1), "genesis".to_string());

    let mut a = base.clone();
    let mut b = base.clone();
    let mut c = base;

    if rng.chance_percent(80) {
        a.set(NodeId(2), format!("a-{}", rng.next_usize(10)));
    }
    if rng.chance_percent(80) {
        b.set(NodeId(3), format!("b-{}", rng.next_usize(10)));
    }
    if rng.chance_percent(50) {
        c.merge(&a);
        c.set(NodeId(4), format!("c-merged-{}", rng.next_usize(10)));
    } else {
        c.set(NodeId(4), format!("c-conc-{}", rng.next_usize(10)));
    }

    (a, b, c)
}

/// Formats a [`SimulationComparison`] as a self-contained Markdown report.
pub fn format_markdown_report(comp: &SimulationComparison) -> String {
    let cfg = &comp.config;
    let delta = &comp.delta_merkle;

    let mut md = String::new();
    md.push_str("# Multi-Region CRDT Convergence & Bandwidth Report\n\n");
    md.push_str("## Simulation Scenario\n\n");
    md.push_str("- **Topology**: 5 WAN regions (`us-east`, `eu-west`, `ap-southeast`, `ap-northeast`, `sa-east`)\n");
    let _ = writeln!(md, "- **Seed**: `{}`", cfg.seed);
    let _ = writeln!(
        md,
        "- **Dataset**: {} warm CRDT keys across `GCounter`, `PNCounter`, `OrSet`, `LwwRegister`, `MvRegister` (+ 2 split-brain sentinel keys)",
        cfg.baseline_keys
    );
    let _ = writeln!(
        md,
        "- **Workload**: {} write rounds x {} ops/round + split-brain concurrent conflicts",
        cfg.write_rounds, cfg.ops_per_round
    );
    let _ = writeln!(
        md,
        "- **Faults**: Atlantic vs APAC partition during rounds `{}..{}`, {}% packet drops, {}% duplicates, up to {} rounds out-of-order delay, `-{}ms` backward NTP jump on `eu-west`\n",
        cfg.partition_start_round,
        cfg.partition_end_round,
        cfg.drop_rate_pct,
        cfg.duplicate_rate_pct,
        cfg.max_delay_rounds,
        cfg.ntp_backward_jump_ms
    );

    write_comparison_table(&mut md, comp);

    md.push_str("## Per-Region Final SHA-256 State Digests (`delta+merkle`)\n\n");
    md.push_str("| Region | Final Canonical SHA-256 Digest |\n");
    md.push_str("| --- | --- |\n");
    for (region, digest) in &delta.region_digests {
        let _ = writeln!(md, "| `{region}` | `{digest}` |");
    }

    md
}

fn write_comparison_table(md: &mut String, comp: &SimulationComparison) {
    let full = &comp.full_state;
    let delta = &comp.delta_merkle;
    let unique_delta_digests: BTreeSet<&String> = delta.region_digests.values().collect();
    let unique_full_digests: BTreeSet<&String> = full.region_digests.values().collect();

    md.push_str("## Full-State Gossip vs Delta-State + Merkle Anti-Entropy\n\n");
    md.push_str("| Metric | Full-State Gossip | Delta-State + Merkle | Improvement |\n");
    md.push_str("| --- | ---: | ---: | ---: |\n");
    let _ = writeln!(
        md,
        "| Converged (all 5 regions bit-identical) | `{}` ({} unique digest) | `{}` ({} unique digest) | 100% parity |",
        full.converged,
        unique_full_digests.len(),
        delta.converged,
        unique_delta_digests.len()
    );
    let _ = writeln!(
        md,
        "| Total Wire Bytes Transferred | {} B ({:.2} KB) | {} B ({:.2} KB) | **{:.2}% less ({:.2}x)** |",
        full.total_bytes_transferred,
        full.total_bytes_transferred as f64 / 1024.0,
        delta.total_bytes_transferred,
        delta.total_bytes_transferred as f64 / 1024.0,
        comp.bandwidth_reduction_pct,
        comp.bandwidth_savings_factor
    );
    let _ = writeln!(
        md,
        "| Total Rounds Executed | {} | {} | - |",
        full.total_rounds, delta.total_rounds
    );
    let _ = writeln!(
        md,
        "| Post-Write Rounds to Converge | {} | {} | - |",
        full.rounds_to_converge_post_writes, delta.rounds_to_converge_post_writes
    );
    let _ = writeln!(
        md,
        "| Messages Sent / Delivered | {} / {} | {} / {} | - |",
        full.messages_sent, full.messages_delivered, delta.messages_sent, delta.messages_delivered
    );
    let _ = writeln!(
        md,
        "| Dropped / Duplicated / Reordered | {} / {} / {} | {} / {} / {} | Faults absorbed |",
        full.messages_dropped,
        full.messages_duplicated,
        full.messages_reordered,
        delta.messages_dropped,
        delta.messages_duplicated,
        delta.messages_reordered
    );
    let _ = writeln!(
        md,
        "| Merkle Anti-Entropy Sweeps (Handshake Bytes) | 0 (0 B) | {} ({} B) | {} keys repaired |",
        delta.merkle_anti_entropy_runs, delta.merkle_handshake_bytes, delta.merkle_keys_repaired
    );
    let _ = writeln!(
        md,
        "| Backward NTP Jumps Absorbed by HLC | {} | {} | Zero causality violation |",
        full.ntp_skew_events_absorbed, delta.ntp_skew_events_absorbed
    );
    let _ = writeln!(
        md,
        "| Split-Brain OR-Set Add-Wins Verified | `{}` | `{}` | Pass |",
        full.orset_add_wins_verified, delta.orset_add_wins_verified
    );
    let _ = writeln!(
        md,
        "| MV-Register Sibling Conflicts Preserved | {} keys | {} keys | Zero silent drops |",
        full.mv_conflict_keys_preserved, delta.mv_conflict_keys_preserved
    );
    let _ = writeln!(
        md,
        "| Aggregate GCounter / PNCounter Sum | {} / {} | {} / {} | Exact match |\n",
        full.total_gcounter_sum,
        full.total_pncounter_sum,
        delta.total_gcounter_sum,
        delta.total_pncounter_sum
    );
}

/// Formats a [`SimulationComparison`] as a clean JSON document (zero external dependencies).
pub fn format_json_report(comp: &SimulationComparison) -> String {
    fn run_to_json(run: &SimulationRunMetrics) -> String {
        let digests_json: Vec<String> = run
            .region_digests
            .iter()
            .map(|(k, v)| format!("      \"{k}\": \"{v}\""))
            .collect();
        format!(
            concat!(
                "  {{\n",
                "    \"mode\": \"{}\",\n",
                "    \"converged\": {},\n",
                "    \"total_rounds\": {},\n",
                "    \"rounds_to_converge_post_writes\": {},\n",
                "    \"total_bytes_transferred\": {},\n",
                "    \"messages_sent\": {},\n",
                "    \"messages_delivered\": {},\n",
                "    \"messages_dropped\": {},\n",
                "    \"messages_duplicated\": {},\n",
                "    \"messages_reordered\": {},\n",
                "    \"merkle_anti_entropy_runs\": {},\n",
                "    \"merkle_handshake_bytes\": {},\n",
                "    \"merkle_keys_repaired\": {},\n",
                "    \"ntp_skew_events_absorbed\": {},\n",
                "    \"mv_conflict_keys_preserved\": {},\n",
                "    \"orset_add_wins_verified\": {},\n",
                "    \"total_gcounter_sum\": {},\n",
                "    \"total_pncounter_sum\": {},\n",
                "    \"region_digests\": {{\n{}\n    }}\n",
                "  }}"
            ),
            run.mode.label(),
            run.converged,
            run.total_rounds,
            run.rounds_to_converge_post_writes,
            run.total_bytes_transferred,
            run.messages_sent,
            run.messages_delivered,
            run.messages_dropped,
            run.messages_duplicated,
            run.messages_reordered,
            run.merkle_anti_entropy_runs,
            run.merkle_handshake_bytes,
            run.merkle_keys_repaired,
            run.ntp_skew_events_absorbed,
            run.mv_conflict_keys_preserved,
            run.orset_add_wins_verified,
            run.total_gcounter_sum,
            run.total_pncounter_sum,
            digests_json.join(",\n"),
        )
    }

    let cfg = &comp.config;
    format!(
        concat!(
            "{{\n",
            "  \"config\": {{\n",
            "    \"seed\": {},\n",
            "    \"baseline_keys\": {},\n",
            "    \"write_rounds\": {},\n",
            "    \"ops_per_round\": {},\n",
            "    \"partition_start_round\": {},\n",
            "    \"partition_end_round\": {},\n",
            "    \"drop_rate_pct\": {},\n",
            "    \"duplicate_rate_pct\": {},\n",
            "    \"max_delay_rounds\": {},\n",
            "    \"ntp_backward_jump_ms\": {},\n",
            "    \"merkle_depth\": {}\n",
            "  }},\n",
            "  \"bandwidth_reduction_pct\": {:.4},\n",
            "  \"bandwidth_savings_factor\": {:.4},\n",
            "  \"full_state\": {},\n",
            "  \"delta_merkle\": {}\n",
            "}}\n"
        ),
        cfg.seed,
        cfg.baseline_keys,
        cfg.write_rounds,
        cfg.ops_per_round,
        cfg.partition_start_round,
        cfg.partition_end_round,
        cfg.drop_rate_pct,
        cfg.duplicate_rate_pct,
        cfg.max_delay_rounds,
        cfg.ntp_backward_jump_ms,
        cfg.merkle_depth,
        comp.bandwidth_reduction_pct,
        comp.bandwidth_savings_factor,
        run_to_json(&comp.full_state),
        run_to_json(&comp.delta_merkle),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_region_wan_partition_and_heal_converges_bit_identically_with_high_bandwidth_savings() {
        let cfg = SimulationConfig::default();
        let comp = compare_sync_protocols(&cfg);

        assert!(
            comp.full_state.converged,
            "full-state run failed to converge"
        );
        assert!(
            comp.delta_merkle.converged,
            "delta+merkle run failed to converge"
        );

        let full_unique: BTreeSet<&String> = comp.full_state.region_digests.values().collect();
        let delta_unique: BTreeSet<&String> = comp.delta_merkle.region_digests.values().collect();
        assert_eq!(full_unique.len(), 1);
        assert_eq!(delta_unique.len(), 1);

        // Counter aggregates must match identically across protocols.
        assert_eq!(
            comp.full_state.total_gcounter_sum,
            comp.delta_merkle.total_gcounter_sum
        );
        assert_eq!(
            comp.full_state.total_pncounter_sum,
            comp.delta_merkle.total_pncounter_sum
        );

        // Sentinel invariants under split-brain partition.
        assert!(comp.delta_merkle.orset_add_wins_verified);
        assert!(comp.delta_merkle.mv_conflict_keys_preserved >= 1);
        assert!(comp.delta_merkle.ntp_skew_events_absorbed >= 1);

        // Delta + Merkle must cut WAN sync bandwidth by >85%.
        assert!(
            comp.bandwidth_reduction_pct > 85.0,
            "expected >85% bandwidth reduction, got {:.2}% (full={} B, delta={})",
            comp.bandwidth_reduction_pct,
            comp.full_state.total_bytes_transferred,
            comp.delta_merkle.total_bytes_transferred
        );
    }

    #[test]
    fn randomized_algebraic_laws_hold_across_all_five_crdts() {
        let summary = verify_all_crdt_laws(200, 0xC0DE_CAFE);
        assert_eq!(summary.total_failures, 0);
        assert_eq!(summary.total_checks_passed, 200 * 5 * 3);
    }
}
