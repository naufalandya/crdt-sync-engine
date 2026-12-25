//! Mathematically sound Delta-State CRDTs forming join-semilattices.
//!
//! Every CRDT in this module satisfies the three join-semilattice laws:
//! - **Commutativity**: `a ⊔ b == b ⊔ a`
//! - **Associativity**: `(a ⊔ b) ⊔ c == a ⊔ (b ⊔ c)`
//! - **Idempotence**: `a ⊔ a == a`
//!
//! Mutations return compact deltas (`DeltaCrdt::Delta`) that can be coalesced
//! via [`DeltaCrdt::join_delta`] and shipped over unreliable networks with
//! duplicate or out-of-order delivery.

use std::collections::{BTreeMap, BTreeSet};

use crate::hlc::{HlcTimestamp, NodeId};
use crate::merkle::{Digest, Sha256};

/// Unified interface for Delta-State CRDTs (Almeida, Shoker, Baquero 2018).
pub trait DeltaCrdt: Clone + PartialEq {
    /// Compact delta representation carrying only recent mutations.
    type Delta: Clone + PartialEq;

    /// Full-state join-semilattice merge: `self <- self ⊔ other`.
    fn merge(&mut self, other: &Self);

    /// Delta-state merge: `self <- self ⊔ delta`.
    fn merge_delta(&mut self, delta: &Self::Delta);

    /// Coalesces two deltas into a single delta: `a ⊔ b`.
    fn join_delta(a: &Self::Delta, b: &Self::Delta) -> Self::Delta;

    /// Estimated serialized wire size of the full CRDT state in bytes.
    fn wire_bytes(&self) -> usize;

    /// Estimated serialized wire size of a delta in bytes.
    fn delta_wire_bytes(delta: &Self::Delta) -> usize;

    /// Computes a canonical SHA-256 digest of the CRDT state for anti-entropy comparison.
    fn state_digest(&self) -> Digest;
}

/// Helper trait for deterministic byte serialization of CRDT payloads.
pub trait CanonicalBytes {
    /// Feeds canonical bytes of `self` into a [`Sha256`] hasher.
    fn write_canonical(&self, hasher: &mut Sha256);

    /// Estimated wire size of `self` in bytes.
    fn canonical_wire_bytes(&self) -> usize;
}

impl CanonicalBytes for String {
    fn write_canonical(&self, hasher: &mut Sha256) {
        hasher.update(&(self.len() as u64).to_be_bytes());
        hasher.update(self.as_bytes());
    }

    fn canonical_wire_bytes(&self) -> usize {
        4 + self.len()
    }
}

impl CanonicalBytes for u64 {
    fn write_canonical(&self, hasher: &mut Sha256) {
        hasher.update(&self.to_be_bytes());
    }

    fn canonical_wire_bytes(&self) -> usize {
        8
    }
}

impl CanonicalBytes for i64 {
    fn write_canonical(&self, hasher: &mut Sha256) {
        hasher.update(&self.to_be_bytes());
    }

    fn canonical_wire_bytes(&self) -> usize {
        8
    }
}

// ============================================================================
// 1. GCounter (Grow-Only Counter)
// ============================================================================

/// Grow-only distributed counter backed by a per-node monotonic vector.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GCounter {
    counts: BTreeMap<NodeId, u64>,
}

/// Compact delta for [`GCounter`] carrying only modified `(NodeId, count)` slots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GCounterDelta {
    counts: BTreeMap<NodeId, u64>,
}

impl GCounter {
    /// Creates a new zero-initialized [`GCounter`].
    pub const fn new() -> Self {
        Self {
            counts: BTreeMap::new(),
        }
    }

    /// Increments `node`'s counter slot by `by` and returns the minimal delta.
    pub fn increment(&mut self, node: NodeId, by: u64) -> GCounterDelta {
        let entry = self.counts.entry(node).or_insert(0);
        *entry = entry.saturating_add(by);
        let mut delta = BTreeMap::new();
        delta.insert(node, *entry);
        GCounterDelta { counts: delta }
    }

    /// Returns the total counter value across all replicas (saturating sum).
    pub fn value(&self) -> u64 {
        self.counts
            .values()
            .fold(0u64, |acc, &v| acc.saturating_add(v))
    }

    /// Returns the per-node counter map.
    pub const fn slots(&self) -> &BTreeMap<NodeId, u64> {
        &self.counts
    }
}

impl DeltaCrdt for GCounter {
    type Delta = GCounterDelta;

    fn merge(&mut self, other: &Self) {
        for (&node, &val) in &other.counts {
            let entry = self.counts.entry(node).or_insert(0);
            if val > *entry {
                *entry = val;
            }
        }
    }

    fn merge_delta(&mut self, delta: &Self::Delta) {
        for (&node, &val) in &delta.counts {
            let entry = self.counts.entry(node).or_insert(0);
            if val > *entry {
                *entry = val;
            }
        }
    }

    fn join_delta(a: &Self::Delta, b: &Self::Delta) -> Self::Delta {
        let mut counts = a.counts.clone();
        for (&node, &val) in &b.counts {
            let entry = counts.entry(node).or_insert(0);
            if val > *entry {
                *entry = val;
            }
        }
        GCounterDelta { counts }
    }

    fn wire_bytes(&self) -> usize {
        // 4-byte entry count + 12 bytes per (u32 node_id, u64 count).
        4 + self.counts.len() * 12
    }

    fn delta_wire_bytes(delta: &Self::Delta) -> usize {
        4 + delta.counts.len() * 12
    }

    fn state_digest(&self) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(b"crdt:gcounter:v1:");
        hasher.update(&(self.counts.len() as u64).to_be_bytes());
        for (&node, &val) in &self.counts {
            hasher.update(&node.0.to_be_bytes());
            hasher.update(&val.to_be_bytes());
        }
        hasher.finalize()
    }
}

// ============================================================================
// 2. PNCounter (Positive-Negative Counter)
// ============================================================================

/// Increment/decrement distributed counter composed of two [`GCounter`]s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PNCounter {
    pos: GCounter,
    neg: GCounter,
}

/// Compact delta for [`PNCounter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PNCounterDelta {
    pos: GCounterDelta,
    neg: GCounterDelta,
}

impl PNCounter {
    /// Creates a new zero-initialized [`PNCounter`].
    pub const fn new() -> Self {
        Self {
            pos: GCounter::new(),
            neg: GCounter::new(),
        }
    }

    /// Increments the counter for `node` by `by` and returns the minimal delta.
    pub fn increment(&mut self, node: NodeId, by: u64) -> PNCounterDelta {
        let pos = self.pos.increment(node, by);
        PNCounterDelta {
            pos,
            neg: GCounterDelta::default(),
        }
    }

    /// Decrements the counter for `node` by `by` and returns the minimal delta.
    pub fn decrement(&mut self, node: NodeId, by: u64) -> PNCounterDelta {
        let neg = self.neg.increment(node, by);
        PNCounterDelta {
            pos: GCounterDelta::default(),
            neg,
        }
    }

    /// Returns the signed counter value (`positive - negative`).
    pub fn value(&self) -> i128 {
        i128::from(self.pos.value()) - i128::from(self.neg.value())
    }
}

impl DeltaCrdt for PNCounter {
    type Delta = PNCounterDelta;

    fn merge(&mut self, other: &Self) {
        self.pos.merge(&other.pos);
        self.neg.merge(&other.neg);
    }

    fn merge_delta(&mut self, delta: &Self::Delta) {
        self.pos.merge_delta(&delta.pos);
        self.neg.merge_delta(&delta.neg);
    }

    fn join_delta(a: &Self::Delta, b: &Self::Delta) -> Self::Delta {
        PNCounterDelta {
            pos: GCounter::join_delta(&a.pos, &b.pos),
            neg: GCounter::join_delta(&a.neg, &b.neg),
        }
    }

    fn wire_bytes(&self) -> usize {
        self.pos.wire_bytes() + self.neg.wire_bytes()
    }

    fn delta_wire_bytes(delta: &Self::Delta) -> usize {
        GCounter::delta_wire_bytes(&delta.pos) + GCounter::delta_wire_bytes(&delta.neg)
    }

    fn state_digest(&self) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(b"crdt:pncounter:v1:");
        hasher.update(self.pos.state_digest().as_bytes());
        hasher.update(self.neg.state_digest().as_bytes());
        hasher.finalize()
    }
}

// ============================================================================
// 3. ORSet (Observed-Remove Set with Causal Dot-Context, Add-Wins)
// ============================================================================

/// Unique event identifier `(NodeId, sequence_number)` tagging each OR-Set addition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dot {
    /// Replica that generated this addition event.
    pub node: NodeId,
    /// Monotonically increasing per-replica counter starting at 1.
    pub seq: u64,
}

impl Dot {
    /// Creates a new causal [`Dot`].
    pub const fn new(node: NodeId, seq: u64) -> Self {
        Self { node, seq }
    }
}

/// Compact causal context combining a contiguous version vector with a sparse
/// dot cloud so out-of-order deltas never falsely mark unseen dots as observed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CausalContext {
    vv: BTreeMap<NodeId, u64>,
    cloud: BTreeSet<Dot>,
}

impl CausalContext {
    /// Creates an empty [`CausalContext`].
    pub const fn new() -> Self {
        Self {
            vv: BTreeMap::new(),
            cloud: BTreeSet::new(),
        }
    }

    /// Returns `true` if `dot` has already been observed in this context.
    pub fn contains(&self, dot: Dot) -> bool {
        let contiguous = self.vv.get(&dot.node).copied().unwrap_or(0);
        dot.seq <= contiguous || self.cloud.contains(&dot)
    }

    /// Allocates the next contiguous [`Dot`] for `node` and records it in the context.
    pub fn next_dot(&mut self, node: NodeId) -> Dot {
        let next_seq = self.vv.get(&node).copied().unwrap_or(0).saturating_add(1);
        self.vv.insert(node, next_seq);
        self.compact();
        Dot::new(node, next_seq)
    }

    /// Inserts an arbitrary [`Dot`] into the context and compacts contiguous runs.
    pub fn insert_dot(&mut self, dot: Dot) {
        if dot.seq == 0 {
            return;
        }
        let contiguous = self.vv.get(&dot.node).copied().unwrap_or(0);
        if dot.seq <= contiguous {
            return;
        }
        self.cloud.insert(dot);
        self.compact();
    }

    /// Joins another [`CausalContext`] into `self` and compacts contiguous dots.
    pub fn join(&mut self, other: &Self) {
        for (&node, &seq) in &other.vv {
            let entry = self.vv.entry(node).or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
        }
        for &dot in &other.cloud {
            self.cloud.insert(dot);
        }
        self.compact();
    }

    /// Absorbs contiguous dots from `cloud` into `vv` to keep metadata compact and canonical.
    fn compact(&mut self) {
        let mut remaining = BTreeSet::new();
        let old_cloud = std::mem::take(&mut self.cloud);
        for dot in old_cloud {
            let entry = self.vv.entry(dot.node).or_insert(0);
            if dot.seq <= *entry {
                continue;
            }
            if dot.seq == entry.saturating_add(1) {
                *entry = dot.seq;
            } else {
                remaining.insert(dot);
            }
        }
        // Clean out zero entries so canonical equality holds.
        self.vv.retain(|_, seq| *seq > 0);
        self.cloud = remaining;
    }

    fn wire_bytes(&self) -> usize {
        4 + self.vv.len() * 12 + 4 + self.cloud.len() * 12
    }

    fn write_canonical(&self, hasher: &mut Sha256) {
        hasher.update(&(self.vv.len() as u64).to_be_bytes());
        for (&node, &seq) in &self.vv {
            hasher.update(&node.0.to_be_bytes());
            hasher.update(&seq.to_be_bytes());
        }
        hasher.update(&(self.cloud.len() as u64).to_be_bytes());
        for dot in &self.cloud {
            hasher.update(&dot.node.0.to_be_bytes());
            hasher.update(&dot.seq.to_be_bytes());
        }
    }
}

/// Observed-Remove Set (Add-Wins OR-Set) with causal dot-context.
///
/// Concurrent `add(x)` and `remove(x)` resolve in favor of `add(x)` because the
/// concurrent add carries a fresh [`Dot`] absent from the remover's [`CausalContext`].
/// Removing an element and re-adding it later works cleanly without permanent tombstones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrSet<T: Ord> {
    entries: BTreeMap<T, BTreeSet<Dot>>,
    ctx: CausalContext,
}

impl<T: Ord> Default for OrSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Delta representation for [`OrSet<T>`], carrying only mutated element dots
/// and the minimal causal context required for exact add-wins semantics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrSetDelta<T: Ord> {
    entries: BTreeMap<T, BTreeSet<Dot>>,
    ctx: CausalContext,
}

impl<T: Ord> Default for OrSetDelta<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            ctx: CausalContext::new(),
        }
    }
}

impl<T: Ord> OrSet<T> {
    /// Creates an empty [`OrSet`].
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            ctx: CausalContext::new(),
        }
    }
}

impl<T: Ord + Clone> OrSet<T> {
    /// Adds `value` on behalf of `node`, superseding locally observed dots for `value`
    /// and returning the minimal delta.
    pub fn add(&mut self, node: NodeId, value: T) -> OrSetDelta<T> {
        let mut delta_ctx = CausalContext::new();
        if let Some(old_dots) = self.entries.remove(&value) {
            for dot in old_dots {
                delta_ctx.insert_dot(dot);
            }
        }

        let fresh = self.ctx.next_dot(node);
        delta_ctx.insert_dot(fresh);

        let mut dot_set = BTreeSet::new();
        dot_set.insert(fresh);
        self.entries.insert(value.clone(), dot_set.clone());

        let mut delta_entries = BTreeMap::new();
        delta_entries.insert(value, dot_set);
        OrSetDelta {
            entries: delta_entries,
            ctx: delta_ctx,
        }
    }

    /// Removes all currently observed dots for `value` and returns a removal delta.
    pub fn remove(&mut self, value: &T) -> OrSetDelta<T> {
        let mut delta_ctx = CausalContext::new();
        if let Some(observed_dots) = self.entries.remove(value) {
            for dot in observed_dots {
                delta_ctx.insert_dot(dot);
            }
        }
        OrSetDelta {
            entries: BTreeMap::new(),
            ctx: delta_ctx,
        }
    }

    /// Returns `true` if `value` is currently a member of the set.
    pub fn contains(&self, value: &T) -> bool {
        self.entries.contains_key(value)
    }

    /// Returns the number of live elements in the set.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the set has no live elements.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a sorted list of live elements.
    pub fn elements(&self) -> Vec<&T> {
        self.entries.keys().collect()
    }

    fn join_components(
        lhs_entries: &BTreeMap<T, BTreeSet<Dot>>,
        lhs_ctx: &CausalContext,
        rhs_entries: &BTreeMap<T, BTreeSet<Dot>>,
        rhs_ctx: &CausalContext,
    ) -> (BTreeMap<T, BTreeSet<Dot>>, CausalContext) {
        let mut merged_entries: BTreeMap<T, BTreeSet<Dot>> = BTreeMap::new();

        for (val, lhs_dots) in lhs_entries {
            let rhs_dots = rhs_entries.get(val);
            let mut surviving = BTreeSet::new();
            for &dot in lhs_dots {
                let in_rhs = rhs_dots.is_some_and(|set| set.contains(&dot));
                if in_rhs || !rhs_ctx.contains(dot) {
                    surviving.insert(dot);
                }
            }
            if !surviving.is_empty() {
                merged_entries.insert(val.clone(), surviving);
            }
        }

        for (val, rhs_dots) in rhs_entries {
            let lhs_dots = lhs_entries.get(val);
            for &dot in rhs_dots {
                let in_lhs = lhs_dots.is_some_and(|set| set.contains(&dot));
                if !in_lhs && !lhs_ctx.contains(dot) {
                    merged_entries.entry(val.clone()).or_default().insert(dot);
                }
            }
        }

        let mut merged_ctx = lhs_ctx.clone();
        merged_ctx.join(rhs_ctx);
        (merged_entries, merged_ctx)
    }
}

impl<T: Ord + Clone + CanonicalBytes> DeltaCrdt for OrSet<T> {
    type Delta = OrSetDelta<T>;

    fn merge(&mut self, other: &Self) {
        let (entries, ctx) =
            Self::join_components(&self.entries, &self.ctx, &other.entries, &other.ctx);
        self.entries = entries;
        self.ctx = ctx;
    }

    fn merge_delta(&mut self, delta: &Self::Delta) {
        let (entries, ctx) =
            Self::join_components(&self.entries, &self.ctx, &delta.entries, &delta.ctx);
        self.entries = entries;
        self.ctx = ctx;
    }

    fn join_delta(a: &Self::Delta, b: &Self::Delta) -> Self::Delta {
        let (entries, ctx) = Self::join_components(&a.entries, &a.ctx, &b.entries, &b.ctx);
        OrSetDelta { entries, ctx }
    }

    fn wire_bytes(&self) -> usize {
        let entries_bytes: usize = self
            .entries
            .iter()
            .map(|(k, dots)| k.canonical_wire_bytes() + 4 + dots.len() * 12)
            .sum();
        4 + entries_bytes + self.ctx.wire_bytes()
    }

    fn delta_wire_bytes(delta: &Self::Delta) -> usize {
        let entries_bytes: usize = delta
            .entries
            .iter()
            .map(|(k, dots)| k.canonical_wire_bytes() + 4 + dots.len() * 12)
            .sum();
        4 + entries_bytes + delta.ctx.wire_bytes()
    }

    fn state_digest(&self) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(b"crdt:orset:v1:");
        hasher.update(&(self.entries.len() as u64).to_be_bytes());
        for (val, dots) in &self.entries {
            val.write_canonical(&mut hasher);
            hasher.update(&(dots.len() as u64).to_be_bytes());
            for dot in dots {
                hasher.update(&dot.node.0.to_be_bytes());
                hasher.update(&dot.seq.to_be_bytes());
            }
        }
        self.ctx.write_canonical(&mut hasher);
        hasher.finalize()
    }
}

// ============================================================================
// 4. LwwRegister (HLC-backed Last-Write-Wins Register)
// ============================================================================

/// HLC-backed Last-Write-Wins Register.
///
/// Resolves concurrent updates using the total order `(HlcTimestamp, value)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LwwRegister<T> {
    entry: Option<(HlcTimestamp, T)>,
}

impl<T> Default for LwwRegister<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Delta representation for [`LwwRegister<T>`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LwwRegisterDelta<T> {
    entry: Option<(HlcTimestamp, T)>,
}

impl<T> Default for LwwRegisterDelta<T> {
    fn default() -> Self {
        Self { entry: None }
    }
}

impl<T> LwwRegister<T> {
    /// Creates an empty [`LwwRegister`].
    pub const fn new() -> Self {
        Self { entry: None }
    }
}

impl<T: Clone + Ord> LwwRegister<T> {
    /// Sets `value` at `timestamp` if it supersedes the current entry,
    /// returning a delta carrying the winning entry.
    pub fn set(&mut self, value: T, timestamp: HlcTimestamp) -> LwwRegisterDelta<T> {
        let candidate = (timestamp, value);
        let should_replace = match &self.entry {
            None => true,
            Some(current) => candidate > *current,
        };
        if should_replace {
            self.entry = Some(candidate);
        }
        LwwRegisterDelta {
            entry: self.entry.clone(),
        }
    }

    /// Returns the current winning value, if any.
    pub fn value(&self) -> Option<&T> {
        self.entry.as_ref().map(|(_, v)| v)
    }

    /// Returns the timestamp of the current winning value, if any.
    pub fn timestamp(&self) -> Option<HlcTimestamp> {
        self.entry.as_ref().map(|(ts, _)| *ts)
    }

    fn merge_option(lhs: &mut Option<(HlcTimestamp, T)>, rhs: Option<&(HlcTimestamp, T)>) {
        if let Some(other) = rhs {
            let take_other = match lhs {
                None => true,
                Some(current) => other > current,
            };
            if take_other {
                *lhs = Some(other.clone());
            }
        }
    }
}

impl<T: Clone + Ord + CanonicalBytes> DeltaCrdt for LwwRegister<T> {
    type Delta = LwwRegisterDelta<T>;

    fn merge(&mut self, other: &Self) {
        Self::merge_option(&mut self.entry, other.entry.as_ref());
    }

    fn merge_delta(&mut self, delta: &Self::Delta) {
        Self::merge_option(&mut self.entry, delta.entry.as_ref());
    }

    fn join_delta(a: &Self::Delta, b: &Self::Delta) -> Self::Delta {
        let mut entry = a.entry.clone();
        Self::merge_option(&mut entry, b.entry.as_ref());
        LwwRegisterDelta { entry }
    }

    fn wire_bytes(&self) -> usize {
        match &self.entry {
            None => 1,
            Some((_, v)) => 1 + HlcTimestamp::WIRE_BYTES + v.canonical_wire_bytes(),
        }
    }

    fn delta_wire_bytes(delta: &Self::Delta) -> usize {
        match &delta.entry {
            None => 1,
            Some((_, v)) => 1 + HlcTimestamp::WIRE_BYTES + v.canonical_wire_bytes(),
        }
    }

    fn state_digest(&self) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(b"crdt:lwwreg:v1:");
        match &self.entry {
            None => hasher.update(&[0u8]),
            Some((ts, val)) => {
                hasher.update(&[1u8]);
                hasher.update(&ts.to_bytes());
                val.write_canonical(&mut hasher);
            }
        }
        hasher.finalize()
    }
}

// ============================================================================
// 5. MvRegister (Multi-Value Register with Version Vectors)
// ============================================================================

/// Causal Version Vector mapping each replica [`NodeId`] to its logical write counter.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionVector {
    clocks: BTreeMap<NodeId, u64>,
}

impl VersionVector {
    /// Creates an empty [`VersionVector`].
    pub const fn new() -> Self {
        Self {
            clocks: BTreeMap::new(),
        }
    }

    /// Returns the counter for `node` (0 if absent).
    pub fn get(&self, node: NodeId) -> u64 {
        self.clocks.get(&node).copied().unwrap_or(0)
    }

    /// Increments `node`'s counter by 1.
    pub fn increment(&mut self, node: NodeId) {
        let next = self.get(node).saturating_add(1);
        self.clocks.insert(node, next);
    }

    /// Merges `other` pointwise into `self` (`self[k] = max(self[k], other[k])`).
    pub fn merge(&mut self, other: &Self) {
        for (&node, &seq) in &other.clocks {
            if seq == 0 {
                continue;
            }
            let entry = self.clocks.entry(node).or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
        }
    }

    /// Returns `true` if `self` strictly causally dominates `other`:
    /// `∀k: self[k] >= other[k]` AND `∃k: self[k] > other[k]`.
    pub fn strictly_dominates(&self, other: &Self) -> bool {
        let mut strictly_greater = false;

        for (&node, &other_seq) in &other.clocks {
            let self_seq = self.get(node);
            if self_seq < other_seq {
                return false;
            }
            if self_seq > other_seq {
                strictly_greater = true;
            }
        }

        if !strictly_greater {
            for (&node, &self_seq) in &self.clocks {
                if self_seq > other.get(node) {
                    strictly_greater = true;
                    break;
                }
            }
        }

        strictly_greater
    }

    fn wire_bytes(&self) -> usize {
        4 + self.clocks.len() * 12
    }

    fn write_canonical(&self, hasher: &mut Sha256) {
        hasher.update(&(self.clocks.len() as u64).to_be_bytes());
        for (&node, &seq) in &self.clocks {
            hasher.update(&node.0.to_be_bytes());
            hasher.update(&seq.to_be_bytes());
        }
    }
}

/// Multi-Value Register (Dynamo-style) backed by [`VersionVector`]s.
///
/// Instead of silently discarding concurrent writes like an LWW register,
/// `MvRegister` preserves all causally concurrent sibling values until a
/// subsequent write observes and resolves them with a dominating version vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MvRegister<T: Ord> {
    siblings: BTreeSet<(VersionVector, T)>,
}

impl<T: Ord> Default for MvRegister<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Delta representation for [`MvRegister<T>`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MvRegisterDelta<T: Ord> {
    siblings: BTreeSet<(VersionVector, T)>,
}

impl<T: Ord> Default for MvRegisterDelta<T> {
    fn default() -> Self {
        Self {
            siblings: BTreeSet::new(),
        }
    }
}

impl<T: Ord> MvRegister<T> {
    /// Creates an empty [`MvRegister`].
    pub const fn new() -> Self {
        Self {
            siblings: BTreeSet::new(),
        }
    }
}

impl<T: Clone + Ord> MvRegister<T> {
    /// Writes `value` from `node`, dominating all currently observed siblings
    /// (thereby resolving any local conflicts) and returning a single-entry delta.
    pub fn set(&mut self, node: NodeId, value: T) -> MvRegisterDelta<T> {
        let mut next_vv = VersionVector::new();
        for (vv, _) in &self.siblings {
            next_vv.merge(vv);
        }
        next_vv.increment(node);

        self.siblings.clear();
        self.siblings.insert((next_vv.clone(), value.clone()));

        let mut delta_siblings = BTreeSet::new();
        delta_siblings.insert((next_vv, value));
        MvRegisterDelta {
            siblings: delta_siblings,
        }
    }

    /// Returns all currently active sibling values in deterministic sorted order
    /// (length > 1 indicates a live concurrent conflict).
    pub fn values(&self) -> Vec<&T> {
        let mut vals: Vec<&T> = self.siblings.iter().map(|(_, v)| v).collect();
        vals.sort();
        vals
    }

    /// Returns `true` when two or more causally concurrent sibling writes exist.
    pub fn has_conflict(&self) -> bool {
        self.siblings.len() > 1
    }

    /// Returns the number of active siblings.
    pub fn sibling_count(&self) -> usize {
        self.siblings.len()
    }

    fn merge_sibling_sets(
        lhs: &BTreeSet<(VersionVector, T)>,
        rhs: &BTreeSet<(VersionVector, T)>,
    ) -> BTreeSet<(VersionVector, T)> {
        let mut combined: BTreeSet<(VersionVector, T)> = lhs.clone();
        combined.extend(rhs.iter().cloned());

        let snapshot: Vec<&VersionVector> = combined.iter().map(|(vv, _)| vv).collect();
        combined
            .iter()
            .filter(|(vv, _)| !snapshot.iter().any(|other| other.strictly_dominates(vv)))
            .cloned()
            .collect()
    }
}

impl<T: Clone + Ord + CanonicalBytes> DeltaCrdt for MvRegister<T> {
    type Delta = MvRegisterDelta<T>;

    fn merge(&mut self, other: &Self) {
        self.siblings = Self::merge_sibling_sets(&self.siblings, &other.siblings);
    }

    fn merge_delta(&mut self, delta: &Self::Delta) {
        self.siblings = Self::merge_sibling_sets(&self.siblings, &delta.siblings);
    }

    fn join_delta(a: &Self::Delta, b: &Self::Delta) -> Self::Delta {
        MvRegisterDelta {
            siblings: Self::merge_sibling_sets(&a.siblings, &b.siblings),
        }
    }

    fn wire_bytes(&self) -> usize {
        let body: usize = self
            .siblings
            .iter()
            .map(|(vv, v)| vv.wire_bytes() + v.canonical_wire_bytes())
            .sum();
        4 + body
    }

    fn delta_wire_bytes(delta: &Self::Delta) -> usize {
        let body: usize = delta
            .siblings
            .iter()
            .map(|(vv, v)| vv.wire_bytes() + v.canonical_wire_bytes())
            .sum();
        4 + body
    }

    fn state_digest(&self) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(b"crdt:mvreg:v1:");
        hasher.update(&(self.siblings.len() as u64).to_be_bytes());
        for (vv, val) in &self.siblings {
            vv.write_canonical(&mut hasher);
            val.write_canonical(&mut hasher);
        }
        hasher.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::HlcClock;

    fn assert_semilattice_laws<C: DeltaCrdt + std::fmt::Debug>(a: &C, b: &C, c: &C) {
        // Idempotence: a ⊔ a == a
        let mut idem = a.clone();
        idem.merge(a);
        assert_eq!(idem, *a, "idempotence violated");

        // Commutativity: a ⊔ b == b ⊔ a
        let mut ab = a.clone();
        ab.merge(b);
        let mut ba = b.clone();
        ba.merge(a);
        assert_eq!(ab, ba, "commutativity violated");
        assert_eq!(ab.state_digest(), ba.state_digest());

        // Associativity: (a ⊔ b) ⊔ c == a ⊔ (b ⊔ c)
        let mut ab_c = ab;
        ab_c.merge(c);

        let mut bc = b.clone();
        bc.merge(c);
        let mut a_bc = a.clone();
        a_bc.merge(&bc);

        assert_eq!(ab_c, a_bc, "associativity violated");
        assert_eq!(ab_c.state_digest(), a_bc.state_digest());
    }

    #[test]
    fn gcounter_semilattice_laws_and_deltas() {
        let mut a = GCounter::new();
        let d1 = a.increment(NodeId(1), 5);
        let mut b = GCounter::new();
        let d2 = b.increment(NodeId(2), 9);
        let mut c = GCounter::new();
        let d3 = c.increment(NodeId(3), 4);
        c.increment(NodeId(1), 2);

        assert_semilattice_laws(&a, &b, &c);

        let coalesced = GCounter::join_delta(&GCounter::join_delta(&d1, &d2), &d3);
        let mut replica = GCounter::new();
        replica.merge_delta(&coalesced);
        assert_eq!(replica.value(), 18);
    }

    #[test]
    fn pncounter_semilattice_laws_and_signed_totals() {
        let mut a = PNCounter::new();
        a.increment(NodeId(1), 10);
        a.decrement(NodeId(1), 3);

        let mut b = PNCounter::new();
        b.decrement(NodeId(2), 12);

        let mut c = PNCounter::new();
        c.increment(NodeId(3), 4);

        assert_semilattice_laws(&a, &b, &c);

        let mut merged = a.clone();
        merged.merge(&b);
        merged.merge(&c);
        assert_eq!(merged.value(), -1);
    }

    #[test]
    fn orset_concurrent_add_vs_remove_is_add_wins_and_supports_readd() {
        let mut r1 = OrSet::new();
        let mut r2 = OrSet::new();

        // Both replicas observe "laptop" initially.
        let d_init = r1.add(NodeId(1), "laptop".to_string());
        r2.merge_delta(&d_init);
        assert!(r2.contains(&"laptop".to_string()));

        // Network partitions: r1 removes "laptop" while r2 concurrently re-adds "laptop".
        let d_remove = r1.remove(&"laptop".to_string());
        let d_add = r2.add(NodeId(2), "laptop".to_string());

        // Merge in both orders -> add MUST win!
        r1.merge_delta(&d_add);
        r2.merge_delta(&d_remove);
        assert_eq!(r1, r2);
        assert!(r1.contains(&"laptop".to_string()));

        // Now r1 removes "laptop", propagates to r2, and r1 re-adds "laptop" cleanly (no 2P-Set bug).
        let d_rem2 = r1.remove(&"laptop".to_string());
        r2.merge_delta(&d_rem2);
        assert!(!r1.contains(&"laptop".to_string()));
        assert!(!r2.contains(&"laptop".to_string()));

        let d_readd = r1.add(NodeId(1), "laptop".to_string());
        r2.merge_delta(&d_readd);
        assert!(r1.contains(&"laptop".to_string()));
        assert!(r2.contains(&"laptop".to_string()));
        assert_eq!(r1, r2);
    }

    #[test]
    fn orset_semilattice_laws_under_out_of_order_deltas() {
        let mut base = OrSet::new();
        let d0 = base.add(NodeId(1), "alpha".to_string());

        let mut a = base.clone();
        a.add(NodeId(1), "beta".to_string());
        a.remove(&"alpha".to_string());

        let mut b = base.clone();
        b.add(NodeId(2), "alpha".to_string());
        b.add(NodeId(2), "gamma".to_string());

        let mut c = OrSet::new();
        c.merge_delta(&d0);
        c.add(NodeId(3), "delta".to_string());

        assert_semilattice_laws(&a, &b, &c);
    }

    #[test]
    fn lww_register_semilattice_laws() {
        let mut c1 = HlcClock::new(NodeId(1));
        let mut c2 = HlcClock::new(NodeId(2));
        let mut c3 = HlcClock::new(NodeId(3));

        let mut a = LwwRegister::new();
        a.set("v1".to_string(), c1.tick(1000).unwrap());
        let mut b = LwwRegister::new();
        b.set("v2".to_string(), c2.tick(1000).unwrap());
        let mut c = LwwRegister::new();
        c.set("v3".to_string(), c3.tick(1005).unwrap());

        assert_semilattice_laws(&a, &b, &c);

        let mut merged = a.clone();
        merged.merge(&b);
        merged.merge(&c);
        assert_eq!(merged.value().map(String::as_str), Some("v3"));
    }

    #[test]
    fn mv_register_preserves_concurrent_siblings_and_resolves_causally() {
        let mut cart_us = MvRegister::new();
        let mut cart_eu = MvRegister::new();

        // Initial shared cart state.
        let d0 = cart_us.set(NodeId(1), "books".to_string());
        cart_eu.merge_delta(&d0);

        // Concurrent conflicting writes during partition.
        let d_us = cart_us.set(NodeId(1), "books+headphones".to_string());
        let d_eu = cart_eu.set(NodeId(2), "books+keyboard".to_string());

        cart_us.merge_delta(&d_eu);
        cart_eu.merge_delta(&d_us);

        assert_eq!(cart_us, cart_eu);
        assert!(cart_us.has_conflict());
        assert_eq!(
            cart_us.values(),
            vec![
                &"books+headphones".to_string(),
                &"books+keyboard".to_string()
            ]
        );

        // Application resolves conflict by merging both items and writing with dominating VV.
        let d_resolved = cart_us.set(NodeId(1), "books+headphones+keyboard".to_string());
        cart_eu.merge_delta(&d_resolved);

        assert_eq!(cart_us, cart_eu);
        assert!(!cart_us.has_conflict());
        assert_eq!(
            cart_eu.values(),
            vec![&"books+headphones+keyboard".to_string()]
        );
    }

    #[test]
    fn mv_register_semilattice_laws() {
        let mut a = MvRegister::new();
        let d0 = a.set(NodeId(1), "init".to_string());

        let mut b = MvRegister::new();
        b.merge_delta(&d0);
        b.set(NodeId(2), "branch-b".to_string());

        let mut c = MvRegister::new();
        c.merge_delta(&d0);
        c.set(NodeId(3), "branch-c".to_string());

        a.set(NodeId(1), "branch-a".to_string());

        assert_semilattice_laws(&a, &b, &c);
    }
}
