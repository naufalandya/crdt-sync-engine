//! Integration tests verifying algebraic semilattice laws, HLC monotonicity,
//! Merkle anti-entropy accuracy, and 5-region WAN convergence.

use std::collections::{BTreeMap, BTreeSet};

use crdt_sync_engine::crdt::{
    CausalContext, DeltaCrdt, Dot, GCounter, LwwRegister, MvRegister, OrSet, PNCounter,
    VersionVector,
};
use crdt_sync_engine::gossip::{
    Region, SimulationConfig, SyncMode, compare_sync_protocols, format_json_report,
    format_markdown_report, run_simulation, verify_all_crdt_laws,
};
use crdt_sync_engine::hlc::{HlcClock, HlcError, HlcTimestamp, NodeId};
use crdt_sync_engine::merkle::{MerkleTree, Sha256};

fn verify_laws<C: DeltaCrdt + std::fmt::Debug>(a: &C, b: &C, c: &C) {
    // Idempotence: a ⊔ a == a
    let mut aa = a.clone();
    aa.merge(a);
    assert_eq!(aa, *a, "idempotence failed");

    // Commutativity: a ⊔ b == b ⊔ a
    let mut ab = a.clone();
    ab.merge(b);
    let mut ba = b.clone();
    ba.merge(a);
    assert_eq!(ab, ba, "commutativity failed");
    assert_eq!(ab.state_digest(), ba.state_digest());

    // Associativity: (a ⊔ b) ⊔ c == a ⊔ (b ⊔ c)
    let mut ab_c = ab;
    ab_c.merge(c);
    let mut bc = b.clone();
    bc.merge(c);
    let mut a_bc = a.clone();
    a_bc.merge(&bc);
    assert_eq!(ab_c, a_bc, "associativity failed");
    assert_eq!(ab_c.state_digest(), a_bc.state_digest());
}

#[test]
fn law_gcounter_commutativity_associativity_idempotence_and_delta_coalescing() {
    let mut a = GCounter::new();
    let d1 = a.increment(NodeId(1), 10);
    let d2 = a.increment(NodeId(1), 5);

    let mut b = GCounter::new();
    let d3 = b.increment(NodeId(2), 7);

    let mut c = GCounter::new();
    let d4 = c.increment(NodeId(3), 13);

    verify_laws(&a, &b, &c);

    // Coalesced delta must equal applying deltas individually in any order.
    let joined = GCounter::join_delta(
        &GCounter::join_delta(&d4, &d2),
        &GCounter::join_delta(&d1, &d3),
    );
    let mut via_coalesced = GCounter::new();
    via_coalesced.merge_delta(&joined);

    let mut via_full = a.clone();
    via_full.merge(&b);
    via_full.merge(&c);

    assert_eq!(via_coalesced, via_full);
    assert_eq!(via_coalesced.value(), 35);
}

#[test]
fn law_pncounter_commutativity_associativity_idempotence_and_delta_coalescing() {
    let mut a = PNCounter::new();
    let d1 = a.increment(NodeId(1), 20);
    let d2 = a.decrement(NodeId(1), 7);

    let mut b = PNCounter::new();
    let d3 = b.decrement(NodeId(2), 25);

    let mut c = PNCounter::new();
    let d4 = c.increment(NodeId(3), 15);

    verify_laws(&a, &b, &c);

    let joined = PNCounter::join_delta(
        &PNCounter::join_delta(&d1, &d2),
        &PNCounter::join_delta(&d3, &d4),
    );
    let mut from_delta = PNCounter::new();
    from_delta.merge_delta(&joined);
    assert_eq!(from_delta.value(), 3);
}

#[test]
fn law_orset_commutativity_associativity_idempotence_with_shared_causal_history() {
    let mut root = OrSet::new();
    root.add(NodeId(1), "doc-1".to_string());
    root.add(NodeId(1), "doc-2".to_string());

    let mut a = root.clone();
    a.remove(&"doc-1".to_string());
    a.add(NodeId(2), "doc-3".to_string());

    let mut b = root.clone();
    b.add(NodeId(3), "doc-1".to_string());
    b.remove(&"doc-2".to_string());

    let mut c = root;
    c.add(NodeId(4), "doc-4".to_string());

    verify_laws(&a, &b, &c);
}

#[test]
fn law_lww_register_commutativity_associativity_idempotence() {
    let mut a = LwwRegister::new();
    a.set("us".to_string(), HlcTimestamp::new(5000, 0, NodeId(1)));
    let mut b = LwwRegister::new();
    b.set("eu".to_string(), HlcTimestamp::new(5000, 0, NodeId(2)));
    let mut c = LwwRegister::new();
    c.set("ap".to_string(), HlcTimestamp::new(5000, 1, NodeId(3)));

    verify_laws(&a, &b, &c);
}

#[test]
fn law_mv_register_commutativity_associativity_idempotence() {
    let mut base = MvRegister::new();
    base.set(NodeId(1), "v0".to_string());

    let mut a = base.clone();
    a.set(NodeId(2), "v-a".to_string());

    let mut b = base.clone();
    b.set(NodeId(3), "v-b".to_string());

    let mut c = base;
    c.set(NodeId(4), "v-c".to_string());

    verify_laws(&a, &b, &c);
}

#[test]
fn orset_add_wins_over_concurrent_remove_and_allows_repeated_readd() {
    let mut us = OrSet::new();
    let mut ap = OrSet::new();

    let d_init = us.add(NodeId(1), "session-token".to_string());
    ap.merge_delta(&d_init);

    // Concurrent remove on US and add on AP during partition.
    let d_us_rem = us.remove(&"session-token".to_string());
    let d_ap_add = ap.add(NodeId(3), "session-token".to_string());

    // Duplicate + out-of-order application must still converge with add winning.
    us.merge_delta(&d_ap_add);
    us.merge_delta(&d_ap_add);
    ap.merge_delta(&d_us_rem);
    ap.merge_delta(&d_us_rem);

    assert_eq!(us, ap);
    assert!(us.contains(&"session-token".to_string()));

    // Remove and re-add three consecutive times to verify zero permanent tombstone bug.
    for cycle in 0..3 {
        let d_r = us.remove(&"session-token".to_string());
        ap.merge_delta(&d_r);
        assert!(!ap.contains(&"session-token".to_string()), "cycle {cycle}");

        let d_a = ap.add(NodeId(3), "session-token".to_string());
        us.merge_delta(&d_a);
        assert!(us.contains(&"session-token".to_string()), "cycle {cycle}");
        assert_eq!(us, ap);
    }
}

#[test]
fn orset_causal_context_handles_out_of_order_deltas_without_dropping_gaps() {
    let mut writer = OrSet::new();
    let d1 = writer.add(NodeId(1), "first".to_string());
    let d2 = writer.add(NodeId(1), "second".to_string());
    let d3 = writer.add(NodeId(1), "third".to_string());

    // Deliver d3 first, then d1, then d2 (completely out of order!).
    let mut reader = OrSet::new();
    reader.merge_delta(&d3);
    assert!(reader.contains(&"third".to_string()));
    assert!(!reader.contains(&"first".to_string()));

    reader.merge_delta(&d1);
    reader.merge_delta(&d2);

    assert_eq!(reader, writer);
    assert_eq!(
        reader.elements(),
        vec![
            &"first".to_string(),
            &"second".to_string(),
            &"third".to_string()
        ]
    );
}

#[test]
fn causal_context_compacts_contiguous_cloud_dots() {
    let mut ctx = CausalContext::new();
    ctx.insert_dot(Dot::new(NodeId(1), 3));
    assert!(ctx.contains(Dot::new(NodeId(1), 3)));
    assert!(!ctx.contains(Dot::new(NodeId(1), 2)));
    assert!(!ctx.contains(Dot::new(NodeId(1), 1)));

    ctx.insert_dot(Dot::new(NodeId(1), 1));
    ctx.insert_dot(Dot::new(NodeId(1), 2));
    assert!(ctx.contains(Dot::new(NodeId(1), 1)));
    assert!(ctx.contains(Dot::new(NodeId(1), 2)));
    assert!(ctx.contains(Dot::new(NodeId(1), 3)));
}

#[test]
fn mv_register_preserves_three_way_concurrent_conflicts_and_resolves_after_merge() {
    let mut r1 = MvRegister::new();
    let d0 = r1.set(NodeId(1), "item:water".to_string());

    let mut r2 = MvRegister::new();
    let mut r3 = MvRegister::new();
    r2.merge_delta(&d0);
    r3.merge_delta(&d0);

    let d1 = r1.set(NodeId(1), "item:water+coffee".to_string());
    let d2 = r2.set(NodeId(2), "item:water+tea".to_string());
    let d3 = r3.set(NodeId(3), "item:water+juice".to_string());

    let coalesced = MvRegister::join_delta(&MvRegister::join_delta(&d1, &d2), &d3);
    r1.merge_delta(&coalesced);
    r2.merge_delta(&coalesced);
    r3.merge_delta(&coalesced);

    assert_eq!(r1, r2);
    assert_eq!(r2, r3);
    assert!(r1.has_conflict());
    assert_eq!(r1.sibling_count(), 3);

    // Causal resolution on r2 supersedes all 3 siblings.
    let d_res = r2.set(NodeId(2), "item:water+coffee+tea+juice".to_string());
    r1.merge_delta(&d_res);
    r3.merge_delta(&d_res);

    assert!(!r1.has_conflict());
    assert_eq!(r1, r2);
    assert_eq!(r2, r3);
    assert_eq!(
        r3.values(),
        vec![&"item:water+coffee+tea+juice".to_string()]
    );
}

#[test]
fn version_vector_dominance_and_concurrency_semantics() {
    let mut v1 = VersionVector::new();
    v1.increment(NodeId(1));

    let mut v2 = v1.clone();
    v2.increment(NodeId(1));
    assert!(v2.strictly_dominates(&v1));
    assert!(!v1.strictly_dominates(&v2));
    assert!(!v1.strictly_dominates(&v1));

    let mut v3 = v1.clone();
    v3.increment(NodeId(2));
    // v2 = {1:2}, v3 = {1:1, 2:1} -> concurrent!
    assert!(!v2.strictly_dominates(&v3));
    assert!(!v3.strictly_dominates(&v2));
}

#[test]
fn hlc_maintains_monotonic_causality_under_negative_5000ms_ntp_jump() {
    let mut clock = HlcClock::new(NodeId(2));
    let t0 = clock.tick(1_700_000_050_000).unwrap();

    // Sudden -5,000ms backward NTP step followed by 100 writes while wall clock lags.
    let mut prev = t0;
    for step in 0..100u64 {
        let skewed_wall = 1_700_000_045_000 + step * 10;
        let ts = clock.tick(skewed_wall).unwrap();
        assert!(ts > prev, "HLC failed monotonicity at step {step}");
        assert_eq!(ts.physical_ms, t0.physical_ms);
        prev = ts;
    }
    assert_eq!(prev.logical, 100);
}

#[test]
fn hlc_transitive_happens_before_across_five_regions_with_skewed_clocks() {
    let mut clocks: Vec<HlcClock> = Region::ALL
        .iter()
        .map(|r| HlcClock::new(r.node_id()))
        .collect();

    // Give each region a differently skewed wall clock within drift bounds.
    let wall_offsets: [i64; 5] = [0, -3_200, 1_800, -4_500, 900];
    let base: i64 = 1_700_000_100_000;

    let mut last_ts = clocks[0].tick((base + wall_offsets[0]) as u64).unwrap();
    for hop in 1_u32..15 {
        let idx = (hop as usize) % 5;
        let wall = (base + wall_offsets[idx] + i64::from(hop) * 50) as u64;
        let next_ts = clocks[idx].observe(wall, last_ts).unwrap();
        assert!(next_ts > last_ts, "causality broken on hop {hop}");
        last_ts = next_ts;
    }
}

#[test]
fn hlc_rejects_remote_timestamp_beyond_drift_bound() {
    let mut clock = HlcClock::with_max_drift(NodeId(1), 10_000);
    let far_future = HlcTimestamp::new(1_700_000_200_000, 0, NodeId(5));
    let err = clock.observe(1_700_000_000_000, far_future).unwrap_err();
    assert!(matches!(err, HlcError::ClockDriftExceeded { .. }));
}

#[test]
fn merkle_anti_entropy_pinpoints_exact_three_divergent_keys_out_of_1000() {
    let mut base = BTreeMap::new();
    for i in 0..1_000usize {
        let key = format!("account:balance:{i:04}");
        base.insert(key.clone(), Sha256::digest(key.as_bytes()));
    }

    let mut replica_us = MerkleTree::from_digests(&base, MerkleTree::DEFAULT_DEPTH);
    let mut replica_ap = MerkleTree::from_digests(&base, MerkleTree::DEFAULT_DEPTH);

    // Diverge on exactly 3 keys: 1 modified on US, 1 modified on AP, 1 deleted on AP.
    replica_us.upsert(
        "account:balance:0013".to_string(),
        Sha256::digest(b"updated-on-us"),
    );
    replica_ap.upsert(
        "account:balance:0488".to_string(),
        Sha256::digest(b"updated-on-ap"),
    );
    assert!(replica_ap.remove("account:balance:0901"));

    let diff = replica_us.diff_with(&replica_ap);
    assert_eq!(
        diff.divergent_keys,
        vec![
            "account:balance:0013".to_string(),
            "account:balance:0488".to_string(),
            "account:balance:0901".to_string(),
        ]
    );
    assert!(diff.leaf_buckets_inspected <= 3);
    assert!(diff.round_trips <= MerkleTree::DEFAULT_DEPTH + 2);
}

#[test]
fn merkle_identical_trees_short_circuit_in_single_round_trip() {
    let mut entries = BTreeMap::new();
    for i in 0..500usize {
        let key = format!("k:{i:04}");
        entries.insert(key.clone(), Sha256::digest(key.as_bytes()));
    }
    let a = MerkleTree::from_digests(&entries, 8);
    let b = MerkleTree::from_digests(&entries, 8);

    let diff = a.diff_with(&b);
    assert_eq!(diff.divergent_keys, Vec::<String>::new());
    assert_eq!(diff.round_trips, 1);
    assert_eq!(diff.nodes_compared, 1);
    assert_eq!(diff.wire_bytes, 64);
}

#[test]
fn five_region_wan_split_brain_converges_100_percent_and_cuts_bandwidth_over_85_pct() {
    let cfg = SimulationConfig {
        seed: 998_877,
        baseline_keys: 500,
        write_rounds: 30,
        ops_per_round: 12,
        partition_start_round: 8,
        partition_end_round: 20,
        drop_rate_pct: 15,
        duplicate_rate_pct: 20,
        max_delay_rounds: 3,
        ntp_backward_jump_ms: 5_000,
        merkle_depth: 8,
        anti_entropy_interval: 8,
        max_total_rounds: 200,
    };

    let comp = compare_sync_protocols(&cfg);

    assert!(comp.full_state.converged);
    assert!(comp.delta_merkle.converged);

    let full_digests: BTreeSet<&String> = comp.full_state.region_digests.values().collect();
    let delta_digests: BTreeSet<&String> = comp.delta_merkle.region_digests.values().collect();
    assert_eq!(full_digests.len(), 1, "all 5 full-state regions must match");
    assert_eq!(
        delta_digests.len(),
        1,
        "all 5 delta+merkle regions must match"
    );
    assert_eq!(comp.delta_merkle.region_digests.len(), 5);

    assert!(comp.delta_merkle.orset_add_wins_verified);
    assert!(comp.delta_merkle.mv_conflict_keys_preserved >= 1);
    assert!(comp.delta_merkle.ntp_skew_events_absorbed >= 1);
    assert!(comp.delta_merkle.messages_dropped > 0);
    assert!(comp.delta_merkle.messages_duplicated > 0);
    assert!(comp.delta_merkle.messages_reordered > 0);
    assert!(comp.delta_merkle.merkle_anti_entropy_runs > 0);

    assert!(
        comp.bandwidth_reduction_pct > 85.0,
        "expected >85% bandwidth reduction, got {:.2}%",
        comp.bandwidth_reduction_pct
    );

    // Verify Markdown and JSON report serializers emit well-formed output.
    let md = format_markdown_report(&comp);
    assert!(md.contains("Full-State Gossip"));
    assert!(md.contains("Delta-State + Merkle"));
    assert!(md.contains("us-east"));
    assert!(md.contains("sa-east"));

    let json = format_json_report(&comp);
    assert!(json.contains("\"bandwidth_reduction_pct\""));
    assert!(json.contains("\"delta+merkle\""));
    assert!(json.contains("\"converged\": true"));
}

#[test]
fn extreme_packet_loss_40_percent_still_converges_via_merkle_anti_entropy() {
    let cfg = SimulationConfig {
        seed: 7_777,
        baseline_keys: 100,
        write_rounds: 20,
        ops_per_round: 10,
        partition_start_round: 5,
        partition_end_round: 13,
        drop_rate_pct: 40,
        duplicate_rate_pct: 25,
        max_delay_rounds: 4,
        ntp_backward_jump_ms: 5_000,
        merkle_depth: 6,
        anti_entropy_interval: 3,
        max_total_rounds: 250,
    };

    let run = run_simulation(&cfg, SyncMode::DeltaMerkle);
    assert!(
        run.converged,
        "delta+merkle must heal even under 40% packet drops"
    );
    let unique: BTreeSet<&String> = run.region_digests.values().collect();
    assert_eq!(unique.len(), 1);
    assert!(run.merkle_keys_repaired > 0);
}

#[test]
fn randomized_law_suite_passes_3000_checks_without_failure() {
    let summary = verify_all_crdt_laws(200, 42);
    assert_eq!(summary.total_failures, 0);
    assert_eq!(summary.total_checks_passed, 3_000);
    assert_eq!(summary.per_crdt_passed.len(), 5);
}
