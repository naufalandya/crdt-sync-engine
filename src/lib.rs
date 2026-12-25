//! `crdt-sync-engine`: Delta-State CRDT replication engine, Hybrid Logical
//! Clocks, and Merkle Anti-Entropy Gossip Sync in pure Rust `std`.
//!
//! # Modules
//! - [`hlc`]: Hybrid Logical Clock combining wall time, logical counter, and
//!   deterministic node tie-breaker.
//! - [`crdt`]: Join-semilattice Delta-State CRDTs (`GCounter`, `PNCounter`,
//!   `OrSet`, `LwwRegister`, `MvRegister`).
//! - [`merkle`]: Pure-Rust FIPS 180-4 SHA-256 and $O(\log B)$ Anti-Entropy
//!   Binary Merkle Digest Tree.
//! - [`gossip`]: Deterministic 5-region WAN gossip simulator with split-brain
//!   partitions, packet loss, duplication, reordering, and NTP skew injection.
//!
//! # Quick Example
//!
//! ```rust
//! use crdt_sync_engine::crdt::{DeltaCrdt, GCounter};
//! use crdt_sync_engine::hlc::{HlcClock, NodeId};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let mut clock = HlcClock::new(NodeId::new(1));
//!     let t1 = clock.tick(1_700_000_010_000)?;
//!     let t2 = clock.tick(1_700_000_005_000)?; // -5s NTP jump
//!     assert!(t2 > t1);
//!
//!     let mut a = GCounter::new();
//!     let mut b = GCounter::new();
//!     let delta = a.increment(NodeId::new(1), 7);
//!     b.merge_delta(&delta);
//!     assert_eq!(a, b);
//!     assert_eq!(b.value(), 7);
//!     Ok(())
//! }
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod crdt;
pub mod gossip;
pub mod hlc;
pub mod merkle;
