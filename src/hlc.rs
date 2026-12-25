//! Hybrid Logical Clock (HLC) for causally consistent total ordering.
//!
//! Combines physical wall-clock milliseconds with a logical counter and a
//! deterministic [`NodeId`] tie-breaker (Kulkarni et al., 2014). Unlike raw
//! wall-clock timestamps, HLC remains strictly monotonic even when local NTP
//! jumps backward, while bounding divergence from physical time via a
//! configurable maximum forward drift guard.

use std::fmt;

/// Compact deterministic replica identifier used as a tie-breaker in HLC
/// timestamps, causal dots, and version vectors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u32);

impl NodeId {
    /// Creates a new [`NodeId`] from a raw `u32`.
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// Returns the raw numeric identifier.
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl From<u32> for NodeId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "node-{}", self.0)
    }
}

/// A Hybrid Logical Clock timestamp with deterministic total order:
/// `(physical_ms, logical, node_id)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HlcTimestamp {
    /// Physical wall-clock component in milliseconds since Unix epoch.
    pub physical_ms: u64,
    /// Logical counter breaking ties within the same physical millisecond.
    pub logical: u32,
    /// Deterministic node tie-breaker guaranteeing a strict total order across replicas.
    pub node_id: NodeId,
}

impl HlcTimestamp {
    /// Fixed serialized size of an HLC timestamp on the wire (8 + 4 + 4 = 16 bytes).
    pub const WIRE_BYTES: usize = 16;

    /// Constructs a new [`HlcTimestamp`].
    pub const fn new(physical_ms: u64, logical: u32, node_id: NodeId) -> Self {
        Self {
            physical_ms,
            logical,
            node_id,
        }
    }

    /// Encodes the timestamp into a canonical big-endian 16-byte array.
    pub fn to_bytes(self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..8].copy_from_slice(&self.physical_ms.to_be_bytes());
        out[8..12].copy_from_slice(&self.logical.to_be_bytes());
        out[12..16].copy_from_slice(&self.node_id.0.to_be_bytes());
        out
    }

    /// Decodes a timestamp from a big-endian 16-byte array.
    pub fn from_bytes(bytes: [u8; Self::WIRE_BYTES]) -> Self {
        let physical_ms = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let logical = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let node_id = NodeId(u32::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15],
        ]));
        Self {
            physical_ms,
            logical,
            node_id,
        }
    }
}

impl fmt::Display for HlcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{:04}@{}",
            self.physical_ms, self.logical, self.node_id
        )
    }
}

/// Errors produced by [`HlcClock`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HlcError {
    /// A remote timestamp exceeded the configured maximum forward drift relative to local wall time.
    ClockDriftExceeded {
        /// Local physical wall clock in milliseconds.
        local_wall_ms: u64,
        /// Remote HLC physical component in milliseconds.
        remote_physical_ms: u64,
        /// Configured maximum permissible forward drift in milliseconds.
        max_drift_ms: u64,
    },
    /// The 32-bit logical counter overflowed within a single physical millisecond.
    LogicalCounterOverflow,
}

impl fmt::Display for HlcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClockDriftExceeded {
                local_wall_ms,
                remote_physical_ms,
                max_drift_ms,
            } => write!(
                f,
                "remote HLC physical time {remote_physical_ms}ms exceeds local wall time \
                 {local_wall_ms}ms by more than max_drift_ms ({max_drift_ms}ms)"
            ),
            Self::LogicalCounterOverflow => {
                write!(f, "HLC logical counter overflowed u32::MAX")
            }
        }
    }
}

impl std::error::Error for HlcError {}

/// Stateful Hybrid Logical Clock owned by a single replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HlcClock {
    node_id: NodeId,
    last_physical_ms: u64,
    logical: u32,
    max_drift_ms: u64,
}

impl HlcClock {
    /// Default forward clock drift guard (60 seconds).
    pub const DEFAULT_MAX_DRIFT_MS: u64 = 60_000;

    /// Creates a new [`HlcClock`] for `node_id` with the default 60s drift guard.
    pub const fn new(node_id: NodeId) -> Self {
        Self::with_max_drift(node_id, Self::DEFAULT_MAX_DRIFT_MS)
    }

    /// Creates a new [`HlcClock`] with a custom maximum forward drift threshold in milliseconds.
    pub const fn with_max_drift(node_id: NodeId, max_drift_ms: u64) -> Self {
        Self {
            node_id,
            last_physical_ms: 0,
            logical: 0,
            max_drift_ms,
        }
    }

    /// Returns this clock's [`NodeId`].
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Returns the most recently emitted or observed [`HlcTimestamp`].
    pub const fn current(&self) -> HlcTimestamp {
        HlcTimestamp {
            physical_ms: self.last_physical_ms,
            logical: self.logical,
            node_id: self.node_id,
        }
    }

    /// Generates a new strictly greater timestamp for a local event or outbound message,
    /// given the replica's current physical wall-clock time `wall_ms`.
    ///
    /// If `wall_ms` moves backward (e.g., an NTP step correction), `physical_ms` stays pinned
    /// at the previous high-water mark and `logical` increments monotonically.
    pub fn tick(&mut self, wall_ms: u64) -> Result<HlcTimestamp, HlcError> {
        let next_physical = self.last_physical_ms.max(wall_ms);
        if next_physical == self.last_physical_ms {
            self.logical = self
                .logical
                .checked_add(1)
                .ok_or(HlcError::LogicalCounterOverflow)?;
        } else {
            self.last_physical_ms = next_physical;
            self.logical = 0;
        }
        Ok(self.current())
    }

    /// Advances the local clock upon receiving a message stamped with `remote`, given the
    /// local physical wall-clock time `wall_ms`.
    ///
    /// Guarantees that the returned timestamp is strictly greater than both the previous
    /// local timestamp and `remote` in causal `(physical_ms, logical)` order.
    pub fn observe(
        &mut self,
        wall_ms: u64,
        remote: HlcTimestamp,
    ) -> Result<HlcTimestamp, HlcError> {
        if remote.physical_ms.saturating_sub(wall_ms) > self.max_drift_ms {
            return Err(HlcError::ClockDriftExceeded {
                local_wall_ms: wall_ms,
                remote_physical_ms: remote.physical_ms,
                max_drift_ms: self.max_drift_ms,
            });
        }

        let prev_physical = self.last_physical_ms;
        let next_physical = prev_physical.max(remote.physical_ms).max(wall_ms);

        let next_logical = if next_physical == prev_physical && next_physical == remote.physical_ms
        {
            self.logical
                .max(remote.logical)
                .checked_add(1)
                .ok_or(HlcError::LogicalCounterOverflow)?
        } else if next_physical == prev_physical {
            self.logical
                .checked_add(1)
                .ok_or(HlcError::LogicalCounterOverflow)?
        } else if next_physical == remote.physical_ms {
            remote
                .logical
                .checked_add(1)
                .ok_or(HlcError::LogicalCounterOverflow)?
        } else {
            0
        };

        self.last_physical_ms = next_physical;
        self.logical = next_logical;
        Ok(self.current())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hlc_stays_strictly_monotonic_under_backward_ntp_jump() {
        let mut clock = HlcClock::new(NodeId(1));
        let t1 = clock.tick(1_700_000_010_000).unwrap();
        // Simulate a sudden -5,000ms backward NTP clock jump.
        let t2 = clock.tick(1_700_000_005_000).unwrap();
        let t3 = clock.tick(1_700_000_005_000).unwrap();

        assert!(t2 > t1);
        assert!(t3 > t2);
        assert_eq!(t2.physical_ms, t1.physical_ms);
        assert_eq!(t2.logical, 1);
        assert_eq!(t3.logical, 2);

        // Once physical time catches up past the high-water mark, logical resets to 0.
        let t4 = clock.tick(1_700_000_010_005).unwrap();
        assert!(t4 > t3);
        assert_eq!(t4.physical_ms, 1_700_000_010_005);
        assert_eq!(t4.logical, 0);
    }

    #[test]
    fn hlc_observe_preserves_happens_before_across_replicas() {
        let mut clock_a = HlcClock::new(NodeId(1));
        let mut clock_b = HlcClock::new(NodeId(2));

        let alpha_t1 = clock_a.tick(10_000).unwrap();
        // Replica B's wall clock is 2,000ms behind replica A.
        let beta_t1 = clock_b.observe(8_000, alpha_t1).unwrap();
        assert!(beta_t1 > alpha_t1);
        assert_eq!(beta_t1.physical_ms, alpha_t1.physical_ms);
        assert!(beta_t1.logical > alpha_t1.logical);

        // Round-trip back to A while A's clock hasn't advanced.
        let alpha_t2 = clock_a.observe(10_000, beta_t1).unwrap();
        assert!(alpha_t2 > beta_t1);
        assert_eq!(alpha_t2.logical, beta_t1.logical + 1);
    }

    #[test]
    fn hlc_rejects_excessive_forward_drift() {
        let mut clock = HlcClock::with_max_drift(NodeId(1), 5_000);
        let malicious_remote = HlcTimestamp::new(100_000, 0, NodeId(9));
        let err = clock.observe(10_000, malicious_remote).unwrap_err();
        assert_eq!(
            err,
            HlcError::ClockDriftExceeded {
                local_wall_ms: 10_000,
                remote_physical_ms: 100_000,
                max_drift_ms: 5_000,
            }
        );
    }

    #[test]
    fn hlc_timestamp_byte_roundtrip_and_node_tiebreaker() {
        let a = HlcTimestamp::new(42_000, 7, NodeId(1));
        let b = HlcTimestamp::new(42_000, 7, NodeId(2));
        assert!(b > a);
        assert_eq!(HlcTimestamp::from_bytes(a.to_bytes()), a);
        assert_eq!(HlcTimestamp::from_bytes(b.to_bytes()), b);
    }
}
