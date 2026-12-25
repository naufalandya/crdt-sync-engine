# Security Policy — `crdt-sync-engine`

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Security Model & Assumptions

- **Memory Safety & Supply Chain**: `crdt-sync-engine` is implemented in 100% safe Rust `std` (`#![forbid(unsafe_code)]`) with zero external crate dependencies and zero `unwrap()` / `expect()` / `panic!()` in non-test production code.
- **Clock Drift Protection**: `HlcClock::observe` enforces a configurable `max_drift_ms` bound (default `60,000 ms`) to reject remote timestamps with pathological forward skew. Operators should tune `max_drift_ms` to their network's NTP SLA.
- **Cryptographic Scope**: The built-in FIPS 180-4 `Sha256` implementation is used strictly for deterministic state digests and anti-entropy Merkle tree comparison. It is **not** a message authentication code (MAC) or authenticated transport layer.
- **Deployment Boundary**: This crate provides pure replication data structures and an in-memory simulator. Production deployments exposing replica sync over untrusted networks must layer mutual authentication (e.g., mTLS), authorization, message framing limits, and rate limiting at the transport boundary.
- **Resource Bounds**: `MerkleTree::new` clamps tree depth to `MAX_DEPTH = 16` ($2^{16}$ buckets) to prevent unbounded allocations from untrusted configuration values. Application callers should bound maximum key lengths, `OrSet` cardinality, and `MvRegister` sibling resolution frequency to prevent state growth abuse.

## Reporting a Vulnerability

If you discover a security vulnerability (such as an integer overflow, denial-of-service panic path, or hash/causality bypass):

1. **Do not open a public issue** containing exploit details.
2. Report the finding privately via GitHub Security Advisories for this repository (or contact the repository maintainer directly).
3. Include a minimal reproduction, affected commit/version, and expected vs. observed behavior.

Initial acknowledgement will be provided within 72 hours, with a coordinated fix and disclosure timeline agreed upon before public release.
