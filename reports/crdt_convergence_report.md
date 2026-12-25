# Multi-Region CRDT Convergence & Bandwidth Report

## Simulation Scenario

- **Topology**: 5 WAN regions (`us-east`, `eu-west`, `ap-southeast`, `ap-northeast`, `sa-east`)
- **Seed**: `20260501`
- **Dataset**: 500 warm CRDT keys across `GCounter`, `PNCounter`, `OrSet`, `LwwRegister`, `MvRegister` (+ 2 split-brain sentinel keys)
- **Workload**: 30 write rounds x 12 ops/round + split-brain concurrent conflicts
- **Faults**: Atlantic vs APAC partition during rounds `7..20`, 15% packet drops, 20% duplicates, up to 3 rounds out-of-order delay, `-5000ms` backward NTP jump on `eu-west`

## Full-State Gossip vs Delta-State + Merkle Anti-Entropy

| Metric | Full-State Gossip | Delta-State + Merkle | Improvement |
| --- | ---: | ---: | ---: |
| Converged (all 5 regions bit-identical) | `true` (1 unique digest) | `true` (1 unique digest) | 100% parity |
| Total Wire Bytes Transferred | 9406944 B (9186.47 KB) | 662119 B (646.60 KB) | **92.96% less (14.21x)** |
| Total Rounds Executed | 40 | 37 | - |
| Post-Write Rounds to Converge | 10 | 7 | - |
| Messages Sent / Delivered | 200 / 186 | 223 / 213 | - |
| Dropped / Duplicated / Reordered | 45 / 37 / 113 | 48 / 41 / 132 | Faults absorbed |
| Merkle Anti-Entropy Sweeps (Handshake Bytes) | 0 (0 B) | 25 (316964 B) | 885 keys repaired |
| Backward NTP Jumps Absorbed by HLC | 10 | 10 | Zero causality violation |
| Split-Brain OR-Set Add-Wins Verified | `true` | `true` | Pass |
| MV-Register Sibling Conflicts Preserved | 5 keys | 4 keys | Zero silent drops |
| Aggregate GCounter / PNCounter Sum | 2873 / 14057 | 2873 / 14057 | Exact match |

## Per-Region Final SHA-256 State Digests (`delta+merkle`)

| Region | Final Canonical SHA-256 Digest |
| --- | --- |
| `ap-northeast` | `b25393c8ce784dee278a9b0479c41542216925c144245f1f60b54d4b2054ebfd` |
| `ap-southeast` | `b25393c8ce784dee278a9b0479c41542216925c144245f1f60b54d4b2054ebfd` |
| `eu-west` | `b25393c8ce784dee278a9b0479c41542216925c144245f1f60b54d4b2054ebfd` |
| `sa-east` | `b25393c8ce784dee278a9b0479c41542216925c144245f1f60b54d4b2054ebfd` |
| `us-east` | `b25393c8ce784dee278a9b0479c41542216925c144245f1f60b54d4b2054ebfd` |
