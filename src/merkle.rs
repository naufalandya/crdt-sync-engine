//! Pure-Rust SHA-256 and Anti-Entropy Binary Merkle Digest Tree.
//!
//! Enables two replicas holding $N$ keys to identify the exact set of divergent
//! keys in $O(\log B)$ interactive round-trips (where $B = 2^{\text{depth}}$ is
//! the leaf bucket count) without shipping full state.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A 256-bit SHA-256 cryptographic digest.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Wire size of a single digest in bytes.
    pub const WIRE_BYTES: usize = 32;

    /// Returns the raw 32-byte digest array.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as lowercase hexadecimal.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &byte in &self.0 {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Pure-Rust streaming FIPS 180-4 SHA-256 hasher (zero external dependencies).
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    const INIT_STATE: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// Creates a new SHA-256 streaming hasher.
    pub const fn new() -> Self {
        Self {
            state: Self::INIT_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    /// Computes a one-shot SHA-256 digest of `data`.
    pub fn digest(data: &[u8]) -> Digest {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Feeds bytes into the hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);

        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            if data.len() < need {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..64].copy_from_slice(&data[..need]);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
            data = &data[need..];
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    /// Finalizes the hash and returns the 32-byte [`Digest`].
    pub fn finalize(mut self) -> Digest {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buffer.fill(0);
        } else {
            self.buffer[self.buffer_len..56].fill(0);
        }

        self.buffer[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        Digest(out)
    }

    #[expect(
        clippy::many_single_char_names,
        reason = "FIPS 180-4 SHA-256 standard working registers a..h"
    )]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut schedule = [0u32; 64];
        for i in 0..16 {
            schedule[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = schedule[i - 15].rotate_right(7)
                ^ schedule[i - 15].rotate_right(18)
                ^ (schedule[i - 15] >> 3);
            let s1 = schedule[i - 2].rotate_right(17)
                ^ schedule[i - 2].rotate_right(19)
                ^ (schedule[i - 2] >> 10);
            schedule[i] = schedule[i - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for (&k_word, &w_word) in Self::K.iter().zip(schedule.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_word)
                .wrapping_add(w_word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// Metrics and output of an anti-entropy Merkle tree comparison between two replicas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleDiffReport {
    /// Exact sorted list of keys whose digests differ (or exist on only one side).
    pub divergent_keys: Vec<String>,
    /// Number of interactive protocol round-trips executed.
    pub round_trips: usize,
    /// Number of internal/leaf Merkle tree nodes compared across the wire.
    pub nodes_compared: usize,
    /// Number of leaf buckets whose key digests had to be exchanged.
    pub leaf_buckets_inspected: usize,
    /// Total wire bytes exchanged during the Merkle anti-entropy handshake.
    pub wire_bytes: usize,
}

/// Fixed-depth binary Merkle digest tree over hash-partitioned key buckets.
///
/// With `depth = 8` ($2^8 = 256$ leaf buckets), each update touches only
/// $O(\text{depth})$ nodes, and comparing two trees with $k$ divergent keys out
/// of $N$ total keys descends only into the differing branches in
/// `depth + 1` batched round-trips.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleTree {
    depth: usize,
    leaf_count: usize,
    /// 1-indexed binary heap of SHA-256 node digests (index 1 is the root,
    /// indices `leaf_count .. 2 * leaf_count` are the leaf bucket digests).
    nodes: Vec<Digest>,
    /// Per-bucket sorted `(key -> value_digest)` maps.
    buckets: Vec<BTreeMap<String, Digest>>,
}

impl MerkleTree {
    /// Default tree depth (8 levels -> 256 leaf buckets).
    pub const DEFAULT_DEPTH: usize = 8;
    /// Maximum supported depth to prevent accidental huge allocations.
    pub const MAX_DEPTH: usize = 16;

    /// Creates an empty [`MerkleTree`] with `depth` levels ($2^{\text{depth}}$ leaf buckets).
    /// Depth is clamped into `[1, MAX_DEPTH]`.
    pub fn new(depth: usize) -> Self {
        let clamped_depth = depth.clamp(1, Self::MAX_DEPTH);
        let leaf_count = 1usize << clamped_depth;
        let mut tree = Self {
            depth: clamped_depth,
            leaf_count,
            nodes: vec![Digest::default(); leaf_count * 2],
            buckets: vec![BTreeMap::new(); leaf_count],
        };
        let empty_leaf = hash_bucket(&BTreeMap::new());
        for leaf in &mut tree.nodes[leaf_count..] {
            *leaf = empty_leaf;
        }
        tree.rebuild_internal_nodes();
        tree
    }

    /// Builds a [`MerkleTree`] from an existing map of key digests.
    pub fn from_digests(entries: &BTreeMap<String, Digest>, depth: usize) -> Self {
        let clamped_depth = depth.clamp(1, Self::MAX_DEPTH);
        let leaf_count = 1usize << clamped_depth;
        let mut buckets = vec![BTreeMap::new(); leaf_count];
        for (key, &digest) in entries {
            let idx = bucket_index(key, leaf_count);
            buckets[idx].insert(key.clone(), digest);
        }

        let mut nodes = vec![Digest::default(); leaf_count * 2];
        for (i, bucket) in buckets.iter().enumerate() {
            nodes[leaf_count + i] = hash_bucket(bucket);
        }

        let mut tree = Self {
            depth: clamped_depth,
            leaf_count,
            nodes,
            buckets,
        };
        tree.rebuild_internal_nodes();
        tree
    }

    /// Returns the tree depth.
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// Returns the number of leaf buckets ($2^{\text{depth}}$).
    pub const fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    /// Returns the root SHA-256 digest covering every key in the tree.
    pub fn root_hash(&self) -> Digest {
        self.nodes[1]
    }

    /// Returns the total number of keys indexed in the tree.
    pub fn key_count(&self) -> usize {
        self.buckets.iter().map(BTreeMap::len).sum()
    }

    /// Inserts or updates a key's digest and recomputes only the $O(\text{depth})$ path to root.
    pub fn upsert(&mut self, key: String, digest: Digest) {
        let bucket_idx = bucket_index(&key, self.leaf_count);
        self.buckets[bucket_idx].insert(key, digest);
        self.rehash_bucket(bucket_idx);
    }

    /// Removes a key from the tree and recomputes only the $O(\text{depth})$ path to root.
    pub fn remove(&mut self, key: &str) -> bool {
        let bucket_idx = bucket_index(key, self.leaf_count);
        if self.buckets[bucket_idx].remove(key).is_some() {
            self.rehash_bucket(bucket_idx);
            true
        } else {
            false
        }
    }

    /// Executes an interactive level-by-level anti-entropy diff against `remote`,
    /// returning the exact set of divergent keys and protocol bandwidth/round-trip metrics.
    pub fn diff_with(&self, remote: &Self) -> MerkleDiffReport {
        // Depth mismatch fallback: inspect every key directly (rare configuration mismatch).
        if self.depth != remote.depth {
            return self.full_scan_diff(remote);
        }

        // Round 1: exchange root digests (32 bytes each direction -> 64 bytes total).
        let mut round_trips = 1usize;
        let mut nodes_compared = 1usize;
        let mut wire_bytes = Digest::WIRE_BYTES * 2;

        if self.nodes[1] == remote.nodes[1] {
            return MerkleDiffReport {
                divergent_keys: Vec::new(),
                round_trips,
                nodes_compared,
                leaf_buckets_inspected: 0,
                wire_bytes,
            };
        }

        // Descend level by level, batching all mismatched nodes at each level into 1 RTT.
        let mut mismatched = vec![1usize];
        for _level in 0..self.depth {
            round_trips += 1;
            let mut next_mismatched = Vec::new();
            for parent in mismatched {
                let left = parent * 2;
                let right = left + 1;
                nodes_compared += 2;
                // Request index (4 B) + two child digests from remote (64 B).
                wire_bytes += 4 + Digest::WIRE_BYTES * 2;
                if self.nodes[left] != remote.nodes[left] {
                    next_mismatched.push(left);
                }
                if self.nodes[right] != remote.nodes[right] {
                    next_mismatched.push(right);
                }
            }
            mismatched = next_mismatched;
            if mismatched.is_empty() {
                break;
            }
        }

        // Final round: exchange (key, digest) pairs only for mismatched leaf buckets.
        let mut divergent = BTreeSet::new();
        let leaf_buckets_inspected = mismatched.len();
        if leaf_buckets_inspected > 0 {
            round_trips += 1;
            for node_idx in mismatched {
                let bucket_idx = node_idx - self.leaf_count;
                let local_bucket = &self.buckets[bucket_idx];
                let remote_bucket = &remote.buckets[bucket_idx];

                // Remote sends its (key, digest) entries for the mismatched bucket;
                // local computes the exact set difference without sending its full bucket back.
                for key in remote_bucket.keys() {
                    wire_bytes += 4 + key.len() + Digest::WIRE_BYTES;
                }

                for (k, v) in local_bucket {
                    if remote_bucket.get(k) != Some(v) {
                        divergent.insert(k.clone());
                    }
                }
                for k in remote_bucket.keys() {
                    if !local_bucket.contains_key(k) {
                        divergent.insert(k.clone());
                    }
                }
            }
        }

        MerkleDiffReport {
            divergent_keys: divergent.into_iter().collect(),
            round_trips,
            nodes_compared,
            leaf_buckets_inspected,
            wire_bytes,
        }
    }

    fn full_scan_diff(&self, remote: &Self) -> MerkleDiffReport {
        let mut local_all = BTreeMap::new();
        let mut remote_all = BTreeMap::new();
        for bucket in &self.buckets {
            for (k, &v) in bucket {
                local_all.insert(k.clone(), v);
            }
        }
        for bucket in &remote.buckets {
            for (k, &v) in bucket {
                remote_all.insert(k.clone(), v);
            }
        }
        let mut divergent = BTreeSet::new();
        let mut wire_bytes = 0usize;
        for (k, v) in &local_all {
            wire_bytes += 4 + k.len() + Digest::WIRE_BYTES;
            if remote_all.get(k) != Some(v) {
                divergent.insert(k.clone());
            }
        }
        for k in remote_all.keys() {
            wire_bytes += 4 + k.len() + Digest::WIRE_BYTES;
            if !local_all.contains_key(k) {
                divergent.insert(k.clone());
            }
        }
        MerkleDiffReport {
            divergent_keys: divergent.into_iter().collect(),
            round_trips: 1,
            nodes_compared: 1,
            leaf_buckets_inspected: self.leaf_count,
            wire_bytes,
        }
    }

    fn rehash_bucket(&mut self, bucket_idx: usize) {
        let mut node_idx = self.leaf_count + bucket_idx;
        self.nodes[node_idx] = hash_bucket(&self.buckets[bucket_idx]);
        while node_idx > 1 {
            node_idx /= 2;
            self.nodes[node_idx] =
                hash_pair(&self.nodes[node_idx * 2], &self.nodes[node_idx * 2 + 1]);
        }
    }

    fn rebuild_internal_nodes(&mut self) {
        for idx in (1..self.leaf_count).rev() {
            self.nodes[idx] = hash_pair(&self.nodes[idx * 2], &self.nodes[idx * 2 + 1]);
        }
    }
}

/// Deterministic FNV-1a 64-bit hash used strictly for fast uniform bucket partitioning.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn bucket_index(key: &str, leaf_count: usize) -> usize {
    // leaf_count is always a power of two.
    (fnv1a_64(key.as_bytes()) as usize) & (leaf_count - 1)
}

fn hash_bucket(bucket: &BTreeMap<String, Digest>) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"merkle-leaf-v1:");
    hasher.update(&(bucket.len() as u64).to_be_bytes());
    for (key, digest) in bucket {
        hasher.update(&(key.len() as u64).to_be_bytes());
        hasher.update(key.as_bytes());
        hasher.update(digest.as_bytes());
    }
    hasher.finalize()
}

fn hash_pair(left: &Digest, right: &Digest) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"merkle-node-v1:");
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            Sha256::digest(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Sha256::digest(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn merkle_diff_identifies_exact_three_divergent_keys_out_of_one_thousand() {
        let mut entries_a = BTreeMap::new();
        for i in 0..1_000usize {
            let key = format!("user:session:{i:04}");
            let digest = Sha256::digest(format!("value-{i}").as_bytes());
            entries_a.insert(key, digest);
        }

        let mut tree_a = MerkleTree::from_digests(&entries_a, MerkleTree::DEFAULT_DEPTH);
        let mut tree_b = MerkleTree::from_digests(&entries_a, MerkleTree::DEFAULT_DEPTH);

        // Identical trees stop in 1 round-trip with 0 divergent keys.
        let clean = tree_a.diff_with(&tree_b);
        assert_eq!(clean.divergent_keys, Vec::<String>::new());
        assert_eq!(clean.round_trips, 1);

        // Mutate exactly 3 keys across the two replicas (2 modified, 1 inserted only on B).
        tree_a.upsert(
            "user:session:0042".to_string(),
            Sha256::digest(b"divergent-a-42"),
        );
        tree_b.upsert(
            "user:session:0517".to_string(),
            Sha256::digest(b"divergent-b-517"),
        );
        tree_b.upsert(
            "user:session:0999".to_string(),
            Sha256::digest(b"divergent-b-999"),
        );

        let report = tree_a.diff_with(&tree_b);
        assert_eq!(
            report.divergent_keys,
            vec![
                "user:session:0042".to_string(),
                "user:session:0517".to_string(),
                "user:session:0999".to_string(),
            ]
        );
        // Must inspect at most 3 leaf buckets out of 256 and stay O(log B) round-trips.
        assert!(report.leaf_buckets_inspected <= 3);
        assert_eq!(report.round_trips, MerkleTree::DEFAULT_DEPTH + 2);
        // Wire cost must be orders of magnitude smaller than shipping 1,000 key digests (~50KB).
        assert!(report.wire_bytes < 5_000);
    }

    #[test]
    fn merkle_incremental_upsert_matches_full_rebuild() {
        let mut map = BTreeMap::new();
        let mut incremental = MerkleTree::new(6);
        for i in 0..150usize {
            let k = format!("k-{i}");
            let d = Sha256::digest(k.as_bytes());
            map.insert(k.clone(), d);
            incremental.upsert(k, d);
        }
        let rebuilt = MerkleTree::from_digests(&map, 6);
        assert_eq!(incremental.root_hash(), rebuilt.root_hash());

        assert!(incremental.remove("k-77"));
        map.remove("k-77");
        let rebuilt_after = MerkleTree::from_digests(&map, 6);
        assert_eq!(incremental.root_hash(), rebuilt_after.root_hash());
    }
}
