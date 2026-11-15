//! High-performance BLAKE3 executable binary hasher with an in-memory inode cache.
//!
//! To eliminate repeated disk I/O when processes execute identical binaries,
//! this module maintains an LRU cache keyed by the filesystem tuple:
//! `(dev, ino, mtime_sec, mtime_nsec)`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Buffer size used when streaming binary contents into the BLAKE3 hasher (64 KiB).
const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Default capacity for the inode-keyed BLAKE3 executable hash cache.
pub const DEFAULT_HASH_CACHE_CAPACITY: usize = 4096;

/// Inode metadata key uniquely identifying a file version on POSIX filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InodeKey {
    pub dev: u64,
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    hash: [u8; 32],
    last_access: u64,
}

/// BLAKE3 cryptographic hasher with bounded-capacity LRU caching based on filesystem inode metadata.
#[derive(Debug)]
pub struct Blake3Hasher {
    capacity: usize,
    cache: HashMap<InodeKey, CacheEntry>,
    access_counter: u64,
    hits: u64,
    misses: u64,
}

impl Blake3Hasher {
    /// Creates a new `Blake3Hasher` with the specified cache capacity.
    ///
    /// If `capacity` is 0, caching is disabled and all files are read from disk.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            cache: HashMap::with_capacity(capacity),
            access_counter: 0,
            hits: 0,
            misses: 0,
        }
    }

    /// Computes the 32-byte BLAKE3 digest of the file at `path`.
    ///
    /// If the file's `(dev, ino, mtime_sec, mtime_nsec)` is present in the cache,
    /// the cached digest is returned immediately without reading the file body.
    /// Otherwise, the file is streamed in 64 KiB chunks, hashed, and stored in cache.
    pub fn hash_file<P: AsRef<Path>>(&mut self, path: P) -> io::Result<[u8; 32]> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path.as_ref())?;
        self.hash_open_file(file)
    }

    /// Computes the digest of an already-open regular file, using the same inode cache as
    /// [`hash_file`](Self::hash_file). Hashing the descriptor (e.g. one opened from
    /// `/proc/<pid>/exe`) binds the digest to the file that actually ran.
    pub fn hash_open_file(&mut self, mut file: File) -> io::Result<[u8; 32]> {
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
        }
        let key = InodeKey {
            dev: metadata.dev(),
            ino: metadata.ino(),
            mtime_sec: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
        };

        if let Some(cached_hash) = self.get_cached(&key) {
            return Ok(cached_hash);
        }

        // Cache miss: stream file contents through blake3
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0u8; HASH_BUFFER_SIZE];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }

        let hash = *hasher.finalize().as_bytes();
        self.insert_cache(key, hash);
        Ok(hash)
    }

    /// Computes the 32-byte BLAKE3 digest of an in-memory byte slice.
    pub fn hash_bytes(&self, data: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(data);
        *hasher.finalize().as_bytes()
    }

    /// Returns the number of entries currently stored in the inode cache.
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Returns the maximum capacity of the cache.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the total count of cache hits since instantiation.
    pub fn cache_hits(&self) -> u64 {
        self.hits
    }

    /// Returns the total count of cache misses since instantiation.
    pub fn cache_misses(&self) -> u64 {
        self.misses
    }

    /// Clears all entries and resets hit/miss counters.
    pub fn clear_cache(&mut self) {
        self.cache.clear();
        self.access_counter = 0;
        self.hits = 0;
        self.misses = 0;
    }

    fn get_cached(&mut self, key: &InodeKey) -> Option<[u8; 32]> {
        if self.capacity == 0 {
            self.misses += 1;
            return None;
        }

        if let Some(entry) = self.cache.get_mut(key) {
            self.access_counter += 1;
            entry.last_access = self.access_counter;
            self.hits += 1;
            Some(entry.hash)
        } else {
            self.misses += 1;
            None
        }
    }

    fn insert_cache(&mut self, key: InodeKey, hash: [u8; 32]) {
        if self.capacity == 0 {
            return;
        }

        self.access_counter += 1;

        if self.cache.len() >= self.capacity && !self.cache.contains_key(&key) {
            // Evict least recently used entry
            if let Some((&lru_key, _)) = self
                .cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_access)
            {
                self.cache.remove(&lru_key);
            }
        }

        self.cache.insert(
            key,
            CacheEntry {
                hash,
                last_access: self.access_counter,
            },
        );
    }
}

impl Default for Blake3Hasher {
    /// Creates a default `Blake3Hasher` with 4,096 entries matching `PROJECT_SPEC.md` Section 2.3.
    fn default() -> Self {
        Self::new(DEFAULT_HASH_CACHE_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{unique_temp_path, TempTestFile};

    #[test]
    fn test_hash_bytes_and_hex_encode() {
        let hasher = Blake3Hasher::new(10);
        let data = b"hello world";
        let hash = hasher.hash_bytes(data);

        // Expected blake3 of "hello world"
        let expected_hash = blake3::hash(data);
        assert_eq!(hash, *expected_hash.as_bytes());

        let hex = eyelid_common::util::hex_encode_32(&hash);
        assert_eq!(hex, expected_hash.to_hex().as_str());
        assert_eq!(hex.len(), 64);
    }

    #[test]
    fn test_hash_known_file() {
        let content = b"The quick brown fox jumps over the lazy dog";
        let temp = TempTestFile::new("known_file", content);

        let mut hasher = Blake3Hasher::new(16);
        let hash = hasher.hash_file(&temp.path).expect("hash file");

        let expected_hash = *blake3::hash(content).as_bytes();
        assert_eq!(hash, expected_hash);
        assert_eq!(hasher.cache_len(), 1);
        assert_eq!(hasher.cache_misses(), 1);
        assert_eq!(hasher.cache_hits(), 0);
    }

    #[test]
    fn test_caching_avoids_re_reading() {
        let content = b"Caching test content";
        let temp = TempTestFile::new("cache_hit", content);

        let mut hasher = Blake3Hasher::new(16);

        // First hash: cold cache -> miss = 1, hit = 0
        let hash1 = hasher.hash_file(&temp.path).expect("hash 1");
        assert_eq!(hasher.cache_misses(), 1);
        assert_eq!(hasher.cache_hits(), 0);

        // Second hash: warm cache -> miss = 1, hit = 1
        let hash2 = hasher.hash_file(&temp.path).expect("hash 2");
        assert_eq!(hash1, hash2);
        assert_eq!(hasher.cache_misses(), 1);
        assert_eq!(hasher.cache_hits(), 1);

        // Third hash: warm cache -> miss = 1, hit = 2
        let hash3 = hasher.hash_file(&temp.path).expect("hash 3");
        assert_eq!(hash1, hash3);
        assert_eq!(hasher.cache_misses(), 1);
        assert_eq!(hasher.cache_hits(), 2);
    }

    #[test]
    fn test_file_modification_updates_hash() {
        let initial_content = b"version 1.0";
        let updated_content = b"version 2.0 with new features";
        let temp = TempTestFile::new("file_mod", initial_content);

        let mut hasher = Blake3Hasher::new(16);
        let hash1 = hasher.hash_file(&temp.path).expect("hash 1");
        assert_eq!(hasher.cache_misses(), 1);

        // Modify file content
        temp.update_content(updated_content);

        let hash2 = hasher.hash_file(&temp.path).expect("hash 2");
        assert_ne!(hash1, hash2, "Modified file must produce different hash");
        let expected_hash2 = *blake3::hash(updated_content).as_bytes();
        assert_eq!(hash2, expected_hash2);

        // Two distinct file versions hashed -> 2 misses
        assert_eq!(hasher.cache_misses(), 2);
    }

    #[test]
    fn test_capacity_bounding_and_lru_eviction() {
        let f1 = TempTestFile::new("lru_1", b"file1");
        let f2 = TempTestFile::new("lru_2", b"file2");
        let f3 = TempTestFile::new("lru_3", b"file3");

        // Capacity of 2
        let mut hasher = Blake3Hasher::new(2);
        assert_eq!(hasher.capacity(), 2);
        assert_eq!(hasher.access_counter, 0);

        // 1. Hash f1 -> cache has [f1] (insert increments access_counter)
        let h1 = hasher.hash_file(&f1.path).expect("f1");
        assert_eq!(hasher.cache_len(), 1);
        assert_eq!(hasher.access_counter, 1);

        // 2. Hash f2 -> cache has [f1, f2] (insert increments access_counter)
        let h2 = hasher.hash_file(&f2.path).expect("f2");
        assert_eq!(hasher.cache_len(), 2);
        assert_eq!(hasher.access_counter, 2);

        // Refresh f2 so f1 is strictly least recently used (f1 at 1, f2 at 3)
        let h2_touch = hasher.hash_file(&f2.path).expect("f2 touch");
        assert_eq!(h2, h2_touch);
        assert_eq!(hasher.cache_hits(), 1);
        assert_eq!(hasher.access_counter, 3);

        // 3. Hash f3 -> f1 (oldest, last accessed at 1) must be evicted, f2 (accessed at 3) retained
        let _h3 = hasher.hash_file(&f3.path).expect("f3");
        assert_eq!(hasher.cache_len(), 2, "Cache len must not exceed capacity");
        assert_eq!(hasher.access_counter, 4);

        // f2 should still be cached (hit), but f1 should be a miss (evicted)
        let h2_again = hasher.hash_file(&f2.path).expect("f2 again");
        assert_eq!(h2, h2_again);
        assert_eq!(hasher.cache_hits(), 2, "f2 should be cache hit");
        assert_eq!(hasher.access_counter, 5);

        let h1_again = hasher.hash_file(&f1.path).expect("f1 again");
        assert_eq!(h1, h1_again);
        assert_eq!(hasher.cache_misses(), 4, "f1 should have been evicted and missed");
        assert_eq!(hasher.access_counter, 6);
    }

    #[test]
    fn test_insert_cache_increments_access_counter() {
        let mut hasher = Blake3Hasher::new(2);
        assert_eq!(hasher.access_counter, 0);

        let k1 = InodeKey {
            dev: 1,
            ino: 1,
            mtime_sec: 100,
            mtime_nsec: 0,
        };
        hasher.insert_cache(k1, [1u8; 32]);
        assert_eq!(hasher.access_counter, 1);

        let k2 = InodeKey {
            dev: 1,
            ino: 2,
            mtime_sec: 100,
            mtime_nsec: 0,
        };
        hasher.insert_cache(k2, [2u8; 32]);
        assert_eq!(hasher.access_counter, 2);
    }

    #[test]
    fn test_zero_capacity_hasher() {
        let temp = TempTestFile::new("zero_cap", b"direct read");
        let mut hasher = Blake3Hasher::new(0);

        let h1 = hasher.hash_file(&temp.path).expect("h1");
        let h2 = hasher.hash_file(&temp.path).expect("h2");
        assert_eq!(h1, h2);
        assert_eq!(hasher.cache_len(), 0);
        assert_eq!(hasher.cache_hits(), 0);
        assert_eq!(hasher.cache_misses(), 2);
    }

    #[test]
    fn test_hash_file_rejects_non_regular() {
        let mut hasher = Blake3Hasher::new(4);
        let err = hasher.hash_file("/dev/null").expect_err("/dev/null is not a regular file");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_hash_file_multi_chunk() {
        let content: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
        let temp = TempTestFile::new("multi_chunk", &content);

        let mut hasher = Blake3Hasher::new(16);
        let hash = hasher.hash_file(&temp.path).expect("hash multi-chunk file");

        let expected_hash = *blake3::hash(&content).as_bytes();
        assert_eq!(hash, expected_hash);
    }

    #[test]
    fn test_hash_file_directory_invalid_input() {
        let mut hasher = Blake3Hasher::new(4);
        let err = hasher
            .hash_file(std::env::temp_dir())
            .expect_err("hashing directory must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_hash_file_missing_not_found() {
        let path = unique_temp_path("missing", ".tmp");
        let mut hasher = Blake3Hasher::new(4);
        let err = hasher
            .hash_file(&path)
            .expect_err("hashing nonexistent file must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn test_clear_cache_resets_state() {
        let f = TempTestFile::new("clear_cache", b"data");
        let mut hasher = Blake3Hasher::new(4);
        let _ = hasher.hash_file(&f.path).expect("hash");
        let _ = hasher.hash_file(&f.path).expect("hash hit");
        assert_eq!(hasher.cache_len(), 1);
        assert_eq!(hasher.cache_hits(), 1);
        assert_eq!(hasher.cache_misses(), 1);

        hasher.clear_cache();
        assert_eq!(hasher.cache_len(), 0);
        assert_eq!(hasher.cache_hits(), 0);
        assert_eq!(hasher.cache_misses(), 0);

        let _ = hasher.hash_file(&f.path).expect("hash after clear");
        assert_eq!(hasher.cache_len(), 1);
        assert_eq!(hasher.cache_misses(), 1);
        assert_eq!(hasher.cache_hits(), 0);
    }
}
