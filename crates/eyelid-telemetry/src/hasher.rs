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
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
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

        // Cache miss: stream the contents through blake3.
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
        *blake3::hash(data).as_bytes()
    }

    /// Returns the maximum capacity of the cache.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn get_cached(&mut self, key: &InodeKey) -> Option<[u8; 32]> {
        let entry = self.cache.get_mut(key)?;
        self.access_counter += 1;
        entry.last_access = self.access_counter;
        Some(entry.hash)
    }

    fn insert_cache(&mut self, key: InodeKey, hash: [u8; 32]) {
        if self.capacity == 0 {
            return;
        }

        self.access_counter += 1;

        if self.cache.len() >= self.capacity && !self.cache.contains_key(&key) {
            if let Some((&lru_key, _)) =
                self.cache.iter().min_by_key(|(_, entry)| entry.last_access)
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
