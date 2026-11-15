use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = SEQ.fetch_add(1, Relaxed);
    std::env::temp_dir().join(format!("eyelid_{prefix}_{pid}_{nanos}_{seq}{ext}"))
}

pub(crate) struct TempTestFile {
    pub(crate) path: PathBuf,
}

impl TempTestFile {
    pub(crate) fn new(name: &str, content: &[u8]) -> Self {
        let path = unique_temp_path(name, ".tmp");
        let mut file = File::create(&path).expect("create temp file");
        file.write_all(content).expect("write temp file content");
        file.flush().expect("flush temp file");
        Self { path }
    }

    pub(crate) fn append(&self, content: &[u8]) {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.path)
            .expect("open temp file for append");
        file.write_all(content).expect("append content");
        file.flush().expect("flush temp file");
    }
}

impl Drop for TempTestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
