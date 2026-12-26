//! The hardware baseline (`/etc/eyelid/hardware.toml`) as the dashboard sees it: reloaded
//! when the file changes on disk, used to classify every hardware item.

use super::hardware::{Hardware, HwItem};
use eyelid_common::{DeviceClass, DeviceItem};
use eyelid_hw::baseline::{changed_attrs, Annotation, Baseline, MAX_FILE_BYTES};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Where the daemon's tools keep the baseline.
pub const DEFAULT_BASELINE_PATH: &str = "/etc/eyelid/hardware.toml";

/// What reading the baseline file gave.
#[derive(Debug, Clone)]
pub enum BaselineState {
    Missing,
    Unreadable(String),
    Invalid(String),
    Loaded {
        /// `Baseline::fingerprint_hex` of the file content.
        fingerprint: String,
        baseline: Box<Baseline>,
    },
}

impl PartialEq for BaselineState {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Missing, Self::Missing) => true,
            (Self::Unreadable(a), Self::Unreadable(b)) | (Self::Invalid(a), Self::Invalid(b)) => {
                a == b
            }
            // The fingerprint covers the whole content.
            (Self::Loaded { fingerprint: a, .. }, Self::Loaded { fingerprint: b, .. }) => a == b,
            _ => false,
        }
    }
}

/// How an item compares with the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemStatus {
    Known,
    /// Not in the baseline and never removed from it.
    New,
    /// In the baseline with these attributes differing.
    Changed(Vec<String>),
    /// Not in the baseline because it was removed from it on purpose.
    Tombstoned,
    /// No usable baseline is loaded.
    NoBaseline,
}

/// Identity of the file version last read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStat {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
}

impl FileStat {
    fn of(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
        }
    }
}

#[derive(Debug)]
pub struct BaselineView {
    path: PathBuf,
    state: BaselineState,
    stat: Option<FileStat>,
    generation: u64,
}

fn read_baseline(path: &Path) -> BaselineState {
    let mut text = String::new();
    let read =
        fs::File::open(path).and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_string(&mut text));
    if let Err(e) = read {
        return BaselineState::Unreadable(e.to_string());
    }
    if text.len() as u64 > MAX_FILE_BYTES {
        return BaselineState::Unreadable(format!(
            "baseline file larger than {MAX_FILE_BYTES} bytes"
        ));
    }
    match Baseline::parse(&text) {
        Ok(baseline) => BaselineState::Loaded {
            fingerprint: Baseline::fingerprint_hex(&text),
            baseline: Box::new(baseline),
        },
        Err(e) => BaselineState::Invalid(e.to_string()),
    }
}

impl BaselineView {
    /// A view of the baseline at `path`, read once now.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let mut view = Self {
            path: path.into(),
            state: BaselineState::Missing,
            stat: None,
            generation: 0,
        };
        view.refresh();
        view
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn state(&self) -> &BaselineState {
        &self.state
    }

    /// Changes whenever [`state`](Self::state) does.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The loaded baseline's fingerprint.
    pub fn fingerprint(&self) -> Option<&str> {
        match &self.state {
            BaselineState::Loaded { fingerprint, .. } => Some(fingerprint),
            _ => None,
        }
    }

    fn baseline(&self) -> Option<&Baseline> {
        match &self.state {
            BaselineState::Loaded { baseline, .. } => Some(baseline),
            _ => None,
        }
    }

    /// Re-reads the file when its `(dev, ino, size, mtime)` changed. True when the state
    /// changed.
    pub fn refresh(&mut self) -> bool {
        let meta = fs::metadata(&self.path);
        let stat = meta.as_ref().ok().map(FileStat::of);
        if stat.is_some() && stat == self.stat {
            return false;
        }
        let state = match meta {
            // Never open a FIFO or device: that could block the UI thread.
            Ok(m) if !m.is_file() => BaselineState::Unreadable("not a regular file".to_string()),
            Ok(_) => read_baseline(&self.path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BaselineState::Missing,
            Err(e) => BaselineState::Unreadable(e.to_string()),
        };
        // An unreadable file can become readable without its stat changing (chmod only
        // touches ctime): retry on every refresh.
        self.stat = match state {
            BaselineState::Unreadable(_) => None,
            _ => stat,
        };
        if state == self.state {
            return false;
        }
        self.state = state;
        self.generation += 1;
        true
    }

    pub fn status(&self, class: DeviceClass, hw: &HwItem) -> ItemStatus {
        let Some(baseline) = self.baseline() else {
            return ItemStatus::NoBaseline;
        };
        match baseline.get(class, &hw.item.key) {
            Some(expected) => {
                let changed = changed_attrs(expected, &hw.item);
                if changed.is_empty() {
                    ItemStatus::Known
                } else {
                    ItemStatus::Changed(changed.into_iter().map(str::to_string).collect())
                }
            }
            None if baseline.tombstone(class, &hw.item.key).is_some() => ItemStatus::Tombstoned,
            None => ItemStatus::New,
        }
    }

    /// Baseline items of `class` that are not currently present, sorted by key.
    pub fn missing(&self, class: DeviceClass, hw: &Hardware) -> Vec<DeviceItem> {
        let Some(baseline) = self.baseline() else {
            return Vec::new();
        };
        baseline
            .items(class)
            .filter(|i| !hw.get(class, &i.key).is_some_and(|h| h.present))
            .cloned()
            .collect()
    }

    /// The baseline's entry for `key`, when a baseline is loaded and lists it.
    pub fn item(&self, class: DeviceClass, key: &str) -> Option<&DeviceItem> {
        self.baseline()?.get(class, key)
    }

    /// The audit annotation of a baseline item, or of the tombstone left by its removal.
    pub fn annotation(&self, class: DeviceClass, key: &str) -> Option<Annotation> {
        let baseline = self.baseline()?;
        baseline
            .annotation(class, key)
            .cloned()
            .or_else(|| baseline.tombstone(class, key).map(|t| t.annotation()))
    }
}

#[cfg(test)]
mod tests;
