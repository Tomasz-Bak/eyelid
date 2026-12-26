//! Log inputs: expands PATH arguments into sources and decodes them in order.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::{SealCheck, StreamDecoder};
use eyelid_logfmt::reader::{FrameReader, Item};
use eyelid_logfmt::seal::{Seed, SeedKeys};
use eyelid_logfmt::segment::{list_segments, parse_segment_name};

/// One log input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Stdin,
    File {
        path: PathBuf,
        /// Segment index parsed from the file name, when it has one.
        segment: Option<u64>,
    },
}

impl Source {
    /// The segment index of the file, when its name has one; `None` for stdin.
    pub fn segment(&self) -> Option<u64> {
        match self {
            Source::Stdin => None,
            Source::File { segment, .. } => *segment,
        }
    }
}

/// Whether a scan continues after an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Stop,
}

/// Human-readable name of a source, for messages.
pub fn label(source: &Source) -> String {
    match source {
        Source::Stdin => "-".to_string(),
        Source::File { path, .. } => path.display().to_string(),
    }
}

/// An error that names `path`, keeping the kind of `err`.
fn path_error(path: &str, err: &io::Error) -> io::Error {
    let msg = match err.kind() {
        io::ErrorKind::PermissionDenied => format!(
            "cannot read {path}: {err}\nhint: add your user to group 'eyelid' (as root: gpasswd -a <user> eyelid), then log in again or run: sg eyelid -c eyelid-log"
        ),
        io::ErrorKind::NotFound => format!("{path} does not exist"),
        _ => format!("{path}: {err}"),
    };
    io::Error::new(err.kind(), msg)
}

fn file_source(path: PathBuf) -> Source {
    let segment = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(parse_segment_name);
    Source::File { path, segment }
}

/// Expands PATH arguments in order: `-` is stdin, a directory becomes its segments in index
/// order, anything else is a file.
pub fn expand(paths: &[String]) -> io::Result<Vec<Source>> {
    let mut out = Vec::new();
    for arg in paths {
        if arg == "-" {
            if unsafe { libc::isatty(0) } == 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "stdin is a terminal; pipe an eyelid log into it or pass a log path",
                ));
            }
            out.push(Source::Stdin);
            continue;
        }
        let path = Path::new(arg);
        let meta = std::fs::metadata(path).map_err(|e| path_error(arg, &e))?;
        if meta.is_dir() {
            let segments = list_segments(path).map_err(|e| path_error(arg, &e))?;
            if segments.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no log segments found in {arg}"),
                ));
            }
            out.extend(segments.into_iter().map(|(index, path)| Source::File {
                path,
                segment: Some(index),
            }));
        } else {
            out.push(file_source(path.to_path_buf()));
        }
    }
    Ok(out)
}

fn open(source: &Source) -> io::Result<Box<dyn Read>> {
    match source {
        Source::Stdin => Ok(Box::new(io::stdin().lock())),
        Source::File { path, .. } => File::open(path)
            .map(|f| Box::new(f) as Box<dyn Read>)
            .map_err(|e| path_error(&path.display().to_string(), &e)),
    }
}

/// What [`scan_events`] reports for a source.
pub enum Event<'a> {
    /// The source is about to be read.
    Begin,
    Item(&'a Item),
    /// The source was read to its end.
    End,
    /// A segment file disappeared (retired by the daemon) before it could be opened. No
    /// `Begin`/`End` follow for it.
    Vanished,
}

/// Decodes every source in order and hands each item to `on`. The run's seal parameters
/// carry from one file to the next. With a `seed`, seals are checked. `on` returning
/// [`Flow::Stop`] ends the scan.
pub fn scan(
    sources: &[Source],
    seed: Option<&Seed>,
    on: &mut dyn FnMut(&Source, &Item) -> io::Result<Flow>,
) -> io::Result<()> {
    scan_events(
        sources,
        seed.map_or(&[][..], std::slice::from_ref),
        &mut |source, event| match event {
            Event::Item(item) => on(source, item),
            _ => Ok(Flow::Continue),
        },
    )
}

/// What the head of a file says about its run's seal.
enum Head {
    /// A `Boot` opens the file: its seal fingerprint (`None`: an unsealed run).
    Boot(Option<[u8; 16]>),
    /// The file continues a run begun earlier.
    NoBoot,
}

/// Looks for a `Boot` at the head of `reader`: a `Boot` is only ever the first frame, or the
/// one right after a `SegmentStart`.
fn boot_head(reader: impl Read) -> Head {
    let mut frames = FrameReader::from_decoder(reader, StreamDecoder::new());
    for item in &mut frames {
        match item {
            Ok(Item::Frame(f)) => match &f.body {
                Body::Boot(b) => return Head::Boot(b.seal.as_ref().map(|s| s.fingerprint)),
                Body::SegmentStart(_) => {}
                _ => break,
            },
            Ok(Item::Anomaly(_)) => {}
            Err(_) => break,
        }
    }
    Head::NoBoot
}

/// Whether `keys` verify the first sealed frame of `reader`. The trial draws on the same
/// cache (and derivation budget) as the scan itself.
fn seed_verifies(reader: impl Read, keys: SeedKeys) -> (bool, SeedKeys) {
    let mut frames = FrameReader::from_decoder(reader, StreamDecoder::new().with_seed_keys(keys));
    let mut verified = false;
    for item in &mut frames {
        match item {
            Ok(Item::Frame(f)) => match f.seal {
                SealCheck::Valid { .. } | SealCheck::Late { .. } => {
                    verified = true;
                    break;
                }
                SealCheck::Invalid { .. } => break,
                _ => {}
            },
            Ok(Item::Anomaly(_)) => {}
            Err(_) => break,
        }
    }
    let keys = frames.into_decoder().take_seed_keys();
    (
        verified,
        keys.expect("trial decoder holds the cache it was given"),
    )
}

/// Index into `keys` of the seed for a file: the one matching the fingerprint of the file's
/// `Boot` (or of the run `carried` over); for a file with neither, the first seed that
/// verifies its first sealed frame. The first seed when nothing matches.
fn choose_seed<'a>(
    keys: &mut [Option<SeedKeys>],
    carried: Option<[u8; 16]>,
    mut reopen: impl FnMut() -> io::Result<Box<dyn Read + 'a>>,
) -> io::Result<usize> {
    let by_fingerprint = |keys: &[Option<SeedKeys>], fp: [u8; 16]| {
        keys.iter()
            .position(|k| k.as_ref().is_some_and(|k| k.fingerprint() == fp))
    };
    Ok(match boot_head(reopen()?) {
        Head::Boot(fp) => fp.and_then(|fp| by_fingerprint(keys, fp)).unwrap_or(0),
        Head::NoBoot => match carried {
            Some(fp) => by_fingerprint(keys, fp).unwrap_or(0),
            None => {
                let mut found = 0;
                for (i, slot) in keys.iter_mut().enumerate() {
                    let Some(k) = slot.take() else { continue };
                    let (verified, k) = seed_verifies(reopen()?, k);
                    *slot = Some(k);
                    if verified {
                        found = i;
                        break;
                    }
                }
                found
            }
        },
    })
}

/// Opens `source`. With several seeds, also picks the seed of the file's run first (stdin
/// is buffered in memory for that).
fn open_hinted(
    source: &Source,
    keys: &mut [Option<SeedKeys>],
    carried: Option<[u8; 16]>,
) -> io::Result<(Box<dyn Read>, usize)> {
    if keys.len() < 2 {
        return Ok((open(source)?, 0));
    }
    match source {
        Source::Stdin => {
            let mut buf = Vec::new();
            io::stdin().lock().read_to_end(&mut buf)?;
            let chosen = {
                let bytes: &[u8] = &buf;
                choose_seed(keys, carried, || Ok(Box::new(bytes) as Box<dyn Read + '_>))?
            };
            Ok((Box::new(io::Cursor::new(buf)), chosen))
        }
        Source::File { .. } => {
            let chosen = choose_seed(keys, carried, || open(source))?;
            Ok((open(source)?, chosen))
        }
    }
}

/// Like [`scan`], but also reports the start and end of every source, including empty ones.
///
/// With several `seeds` (a log spanning re-keys), each file is checked with the seed whose
/// fingerprint matches that file's first `Boot` (or, for a file without `Boot`, the run
/// carried over from the previous file, or else the first seed whose key verifies the
/// file's first sealed frame); with no match the first seed is used, so the run shows up as
/// a key mismatch. All runs of one file are checked against that one seed.
///
/// Each seed has one key cache for the whole scan, so its derivation budget bounds the total
/// work however often the files switch between seeds.
pub fn scan_events(
    sources: &[Source],
    seeds: &[Seed],
    on: &mut dyn FnMut(&Source, Event) -> io::Result<Flow>,
) -> io::Result<()> {
    let mut keys: Vec<Option<SeedKeys>> = seeds.iter().map(|s| Some(SeedKeys::new(s))).collect();
    // Seed whose cache the decoder in `prev` holds.
    let mut active: Option<usize> = None;
    let mut prev: Option<StreamDecoder> = None;
    for source in sources {
        if let (Some(i), Some(d)) = (active.take(), prev.as_mut()) {
            keys[i] = d.take_seed_keys();
        }
        let carried = prev
            .as_ref()
            .and_then(|d| d.run_seal_info())
            .map(|i| i.fingerprint);
        let (input, chosen) = match open_hinted(source, &mut keys, carried) {
            Ok(v) => v,
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && matches!(
                        source,
                        Source::File {
                            segment: Some(_),
                            ..
                        }
                    ) =>
            {
                if on(source, Event::Vanished)? == Flow::Stop {
                    return Ok(());
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let mut dec = match prev.take() {
            Some(d) => d.next_file(),
            None => StreamDecoder::new(),
        };
        if let Some(k) = keys.get_mut(chosen).and_then(Option::take) {
            dec = dec.with_seed_keys(k);
            active = Some(chosen);
        }
        let mut reader = FrameReader::from_decoder(input, dec);
        if on(source, Event::Begin)? == Flow::Stop {
            return Ok(());
        }
        for item in &mut reader {
            let item = item.map_err(|e| path_error(&label(source), &e))?;
            if on(source, Event::Item(&item))? == Flow::Stop {
                return Ok(());
            }
        }
        if on(source, Event::End)? == Flow::Stop {
            return Ok(());
        }
        prev = Some(reader.into_decoder());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
