# Binary, sealed eyelidd log (`eyelid-logfmt`)

## 1. Goal and decisions
Replace the NDJSON stream with a framed binary log that is tamper-evident.

Two mechanisms provide the evidence:
- **Chain.** Every frame links to the previous one, unkeyed. Any reader can check it.
- **Seals.** Heartbeat and shutdown frames carry a forward-secure keyed MAC, modelled on journald FSS.

The binary encoding contributes no protection by itself. It only makes the frames compact.

Decisions (confirmed):

| topic | decision |
|---|---|
| Integrity | Forward-secure sealing. Runs without a key fall back to the unkeyed chain and are reported as unsealed. |
| Compatibility | Clean slate. NDJSON is neither written nor read. |
| Dependencies | `serde` and `serde_json` leave the workspace, leaving `libc` and `blake3`. |
| Daemon formats | `ansi` (TTY) and `binary`. |
| JSON output | Dropped: `eyelid-log --json` and `filter --ndjson` go. |
| Crate | `crates/eyelid-logfmt`, library `eyelid_logfmt` |
| Log files | Segments `/var/log/eyelid/eyelidd-<index:010>.elog` plus a `current.elog` symlink to the newest |
| Seal epoch | 15 min (default of `setup-keys --epoch`) |
| Rotation | The daemon owns the log's whole lifetime: it creates, rotates and retires segments through a small forked **log keeper** that holds only `CAP_LINUX_IMMUTABLE` (section 6.3a). logrotate, `supervise-daemon` `output_log` and the init script's `chattr` calls go away. |

## 2. What this changes in the threat model (ARCHITECTURE section 10.3)

| threat | today | after |
|---|---|---|
| In-place edit that keeps the line count and seq | Not detected | Any reader: a `ChainBreak` at the edited frame. With the seed: the seal covering it fails, even if root recomputed the chain. |
| Delete or insert frames | Partly (heartbeat seq) | A `SeqGap` and a `ChainBreak` at the exact offset. |
| Delete a whole run (boot..shutdown) | Not detected | With the seed: a gap in the `run` counter that `Boot` carries from the seal state. |
| Backdate forged frames after compromise | Not detected | With the seed: a seal epoch later than the epoch of the frame timestamps is reported as "sealed late". |
| Root at time t rewrites history | Not detected | Frames covered by a seal from an epoch before t cannot be forged without the seed, which lives off-host. |
| Root truncates the unsealed tail | Boot without shutdown | Unchanged: at most one heartbeat interval is exposed. |
| Root deletes the seal key | n/a | Later runs are `unsealed`, which `verify` reports. |
| Delete, replace or rename a log file | Orphaned-output notice; logrotate does the same weekly, so the signal is noisy | Segments are never renamed or reopened. Any create, delete, rename, `chattr` or close-after-write in the directory not done by the daemon or keeper is a `log_tamper` frame. A missing segment with no `Retire` frame for it is a `verify` anomaly. With the seed, a reused or lower segment index is caught as well. |
| Flood the log so retention deletes history | n/a (logrotate kept 4 weeks regardless of size) | Needs write access to the stream, i.e. a compromised daemon, which is out of scope. Even then, retention never deletes a segment younger than `retain_min_age` (section 6.3a). |
| Compromised daemon user | Out of scope | Out of scope. |

## 3. On-disk format, version 1
All integers are little-endian.

- A **segment** is one file. It always begins with a `SegmentStart` frame (seq 0) and ends with `SegmentEnd` (rotation), `Shutdown` (clean stop), or nothing (crash). Because each file starts with `SegmentStart`, it carries its own chain anchor; there is no separate file header.
- The **history** is the segments of the log directory in index order. The chain runs unbroken across segments and across daemon runs.
- A **run** is the frames from one `Boot` to its `Shutdown`. A run may span several segments. Every run starts in a fresh segment (`SegmentStart`, then `Boot`): the daemon never appends to a segment it did not create in this run.
- In stdout mode (no log directory, section 6.3a), the stream is one segment with index 0 and no predecessor.

### 3.1 Frame
```
off      size  field
0        2     magic    0xE7 0x1D
2        1     version  0x01
3        1     kind     FrameKind (exactly one per frame)
4        4     len      payload length; 0 < len <= MAX_PAYLOAD (65536)
8        8     ts       epoch ns = the body's timestamp_ns (not monotonic: snapshot execs, BPF backlog)
16       8     seq      0 for SegmentStart, +1 per frame within the segment
24       len   payload
24+len   16    link     chain state s_n (section 4.1)
```
- `HEADER_LEN = 24`, `LINK_LEN = 16`, `MAX_FRAME = 24 + 65536 + 16`.
- `timestamp_ns` lives only in the header. Payloads omit it, and the decoder puts it back into the body struct.
- A 16-byte link keeps the overhead at 40 bytes per frame. The chain state is the link itself, so a reader can re-anchor after a break (section 4.1).

### 3.2 Kinds and bitmask
```rust
#[repr(u8)] pub enum FrameKind {
    ProcessExec = 0, ProcessExit = 1, SocketState = 2, DnsQuery = 3, EncryptedDns = 4,
    Boot = 5, Shutdown = 6, Heartbeat = 7, Notice = 8, Reload = 9, LogTamper = 10,
    SegmentStart = 11, SegmentEnd = 12, Retire = 13,
}
pub struct KindMask(u16);   // bit = 1 << kind; KindMask::RECORDS = bits 0..=4
```
The mask is used for filters (`eyelid-log --type`, which can be repeated) and is never stored in frames. An unknown kind byte makes the header invalid (section 6.2).

### 3.3 Primitives (`codec.rs`)

| name | encoding |
|---|---|
| `u8/u16/u32/u64/i32` | fixed width, LE |
| `bool` | not stored on its own. Every bool is a bit in the struct's `flags: u8`; unknown flag bits are a decode error |
| `str` | `u16` byte length followed by UTF-8. The encoder truncates at a char boundary to `MAX_STR = 16384`. The decoder rejects length > `MAX_STR` and invalid UTF-8 |
| `ip` | `u8` tag (`4` or `6`) followed by 4 or 16 bytes. Any other tag is an error |
| `sockaddr` | `ip` then `u16` port. IPv6 flowinfo and scope id are not stored (the observer never sets them) |
| `[u8; N]` | raw |
| `opt<T>` | presence bit in `flags`; the value follows only when the bit is set, in field order |

Decoding is total: `Dec<'a>` is a bounds-checked cursor, and every read returns `Result<_, DecodeError>`. Bytes left over after the last field are `DecodeError::Trailing`. By construction, the worst-case payload (an exec with two strings at `MAX_STR`) stays below `MAX_PAYLOAD`, so encoding is infallible and returns no `Result`.

### 3.4 Payloads (field order is normative)
**ProcessExec (0)**: `pid u32, ppid u32, uid u32, gid u32, flags u8, comm str, filename str, [exe_hash [u8;32]], [exe_path str]`
- flags: bit 0 = exe_hash, bit 1 = exe_path, bit 2 = snapshot

**ProcessExit (1)**: `pid u32, exit_code i32, flags u8, [duration_ms u64]`
- flags: bit 0 = duration_ms

**SocketState (2)**: `pid u32, protocol u8, family u8, old_state u8, new_state u8, saddr ip, sport u16, daddr ip, dport u16, flags u8, [remote_domain str]`
- flags: bit 0 = remote_domain

**DnsQuery (3)**: `client sockaddr, server sockaddr, flags u8, [client_pid u32], [client_comm str], domain str, qtype u16, action u8, [rcode u8], latency_us u64, answer_count u16, answers ip × count`
- flags: bit 0 = client_pid, bit 1 = client_comm, bit 2 = rcode, bit 3 = truncated, bit 4 = unsolicited
- action: 0 = observed, 1 = malformed
- `answer_count` is u16 because a 4 KiB EDNS response can exceed 255 A records.

**EncryptedDns (4)**: `pid u32, kind u8, protocol u8, daddr ip, dport u16, basis u8, flags u8, [comm str], [remote_domain str]`
- kind: 0 = dot, 1 = doq, 2 = doh
- basis: 0 = port, 1 = known_address, 2 = known_hostname
- flags: bit 0 = comm, bit 1 = remote_domain

**Boot (5)**: `daemon_pid u32, version str, flags u8, [boot_id [u8;16]], [boot_time_ns u64], [seal_info]`
- flags: bit 0 = bpf, bit 1 = observe, bit 2 = boot_id, bit 3 = boot_time_ns, bit 4 = seal_info
- `seal_info` = `run u64, prev_segment u64, epoch_len_s u32, epoch_start_ns u64, fingerprint [u8;16]`. `prev_segment` is the last segment index the seal state recorded before this run (0 when none), so `verify` with the seed can check that this run's segment index is greater.
- `boot_id` is the kernel UUID in binary. If `/proc/sys/kernel/random/boot_id` does not parse as a UUID, it is omitted.

**Shutdown (6)**: `flags u8, [boot_id [u8;16]], seal_trailer`
- flags: bit 0 = boot_id

**Heartbeat (7)**: `beat u64, seal_trailer`
- `beat` starts at 1 per run (the current heartbeat `seq`; renamed so it is not confused with the frame seq). Heartbeat no longer carries `boot_id`, since no reader uses it there.

**Notice (8)**: `level u8, message str`
- level: 1 = warning; others are reserved and rejected

**Reload (9)**: `target str, rules u32, elapsed_ms u32 (saturating), path str`
- The JSON `status` field is gone; it was always `"success"`.

**LogTamper (10)**: `pid u32, ops u8, flags u8, [comm str], path str`
- ops mask (all 8 bits defined, must be non-zero):

  | bit | op | event |
  |---|---|---|
  | 0 | close_write | a file in the log directory was closed after writing |
  | 1 | attrib | attributes changed, including `chattr` |
  | 2 | create | a directory entry was created |
  | 3 | delete | a directory entry was deleted |
  | 4 | moved_from | an entry was renamed out of the directory |
  | 5 | moved_to | an entry was renamed into the directory |
  | 6 | dir_gone | the directory itself was moved or deleted |
  | 7 | overflow | the kernel event queue overflowed |
- flags: bit 0 = comm
- `path` is the log directory joined with the entry name, or the directory itself.

**SegmentStart (11)**: `segment u64, flags u8, [prev_segment u64, prev_link [u8;16], prev_seq u64]`
- flags: bit 0 = prev (the three fields follow), bit 1 = prev_truncated (the previous segment ended in a torn frame; the link belongs to its last whole frame), bit 2 = prev_unreadable (a previous segment exists but has no valid frame; the chain restarts from zeros, and `verify` reports it).
- The previous segment's final link and seq are read by the keeper (section 6.3a) for a new run, and taken from the encoder for an in-run rotation.

**SegmentEnd (12)**: `next_segment u64, seal_trailer`
- The last frame of a rotated segment, sealed. A reader finds the next file as `segment_name(next_segment)`.

**Retire (13)**: `segment u64, bytes u64, last_ts u64, reason u8`
- reason: 0 = retain_bytes, 1 = retain_age.
- Written right after `SegmentStart` (and after `Boot` in a new run), one per segment the keeper deleted during this open. A seal then covers it like any other frame.

**seal_trailer** (only on Heartbeat, Shutdown and SegmentEnd): `sealed u8 (0|1), [epoch u64, mac [u8;32]]`. It is always the last field of the payload.

## 4. Integrity
All BLAKE3 domain separation uses `derive_key` contexts with the prefix `"eyelid-logfmt v1 "`.

### 4.1 Chain (always on)
```
s_(-1) = SegmentStart.prev_link, or [0; 16] without one   (set at every SegmentStart)
s_n    = BLAKE3::Hasher::new_derive_key("eyelid-logfmt v1 chain")
           .update(s_(n-1)).update(header_n[0..24]).update(payload_n)
           .finalize()[..16]
link_n = s_n
```
Reader rules (`StreamDecoder`):
- **Anchored, link matches**: yield the frame and set `s = link_n`.
- **Anchored, link mismatch, payload decodes**: emit `Anomaly::ChainBreak { offset, seq }`, yield the frame, and re-anchor with `s = link_n` (the stored claim). One edited frame produces exactly one anomaly, and verification continues.
- **Link mismatch and payload does not decode**: emit `Anomaly::Corrupt { offset, skipped, reason }` and resync from `offset + 1` to the next magic. The decoder becomes unanchored.
- **Link matches but payload does not decode**: emit `Anomaly::Undecodable { offset, kind, reason }`, skip the frame and keep the chain.
- **Unanchored** (stream start after a seek, or after a resync): a candidate frame is accepted only when its payload decodes and the bytes after it are either the start of another valid header or end of input (EOF, or need-more in follow mode). Its link is adopted without comparison. A `SegmentStart` always re-anchors: `s` becomes its `prev_link` (or zeros), and its own link is then checked.
- **Seq** within a segment: after the first frame, `seq != prev + 1` emits `Anomaly::SeqGap { expected, got }`. A `SegmentStart` with `seq != 0`, a seq 0 on any other kind, or a `SegmentStart` anywhere but at offset 0 of a file emits `Anomaly::BadSeq`.
- **End of input**: a partial frame emits `Anomaly::TruncatedTail { offset, have }` in file mode. In follow mode it means "need more bytes".

### 4.2 Forward-secure seals
```
seed          32 random bytes (getrandom), printed once by setup-keys, kept off-host
fingerprint   = derive_key("eyelid-logfmt v1 seal fingerprint", seed)[..16]
K_0           = derive_key("eyelid-logfmt v1 seal key", seed)
K_(e+1)       = derive_key("eyelid-logfmt v1 seal ratchet", K_e)
epoch(t)      = (t - epoch_start_ns) / (epoch_len_s * 1e9)      (0 when t < epoch_start_ns)
mac_n         = BLAKE3::keyed_hash(K_e, s_(n-1) ‖ header_n ‖ payload_n[..len-32])
```
- The MAC covers the previous chain state, the whole header, and the payload up to but excluding the MAC itself; the epoch field is inside that range. So a seal authenticates every frame before it, back through earlier segments and runs as far as the chain is unbroken.
- Comparison goes through `blake3::Hash` `PartialEq`, which is constant-time.
- A verifier derives `K_e` from the seed iteratively and caches it per run. Epochs within a run never decrease. A full year at 15 minutes is about 35k derivations.
- **Sealed late**: `seal.epoch > epoch(floor) + 1` is reported as `Late`. `floor` is the oldest non-snapshot frame since the previous seal, but never earlier than the previous seal's timestamp. That is the signature of frames forged after compromise and backdated. The `+1` absorbs the heartbeat that crosses an epoch boundary.
- **Backdated**: a non-snapshot frame more than 60 s older than the previous seal's timestamp, within a run, is an anomaly. Snapshot execs carry the process start time and are exempt. An epoch jump between two consecutive seals is not flagged on its own, because a suspended machine produces exactly that.
- **Epoch bounds**: within a run, a seal epoch below the previous seal's epoch, or more than 2 above `epoch_at(frame ts)`, is `Invalid` without deriving a key. This bounds the verifier's work on hostile input.
- **Stripped seals**: in a run whose `Boot` carries `seal_info`, every Heartbeat, Shutdown and SegmentEnd must be sealed, because the daemon always seals when a key is loaded. An unsealed trailer there is an error, and so is a sealed run's tail that spans more than 2 epochs past its last seal (except the newest run, which is still being written). A run whose fingerprint matches no supplied seed (`key-mismatch`) is an error. `verify` accepts several `--key-file` values for re-keyed histories.
- **Stdout mode** is never sealed.

### 4.3 Seal state file `/var/lib/eyelid/seal.key`
- Owner `root:root`, mode `0600`, directory `0700 root`. The file is 8192 bytes: two 128-byte slots at offsets 0 and 4096, so each slot lives in its own 4 KiB block and a torn block write can damage only one of them.
- Slot layout:

  ```
  magic "EYSK" | version u8 = 1 | pad [u8;3] | generation u64 | epoch_len_s u32 | pad u32 |
  epoch_start_ns u64 | epoch u64 | run u64 | last_segment u64 | key [u8;32] | fingerprint [u8;16] |
  check [u8;16] = derive_key("eyelid-logfmt v1 seal state", slot[0..104])[..16] | zero pad to 128
  ```
- The active slot is the valid one with the higher generation. An all-zero slot is invalid.
- **Persist** sequence:
  1. `pwrite` the new state into the inactive slot.
  2. `fdatasync`.
  3. `pwrite` zeros over the old slot.
  4. `fdatasync`.

  A crash at any point leaves exactly one valid slot. The old key is overwritten instead of left behind by a rename. [INFERENCE] On journaling filesystems and SSDs the old blocks may survive physically; journald FSS has the same limitation.
- The daemon opens the file `O_RDWR | O_CLOEXEC | O_NOFOLLOW` in `Coordinator::new` while it is still root, and `fstat` must show uid 0 and `mode & 0o077 == 0`. The descriptor survives the privilege drop the same way the BPF and fanotify descriptors do. The `eyelid` user can never open it by path.
- `last_segment` is updated on every persist (ratchet, run start, rotation), so a later run can prove that segment numbering never went backwards.

### 4.4 History rules (across segments, `history.rs`)
Applied by `verify` to the segments of a directory, or to files in the order given:
- **Order.** Segment indexes must strictly increase. A duplicate index is an anomaly.
- **Link.** A `SegmentStart` with `prev` must name the previous file's index, and its `prev_link`/`prev_seq` must equal that file's last valid frame. A mismatch gives `HistoryBreak { segment }`.
- **Gaps.** Retention only ever deletes the oldest segments, so a gap between two present segments is always `MissingSegment { index }`. A `SegmentEnd.next_segment` that is absent is also `MissingSegment`.
- **Retire.** A `Retire` only counts in a segment's prologue (directly after `SegmentStart`, or `SegmentStart` + `Boot`), must name an index lower than its own segment, and must not name a present segment; otherwise it is `BadRetire`.
- **Edges.** The oldest present segment's predecessor being absent is expected (retired), but only if a `Retire` covers it; else it is reported as "history begins at segment N, earlier segments unaccounted for". An oldest file without a `SegmentStart` is reported the same way.
- **Placement.** A `Boot` anywhere but directly after `SegmentStart` is `MisplacedBoot`. Frames after a `Shutdown` or `SegmentEnd` in the same file are `FrameAfterEnd`. A first frame that is not `SegmentStart` is `MissingSegmentStart`.
- **Seed.** With the seed, a run whose `Boot.seal_info.prev_segment` is not below its own segment index is a `SegmentRollback` anomaly.
- **End.** A segment with no `SegmentEnd` or `Shutdown`, followed by a `SegmentStart` + `Boot`, is an unclean stop (a warning, as in section 10).

## 5. Crate `crates/eyelid-logfmt`
`Cargo.toml` copies the workspace package fields. Dependencies: `eyelid-common = { path = "../eyelid-common" }` and `blake3 = { workspace = true }`.

```
src/lib.rs        pub mod kind; codec; body; frame; chain; seal; encoder; decoder; reader; segment; history;
                  pub const DEFAULT_LOG_DIR = "/var/log/eyelid";
                  pub const CURRENT_LINK = "current.elog";
                  pub const DEFAULT_SEAL_KEY_PATH = "/var/lib/eyelid/seal.key";
src/kind.rs       FrameKind (TryFrom<u8>, as_str), KindMask
src/codec.rs      Enc (wraps &mut Vec<u8>), Dec<'a>, DecodeError, MAX_STR
src/body.rs       Body + markers; per-kind encode_payload / decode_payload
src/frame.rs      Header { kind, len, ts, seq }, parse_header, MAGIC, VERSION, HEADER_LEN, LINK_LEN, MAX_PAYLOAD
src/chain.rs      ChainState([u8;16]), next(), CHAIN_CONTEXT
src/seal.rs       SealKey (zeroize on Drop, ratchet_to), Seed, fingerprint, epoch_key(seed, e), SealState + slot codec
src/encoder.rs    FrameEncoder
src/decoder.rs    StreamDecoder (sans-IO), Step, Frame, Anomaly, SealCheck
src/reader.rs     FrameReader<R: Read> (file/stdin adapter over StreamDecoder)
src/segment.rs    segment_name(idx) -> "eyelidd-0000000042.elog", parse_segment_name, list_segments(dir) -> Vec<(u64, PathBuf)>
                  (sorted, non-matching names ignored), tail_link(&File) -> TailLink { link, seq, truncated }
                  (unanchored decode of the last <= 1 MiB; scans further back only if no frame is found there)
src/history.rs    HistoryVerifier: cross-segment rules (section 4.4), fed per file by verify
```

### 5.1 Body and markers
These move out of `eyelid-log/src/reader.rs`.
```rust
pub enum Body {
    Record(TelemetryRecord),
    Boot(Boot), Shutdown(Shutdown), Heartbeat(Heartbeat),
    Notice(Notice), Reload(Reload), LogTamper(LogTamper),
    SegmentStart(SegmentStart), SegmentEnd(SegmentEnd), Retire(Retire),
}
impl Body { pub fn kind(&self) -> FrameKind; pub fn timestamp_ns(&self) -> u64; }

pub struct Boot { pub timestamp_ns: u64, pub daemon_pid: u32, pub version: String, pub bpf: bool,
                  pub observe: bool, pub boot_id: Option<String>, pub boot_time_ns: Option<u64>,
                  pub seal: Option<SealInfo> }
pub struct SealInfo { pub run: u64, pub epoch_len_s: u32, pub epoch_start_ns: u64, pub fingerprint: [u8; 16] }
pub struct Shutdown { pub timestamp_ns: u64, pub boot_id: Option<String> }
pub struct Heartbeat { pub timestamp_ns: u64, pub beat: u64 }
pub struct Notice { pub timestamp_ns: u64, pub level: NoticeLevel, pub message: String }
pub struct Reload { pub timestamp_ns: u64, pub target: String, pub rules: u32, pub elapsed_ms: u32, pub path: String }
pub struct LogTamper { pub timestamp_ns: u64, pub pid: u32, pub ops: TamperOps, pub comm: Option<String>, pub path: String }
pub struct TamperOps(u8);   // CLOSE_WRITE, ATTRIB, CREATE, DELETE, MOVED_FROM, MOVED_TO, DIR_GONE, OVERFLOW; names() iterator
pub struct SegmentStart { pub timestamp_ns: u64, pub segment: u64, pub prev: Option<PrevSegment>, pub prev_unreadable: bool }
pub struct PrevSegment { pub segment: u64, pub link: [u8; 16], pub seq: u64, pub truncated: bool }
pub struct SegmentEnd { pub timestamp_ns: u64, pub next_segment: u64 }
pub struct Retire { pub timestamp_ns: u64, pub segment: u64, pub bytes: u64, pub last_ts: u64, pub reason: RetireReason }
```
- `boot_id` stays a hyphenated lowercase `String` in the structs, so `eyelid-log` report and summary code is unchanged. The codec converts to and from 16 bytes.
- The seal trailer is not part of `Body`. It is a frame-level property (`Frame::seal`), so the encoder input carries no seal field.

### 5.2 Encoder (pure, no I/O)
```rust
pub struct FrameEncoder { seq: u64, state: ChainState, key: Option<SealKey>, buf: Vec<u8>, started: bool }
impl FrameEncoder {
    pub fn new(key: Option<SealKey>) -> Self;
    /// Bytes of exactly one frame, valid until the next call. A SegmentStart resets seq to 0 and
    /// sets the chain state to its prev link (zeros without one); Heartbeat/Shutdown/SegmentEnd get
    /// a seal trailer (sealed with the current key epoch when a key is set).
    pub fn encode(&mut self, body: &Body) -> &[u8];
    pub fn key_epoch(&self) -> Option<u64>;
    pub fn ratchet_to(&mut self, epoch: u64) -> Option<&SealKey>;  // no-op if epoch <= current
}
```
`buf` is reused, so there is no per-frame allocation after warm-up. Encoding any body before the first SegmentStart is a programming error (`debug_assert`). `pub fn state(&self) -> ([u8; 16], u64)` returns the last link and seq for the next segment's `prev`.

### 5.3 Decoder (sans-IO)
```rust
pub struct StreamDecoder { state: Option<ChainState>, last_seq: Option<u64>, seeds: Option<SeedKeys>, in_run: RunCtx }
pub enum Step { NeedMore, Frame { frame: Frame, consumed: usize }, Anomaly { anomaly: Anomaly, consumed: usize } }
pub struct Frame { pub offset: u64, pub seq: u64, pub body: Body, pub seal: SealCheck }
pub enum SealCheck { NotApplicable, Unsealed, Unchecked { epoch: u64 }, Valid { epoch: u64 }, Invalid { epoch: u64 }, Late { epoch: u64, frames_epoch: u64 } }
pub enum Anomaly { Corrupt { offset, skipped, reason }, ChainBreak { offset, seq }, Undecodable { offset, kind, reason },
                   SeqGap { offset, expected, got }, BadSeq { offset, seq, kind }, TruncatedTail { offset, have } }
impl StreamDecoder {
    pub fn new() -> Self;                         // anchored-at-start semantics (offset 0 of a file)
    pub fn new_unanchored() -> Self;              // tail-seek / mid-stream start
    pub fn with_seed(self, seed: Seed) -> Self;   // enables Valid/Invalid/Late
    pub fn next(&mut self, buf: &[u8], at_eof: bool) -> Step;
    pub fn reset(&mut self);                      // rotation/truncation in follow mode
}
```
- `offset` is tracked internally from the `consumed` counts.
- `SeedKeys` caches `(epoch, K_epoch)` and derives forward. A lower epoch in a later run restarts from `K_0`.
- `RunCtx` keeps the epoch of the oldest frame since the last seal and the run's `SealInfo`, so `Late` can be detected and a fingerprint mismatch with the seed reported. A seed whose fingerprint does not match the run's `SealInfo` leaves that run's seals `Unchecked`, and `verify` reports the run as `key-mismatch`. Seals are never reported as `Invalid` against the wrong seed.

### 5.4 Reader adapter
```rust
pub struct FrameReader<R: Read> { inner: R, buf: Vec<u8> /* 1 MiB, compacted */, dec: StreamDecoder, eof: bool }
pub enum Item { Frame(Frame), Anomaly(Anomaly) }
impl<R: Read> Iterator for FrameReader<R> { type Item = io::Result<Item>; }
impl<R: Read> FrameReader<R> { pub fn new(r: R) -> Self; pub fn with_seed(r: R, seed: Seed) -> Self; }
```

## 6. Changes per crate

### 6.1 eyelid-common
- Remove the `serde` dependency and every `Serialize`/`Deserialize` derive, along with the `#[serde(...)]` attributes and the `DnsAction` `listed` alias.
- `ProcessEvent.exe_hash: Option<[u8; 32]>`. Remove `set_exe_hash_from_bytes`, add `pub fn exe_hash_hex(&self) -> Option<String>`. `format_plain`/`format_ansi` use the hex form.
- Add `util::hex_prefix_matches(hash: &[u8; 32], prefix: &str) -> bool`, case-insensitive. It replaces the string-prefix checks in eyelid-log's `filter.rs` and `timeline.rs`.
- `EncryptedDnsEvent.basis: EncryptedDnsBasis { Port, KnownAddress, KnownHostname }` with `as_str()`. Display output is unchanged.

### 6.2 eyelid-telemetry
- `processor.rs`: assign `e.exe_hash = Some(hash)`. The `else if let Some(hash_hex) = &e.exe_hash` whitelist branch goes: it cannot trigger, because records arrive without a hash and are hashed here. That removes `Whitelist::is_trusted_hex` as well, unless `lsp` references show another caller.
- `encrypted_dns.rs`: `BASIS_*` `&str` constants become `EncryptedDnsBasis`, and `classify` returns `Option<(EncryptedDnsKind, EncryptedDnsBasis)>`.

### 6.3 eyelid-daemon
- `Cargo.toml`: remove `serde_json`, add `eyelid-logfmt`.
- `config.rs`:
  - `OutputFormat { Ansi, Binary }`, parsed from `"ansi" | "binary"`. The error message and help text change to match. `detect()` returns TTY → Ansi, else Binary.
  - New `[daemon] seal_key = <path>` (default `DEFAULT_SEAL_KEY_PATH`) and CLI flag `--seal-key <path>`.
- New `seal_store.rs`:
  ```rust
  pub struct SealStore { file: File, active: usize, generation: u64, state: SealState }
  pub fn open(path: &Path) -> io::Result<Option<SealStore>>;  // NotFound -> None; bad owner/mode/slots -> Err
  impl SealStore {
      pub fn begin_run(&mut self, now_ns: u64) -> io::Result<(SealKey, SealInfo)>; // run += 1, ratchet to epoch(now), persist
      pub fn persist(&mut self, key: &SealKey) -> io::Result<()>;                // two-slot write, section 4.3
      pub fn epoch_at(&self, now_ns: u64) -> u64;
  }
  ```
  - `Coordinator::new` (root) calls `open`. Each failure mode becomes a startup notice, and the run continues unsealed:
    - Missing file: `log sealing disabled: no seal key at <path> (run eyelid-log setup-keys)`.
    - Started unprivileged, so the file cannot be opened: same notice with the OS error.
    - Bad mode or owner, or no valid slot: `log sealing disabled: <reason>`.
  - Sealing with `heartbeat_secs == 0`, or with `heartbeat_secs > epoch_len_s`, is a startup error. Without heartbeats nothing is ever sealed, and a slow heartbeat would keep each key for longer than its epoch.
- `coordinator/stream.rs` is replaced by a `Stream` type shared as `Arc<Stream>`:
  ```rust
  pub(crate) enum Stream { Ansi, Binary(Mutex<BinarySink>) }
  struct BinarySink { enc: FrameEncoder, store: Option<SealStore>, persist_warned: bool }
  impl Stream {
      pub fn record(&self, rec: &TelemetryRecord);
      pub fn boot(&self, info: &BootInfo, seal: Option<SealInfo>);
      pub fn notice(&self, message: &str);              // + stderr "Warning: ..." as today
      pub fn reload(&self, target: &str, label: &str, rules: usize, path: &Path, elapsed_ms: u128);
      pub fn heartbeat(&self, beat: u64, now_ns: u64);  // binary only; seals, then ratchets + persists on epoch change
      pub fn shutdown(&self, now_ns: u64, boot_id: Option<&str>);
      pub fn tamper(&self, now_ns: u64, t: &Tamper, path: &Path);
  }
  ```
  - **Binary write.** Lock, `enc.encode(&body)`, then a single `write_frame(1, bytes)` while still holding the lock, so file order always matches chain and seq order. `write_frame` loops over partial writes and retries `EINTR`. Any other error is fatal: `eprintln!("eyelidd: error: log write failed: {err}")` and then `process::exit(1)`. Today a `println!` panic under `panic = "abort"` has the same effect; the supervisor restarts the daemon.
  - `println!` is not used for binary output, because stdout's `LineWriter` would split frames at `0x0A` bytes into several `write(2)` calls.
  - **ANSI.** Unchanged output: `println!` and flush, built from the existing ANSI arms of `boot_line`, `shutdown_line`, `notice_line` and `reload_line`, which stay as private `ansi_*` helpers. Heartbeats print nothing in ANSI, as today.
  - **Ratchet in `heartbeat`.** Seal with `K_cur`, write the frame, then compute `e_now = store.epoch_at(now)`. If `e_now > cur`, call `enc.ratchet_to(e_now)` and `store.persist(key)`. A persist failure emits one notice (`seal key could not be saved: ...; forward security is weakened until it can`) and sealing continues in memory.
  - The free functions `emit_line`, `emit_record`, `emit_notice`, `json_string` and `push_boot_id`, and the `*_line` JSON arms, are deleted. `Heartbeat` (the scheduler) and `BootInfo` stay.
- `coordinator/mod.rs`:
  - The stream is built after `drop_privileges()`. Then `store.begin_run(now)` runs before the first frame; with sealing on, its result goes into the `Boot` frame's `seal_info`.
  - The heartbeat scheduler runs when `format == Binary`, the same condition as today's `Ndjson`.
  - The observer closure, `handle_tap_record`, `report_drops`, `reload()` and the shutdown path take `&Stream`.
- `log_tap.rs`:
  - `Tamper.ops: Vec<&'static str>` becomes `TamperOps`, and `ops_for_mask` returns `TamperOps`. The coalescer key becomes `(pid, TamperOps, name)`.
  - `describe` joins `ops.names()`, and `tamper_line` is deleted.
  - `run(..., emit: impl FnMut(u64, &Tamper))`: the coordinator passes `|ts, t| stream.tamper(ts, t)`.
  - The mark moves from one inode to the log directory (section 6.3a), and the existing pure tests (`parse_events`, `ops_for_mask`, `Coalescer`) are updated to the new types and info records.
- `log_guard.rs`: the check compares the writer's current segment fd with `dir/segment_name(segment)` instead of fd 1 with `log_path`: `check(log_path)` becomes `check(fd, path)`. `stdout_append_mismatch`, `APPEND_MODE_ERROR` and the startup check in `run` are deleted, because the keeper opens every segment with `O_APPEND` itself.
- `config.rs` (in addition to the above): `[daemon] log_path` is removed and the `[log]` section of section 6.3a is added. `--log-dir <path>` overrides `[log] dir`; `--log-dir ""` selects stdout mode.

### 6.3a Log ownership, rotation and retention
**Why a separate process.** Rotating an append-only file means setting and clearing the inode flag (`FS_IOC_SETFLAGS`), which needs `CAP_LINUX_IMMUTABLE`. The daemon parses untrusted DNS packets. Giving it that capability would let a parser exploit clear `+a` and rewrite history. This is the same reasoning as for the exe helper (ARCHITECTURE section 3, phase 3): a separate forked process with one capability and a narrow protocol.

**Directory and files**
- `/var/log/eyelid`: owner `eyelid:eyelid`, mode `0750` (what `checkpath` already creates).
- Segments `eyelidd-<index:010>.elog`: owner `eyelid:eyelid`, mode `0640`, `+a` set right after creation.
- `current.elog`: a symlink to the newest segment, replaced with `symlinkat` to a temp name plus `renameat`. That is the only rename the keeper ever does; segments themselves are never renamed, truncated, or reopened for writing.
- No compression. A compressed file can be neither tailed nor append-only, and the binary format is already compact. [INFERENCE] about half the NDJSON size; the slice B smoke run measures it.

**Config `[log]`** (replaces `[daemon] log_path`; `EYELID_APPEND_ONLY` in conf.d also goes)

| key | default | meaning |
|---|---|---|
| `dir` | `/var/log/eyelid` | segment directory; `""` = stdout mode: binary to fd 1, no rotation, no keeper |
| `segment_max_bytes` | `64 MiB` | rotate when the current segment reaches this size; range 1 MiB – 1 GiB |
| `segment_max_age` | `1d` | rotate when the current segment is older; range 1 min – 30 days |
| `retain_bytes` | `2 GiB` | total size budget for all segments; at least 2 × `segment_max_bytes` |
| `retain_age` | `0` (off) | also retire segments whose last frame is older than this |
| `retain_min_age` | `7d` | never retire a segment younger than this, even over budget (a notice is written instead) |
| `append_only` | `true` | set `+a` on segments |

**Log keeper process (`log_keeper.rs`)**
- Forked in `Coordinator::new`, while root and still single-threaded, right after the exe helper. It uses the same scaffolding:
  - `at_least_fd3`, `close_fds_except` and `redirect_stdio_to_null`.
  - `PR_SET_PDEATHSIG(SIGKILL)`, exit on socket EOF, non-dumpable.
- It drops to `--user`/`--group` and keeps only `CAP_LINUX_IMMUTABLE`. The exe helper's private `confine(uid, gid)` moves to `privileges::confine_with_caps(uid, gid, mask)`, and both helpers call it with their own masks.
- Before forking, the daemon opens the directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. The keeper does everything relative to that fd (`openat`, `unlinkat`, `symlinkat`, `renameat`), so replacing the directory path cannot redirect it.
- When the daemon is not root (dev runs), the keeper runs as the same user without the capability. Segments are then created without `+a`, and a notice says so.

**Protocol** (`SOCK_SEQPACKET` socketpair, fixed layout like the exe helper)
- Request: `Open { reason: Start | Size | Age }`.
- Response, one of:
  - `Opened { segment, prev: Option<PrevSegment>, retired: [Retired; <= 64], notices }`, plus the new segment fd via `SCM_RIGHTS`;
  - `Refused { reason }`;
  - `Failed { errno }`.

**Keeper policy.** The keeper checks the request itself and never trusts the daemon's claim:
- `Start` is accepted once per keeper lifetime.
- `Size` and `Age` are accepted only when `fstat` on the keeper's own fd for the current segment shows at least `segment_max_bytes`, or its creation is older than `segment_max_age`.

So a compromised daemon cannot make the keeper rotate faster than the policy allows; it can still fill segments quickly (section 2).

**Open sequence**
1. `list_segments`; the next index is max + 1 (1 for an empty directory).
2. On `Start`, `tail_link` of the newest existing segment gives `prev`. On `Size`/`Age`, the daemon fills `prev` from its encoder.
3. Create the segment: `O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode 0640.
4. `FS_IOC_SETFLAGS |= FS_APPEND_FL`. On failure, a notice goes back in the response and the segment is used without `+a`.
5. Swap `current.elog`.
6. Run retention. It runs after the open, so the newest data is never at risk.

**Retention**
- Oldest first, while the total exceeds `retain_bytes`, or while `retain_age` is set and the segment's last frame is older than it.
- Never the new segment or the one just closed.
- Stops at the first segment younger than `retain_min_age` and reports `over_budget`, which becomes one notice.
- Per segment: `FS_IOC_GETFLAGS`, clear `FS_APPEND_FL`, `unlinkat`. The index, bytes and `last_ts` (from `tail_link`) go back in `retired`.
- The planning is a pure function, `retention_plan(&[SegmentInfo], &Policy, now) -> Plan`, unit-tested without a filesystem.
- Files in the directory that don't match the segment name pattern are left alone. They are reported once per start (`unexpected file in log dir: <name>`).

**Daemon side (`SegmentWriter`, inside `BinarySink`)**
- `BinarySink.out: Output { Stdout, Segments(SegmentWriter) }`, where `SegmentWriter { file, segment, bytes, created: Instant, keeper: KeeperClient, failing: bool, lost: bool }`.
- **Triggers.** After each frame write, still under the lock, `bytes >= segment_max_bytes` triggers a rotation. The main tick checks `created.elapsed() >= segment_max_age`.
- **Rotation.** It runs entirely under the stream lock, so no frame can interleave:
  1. `keeper.open(reason)`, with a 5 s timeout.
  2. On success: write `SegmentEnd { next_segment }` (sealed) to the old file and close it. Switch to the new fd, then write `SegmentStart { segment, prev: encoder state }` and one `Retire` per retired segment. The chain continues without a reset.
  3. On refusal, failure or timeout: keep writing to the current segment, write one notice per failure streak, and retry at the next tick.
  4. If the keeper is lost (EOF): notice `log rotation disabled: log keeper lost`, and no further rotation in this run. Keeping the evidence wins over disk space.
- Writers block for the keeper round trip: one file creation plus a few `unlink`s, milliseconds. The 8 MiB kernel ring buffer absorbs the pause. [INFERENCE] No drops at normal event rates; the smoke run checks the drop counter.
- **Startup.** After `drop_privileges()`, `keeper.open(Start)`. The first frames are `SegmentStart` (with the previous run's tail link), `Boot`, the `Retire` frames, then the keeper's and the startup notices. `Retire` must stay in the prologue (section 4.4).
- Keeper notices (no `+a`, stray files, over budget) go into the stream as `Notice` frames.
- `log_tap` gets the keeper's pid along with its own, and skips events from both. The keeper's work is already recorded as `SegmentStart` and `Retire` frames.

**Tamper tap on the directory (control 6)**
- One mark on the directory replaces the inode mark, so present and future segments are covered without re-marking after the privilege drop:
  - `fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME | FAN_CLOEXEC | FAN_NONBLOCK)`, which needs Linux 5.9 or later.
  - Mark mask `FAN_CLOSE_WRITE | FAN_ATTRIB | FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE_SELF | FAN_MOVE_SELF | FAN_EVENT_ON_CHILD`.
  - The exact mask is checked against fanotify(7) during implementation. Older kernels disable the tap with the existing one-line reason.
- `parse_events` learns the `FAN_EVENT_INFO_TYPE_DFID_NAME` info record and extracts the entry name, bounded to 255 bytes and validated.
- `LogTamper.path` is the directory joined with the name.

### 6.4 eyelid-log
- `Cargo.toml`: remove `serde` and `serde_json`, add `eyelid-logfmt`.
- `reader.rs` is deleted. `main.rs` iterates `FrameReader` items. A PATH that is a directory expands to its segments in index order (`list_segments`), and the default PATH is `eyelid_logfmt::DEFAULT_LOG_DIR`, so `eyelid-log summary` reads the whole retained history. The marker types (`BootMarker` etc.) are replaced by `eyelid_logfmt::body::{Boot, Shutdown, Heartbeat, LogTamper}` in `summary.rs`, `coverage.rs` and `report/{builder,boot}.rs`. `HeartbeatMarker.seq` becomes `Heartbeat.beat`.
- Every `Serialize` derive and `#[serde]` attribute in `summary.rs`, `coverage.rs`, `timeline.rs` and `report/model.rs` is removed. In `main.rs`, `write_json_pretty` and `impl From<serde_json::Error>` go.
- `cli.rs`:
  - Subcommands: `filter | summary | timeline | verify | setup-keys`.
  - `filter` keeps `--color` and `--limit`. `--ndjson` and every `--json` flag are removed. The `Format` enum becomes `color: bool`.
  - `--type` builds a `KindMask` internally. `Filter.types` stays a `Vec<EventType>`, because the filter logic works on records.
  - Usage text says "eyelid log(s)" instead of "NDJSON log(s)" and shows the new default path.
- `summary`: `add_line(&Line)` is replaced by `add_body(&Body)` plus `add_anomaly(&Anomaly)`. The `unparsed`/`malformed` counters are replaced by an **Integrity** section listing per-kind anomaly counts with the first 5 locations (`path:offset`). The `Coverage gaps` section is unchanged.
- **`verify`**: `eyelid-log verify [--key-file PATH|-] [--strict] [PATH...]`.
  - The key is read from a file or from stdin, never from argv, so it does not appear in `ps` output or shell history. The format is 64 hex characters, with surrounding whitespace trimmed.
  - PATH defaults to the log directory. Files are checked in order through `HistoryVerifier` (section 4.4): segment order, links between segments, gaps not covered by `Retire`, and with the seed the `run` counter and segment rollback.
  - Output: one line per run:
    ```
    run <n> <boot ts> boot_id <short> frames <N> sealed <yes|no|key-mismatch> last_sealed_seq <s> unsealed_tail <k> anomalies <a>
    ```
    followed by each anomaly with `path:offset`, then a totals line.
  - Exit codes:
    - 0: no anomaly and no invalid or late seal.
    - 1: any anomaly, any `Invalid`/`Late` seal, or a run counter gap. Without `--key-file`, seals are reported as "not checked".
    - 2: usage error.
    - `--strict` also turns unsealed runs, and an unsealed tail longer than 2 heartbeats, into exit 1.
- **`setup-keys`**: `eyelid-log setup-keys [--path P] [--epoch 15m] [--force]`.
  - Requires euid 0. Creates the directory (0700) and the file with `O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600. An existing file is a refusal unless `--force`, which warns that logs sealed with the old seed need the old seed to verify.
  - Seed from `libc::getrandom`. Writes slot 0 (generation 1, epoch 0, run 0, `epoch_start_ns = now`) and a zero slot 1, then `fsync`s the file and the directory.
  - Prints the seed (64 hex) and the fingerprint to stdout, with instructions to store the seed off-host and restart eyelidd. The seed never touches disk.
  - `--epoch` takes the existing duration syntax (`30m`, `1h`) through `time.rs`. Allowed range: 1 min to 1 day.

### 6.5 eyelid-tui (eyelid-top)
- `Cargo.toml`: remove `serde_json`, add `eyelid-logfmt`.
- `source.rs`:
  - `LineSplitter` becomes `FrameSplitter { buf: Vec<u8>, dec: StreamDecoder }`. `feed(chunk, on: &mut dyn FnMut(Item))` loops `dec.next(&buf, false)` until `NeedMore`, then compacts. `finish` at EOF of a pipe calls `next(.., true)`.
  - `skip_to_newline` is replaced by `StreamDecoder::new_unanchored()` when `open_file` seeks to `len - replay_max`.
  - Rotation and truncation call `dec.reset()`. `MAX_LINE_BYTES` becomes `MAX_FRAME`: a buffer that grows past it is impossible, because the decoder rejects `len > MAX_PAYLOAD` at the header.
  - Following: the default path is `/var/log/eyelid/current.elog`. After a `SegmentEnd`, the source drains the old file to EOF, then opens `dir/segment_name(next_segment)`, retrying each tick until it exists. The existing dev/ino check on the path (which follows the symlink) is the fallback for a new run, which starts a new segment without a `SegmentEnd`. Truncation cannot happen to append-only segments, but the check stays for stdout-mode files.
  - `read_lines` becomes `read_items`.
- `model.rs`:
  - `ingest_line(&str)` is replaced by `ingest(Item)`:
    - `Record`: `apply`
    - `Reload`: `counters.reloads += 1`
    - `Notice`: `notice = Some(message)`
    - `LogTamper`: `notice = Some("log tamper: <ops> by pid <pid> (<comm|?>)")`
    - `Boot`/`Shutdown`/`Heartbeat`: ignored
    - `Anomaly`: `counters.skipped += 1`, renamed `counters.anomalies`; header label "anomalies".
  - `is_tagged`, `parse_notice`, `parse_log_tamper` and `is_lifecycle_line` are deleted.
  - `Proc.exe_hash: Option<[u8; 32]>`, and `views/processes.rs` prints `hex[..12]` as before.
- `main.rs`: usage text and default path.

### 6.6 Workspace, init, scripts, docs
- Root `Cargo.toml`: remove `serde` and `serde_json` from `[workspace.dependencies]`. `Cargo.lock` is regenerated.
- `init/openrc/eyelidd.initd`:
  - `--format binary` in the default `command_args`.
  - Remove `output_log` (the daemon writes segments itself; stdout goes to `/dev/null`).
  - Replace `error_log` with `error_logger="logger -t eyelidd -p daemon.err"`, so stderr goes to syslog and no file is left to rotate. The installed OpenRC 0.64.1 supports it: `/usr/libexec/rc/sh/supervise-daemon.sh` handles `error_logger`, and `supervise-daemon` has `--stderr-logger`.
  - Remove the `chattr` block and the `.ndjson`/`.err` `checkpath --file` line. The `checkpath --directory ... 0750 /var/log/eyelid` stays.
  - Add `checkpath --directory --owner root:root --mode 0700 /var/lib/eyelid`.
- `init/openrc/eyelidd.confd`: `EYELID_FORMAT="binary"`, remove `EYELID_APPEND_ONLY` (now `[log] append_only`), and update the comments ("binary log").
- `init/logrotate/` is deleted.
- `init/eyelid.toml`: document `seal_key` and the `[log]` section with its defaults.
- `scripts/install.sh`:
  - Drop installing `/etc/logrotate.d/eyelidd` and the "logrotate not installed" warning. Remove an `/etc/logrotate.d/eyelidd` left by a previous install.
  - Drop the `[daemon] log_path` insertion: the defaults need no config.
  - On a failed start, show `rc-service eyelidd status` and point to syslog, instead of tailing `eyelidd.err`.
  - Create `/var/lib/eyelid` (0700 root). When no seal key exists, print `run: eyelid-log setup-keys` without running it, because the seed must be shown to a human.
  - Optional: remove leftover `eyelidd.ndjson*` and `eyelidd.err*` only on explicit `--purge-legacy` (after `chattr -a`). The default leaves them alone.
- `scripts/uninstall.sh`: keep removing `/etc/logrotate.d/eyelidd` (old installs). `chattr -R -a /var/log/eyelid` already covers segments. `/var/lib/eyelid` is removed only with the existing purge option.
- README: log section (segments, rotation and retention config, `verify`, `setup-keys`, key handling); remove `jq`/NDJSON examples and the `logrotate/` entry in the tree.
- ARCHITECTURE:
  - Section 2: crate map and dependency graph with `eyelid-logfmt`.
  - Section 6: the schema becomes the frame and payload tables from section 3.
  - Section 9.3: two external crates.
  - Section 10: section 2 of this plan becomes the 10.3 table, and new controls 7 (chain) and 8 (forward-secure seals).
  - Section 3: the log keeper as a third process next to the exe helper.
  - Section 10.4: control 3 (append-only flag) moves from init script and logrotate to the keeper; control 1 compares against the current segment; control 6 marks the directory.
  - Section 10.5: close "should the daemon open the log itself?" as done, and the "tamper-evidence enough?" question as "tamper-evidence with off-host seed; shipping still open".

## 7. Execution
Every slice runs only its own crate's tests while in flight. The integrator runs the full checks once at the end.

| slice | owner files | depends on | acceptance |
|---|---|---|---|
| **A. format core** | `crates/eyelid-logfmt/**`, `crates/eyelid-common/**`, root `Cargo.toml` | none | `cargo test -p eyelid-logfmt -p eyelid-common` |
| **B1. daemon stream** | `eyelid-daemon/src/{config.rs, coordinator/**, seal_store.rs}`, `eyelid-daemon/Cargo.toml`, `crates/eyelid-telemetry/**` | A, B2's `KeeperClient` contract | `cargo test -p eyelid-daemon -p eyelid-telemetry` |
| **B2. log keeper** | `eyelid-daemon/src/{log_keeper.rs, log_tap.rs, log_guard.rs, privileges.rs, exe_helper.rs}` | A | `cargo test -p eyelid-daemon log_keeper log_tap log_guard privileges` |
| **C. eyelid-log** | `crates/eyelid-log/**` | A | `cargo test -p eyelid-log` |
| **D. eyelid-top** | `crates/eyelid-tui/**` | A | `cargo test -p eyelid-tui` |
| **E. init/scripts/docs** | `init/**`, `scripts/**`, `README.md`, `ARCHITECTURE.md` | A (for exact names) | `sh -n scripts/*.sh`, review |

Before A edits the exported types (`exe_hash`, `basis`), it runs `lsp` references, and the call sites go to the slice that owns them: telemetry to B1, log to C, TUI to D. A's acceptance therefore covers only its own crates; the workspace build is green after B–D.

B1 and B2 share one contract, fixed before both start:
```rust
// log_keeper.rs
pub enum OpenReason { Start, Size, Age }
pub struct Policy { pub segment_max_bytes: u64, pub segment_max_age: Duration, pub retain_bytes: u64,
                    pub retain_age: Option<Duration>, pub retain_min_age: Duration, pub append_only: bool }
pub struct Opened { pub file: File, pub segment: u64, pub prev: Option<PrevSegment>,
                    pub retired: Vec<Retire>, pub notices: Vec<String> }
pub enum KeeperError { Refused(String), Failed(io::Error), Timeout, Lost }
pub struct KeeperClient { .. }   impl KeeperClient { pub fn open(&mut self, reason: OpenReason) -> Result<Opened, KeeperError>; }
pub struct KeeperProcess { .. }  impl KeeperProcess { pub fn pid(&self) -> u32; pub fn reap(self); }
pub fn spawn(dir: OwnedFd, dir_path: &Path, policy: Policy, user: Option<&str>, group: Option<&str>)
    -> io::Result<(KeeperClient, KeeperProcess)>;
// log_guard.rs
pub fn check(fd: BorrowedFd<'_>, path: &Path) -> Option<Option<Problem>>;
// log_tap.rs
impl LogTap { pub fn open(dir: &Path) -> io::Result<LogTap>; pub fn run(&self, shutdown: &AtomicBool, skip_pids: &[u32], emit: impl FnMut(u64, &Tamper)) -> TapStats; }
```
B1's tests use a `SegmentSource` trait implemented by `KeeperClient` and by an in-memory fake, so the rotation logic is tested without forking.

### 7.1 Orchestration
Each unit is one subagent with exclusive files. Units in a phase run in parallel. A phase starts only after the previous phase's gate is green. Subagents edit only: no builds, tests, lint or formatters. The orchestrator runs the gate and `cargo fmt` once per phase over the changed files.

| phase | unit | files (exclusive) | effort | gate after the phase |
|---|---|---|---|---|
| 0 | skeleton (inline) | `crates/eyelid-logfmt/{Cargo.toml, src/lib.rs}`, empty module files | — | `cargo check -p eyelid-logfmt` |
| 1 | **A1** format types | `eyelid-common/**`, `eyelid-telemetry/src/{processor,encrypted_dns,whitelist}.rs`, `eyelid-logfmt/src/{kind,codec,body,frame}.rs` | high | `cargo test -p eyelid-logfmt -p eyelid-common -p eyelid-telemetry` |
| 1 | **A2** chain and seals | `eyelid-logfmt/src/{chain,seal}.rs` | high | (same gate) |
| 1 | **E** init, scripts, docs | `init/**`, `scripts/**`, `README.md`, `ARCHITECTURE.md` | low | `sh -n scripts/*.sh` |
| 2 | **A3** stream and history | `eyelid-logfmt/src/{encoder,decoder,reader,segment,history}.rs` | high | `cargo test -p eyelid-logfmt` |
| 2 | **B2a** daemon guards | `eyelid-daemon/src/{privileges,exe_helper,log_guard,log_tap}.rs` | medium | compiled in phase 3 (the daemon crate is red until B1) |
| 3 | **B1** daemon stream | `eyelid-daemon/src/{config.rs, coordinator/mod.rs, coordinator/stream.rs, seal_store.rs, lib.rs}`, `eyelid-daemon/Cargo.toml` | high | `cargo test --workspace`, `cargo build --release` |
| 3 | **B2b** log keeper | `eyelid-daemon/src/log_keeper.rs` | high | (same gate) |
| 3 | **C** eyelid-log | `crates/eyelid-log/**` | medium | (same gate) |
| 3 | **D** eyelid-top | `crates/eyelid-tui/**` | medium | (same gate) |
| 4 | review | `reviewer` per area: logfmt, daemon, log+tui, init/docs | high | P0/P1 findings fixed, gate re-run |
| 5 | smoke | orchestrator: section 9 steps 3–6; root steps handed to you | — | `verify` exit codes as specified |

**Effort.** The defaults are in the table: `high` for codec, crypto, concurrency and privilege code; `medium` for consumers; `low` for docs and scripts. A corrective subagent starts one level above the unit's failed attempt, capped at `high`.

**Retries.** Each unit gets at most **2 corrective rounds** per gate failure, and each review gets at most **2 fix-and-re-review cycles**. After that the unit is `[blocked]`: work stops, and you get the failing output and what was tried. A failure caused by another unit's contract (for example a B1/B2b signature mismatch) goes to the unit that deviated from section 7. It counts against that unit's retries.

**Commits.** None unless you ask. Each phase leaves its changes in the working tree for you to review.

## 8. Tests (each one catches a plausible consumer-visible bug)
**eyelid-logfmt**
- Round-trip per kind for `encode` then `decode`, at edge values:
  - every optional absent and present;
  - empty string, and a string of exactly `MAX_STR` bytes;
  - truncation of a longer string at a multi-byte char boundary;
  - IPv4 and IPv6 in each address field;
  - 0 and 600 DNS answers;
  - `exit_code = i32::MIN`;
  - all 5 `TamperOps` bits.
- Decoding every prefix of each valid payload, and each single-byte flip of it, returns `Err` or a valid body. It never panics, and `Trailing` is reported for appended bytes.
- Chain over a 50-frame run:
  - a byte flip in a payload gives exactly one `ChainBreak`, at that offset;
  - a deleted frame gives `ChainBreak` plus `SeqGap`;
  - swapped frames give breaks at both;
  - an inserted frame gives `ChainBreak` plus `SeqGap`;
  - garbage injected between frames gives `Corrupt` with the right `skipped` count, and the next frame decodes;
  - a cut mid-frame tail gives `TruncatedTail`.
- Unanchored start at every byte offset of a 3-frame buffer, including a payload that contains `E7 1D 01 00`: the first yielded frame is always a real frame boundary.
- Seals:
  - a seed verifies seals across a ratchet from epoch 0 to 5;
  - a MAC computed with `K_(e+1)` but labelled epoch e is `Invalid`;
  - a recomputed chain (unkeyed re-link after an edit) with the original MAC is `Invalid`;
  - a seal epoch 3 past the frames' epoch is `Late`;
  - a wrong seed (fingerprint mismatch) is `Unchecked`, never `Invalid`.
- Seal state: a slot round-trip; one corrupted slot picks the other; both corrupt is an error; a higher generation wins; an all-zero slot is ignored.
- Segments and history:
  - `segment_name` and `parse_segment_name` round-trip; `eyelidd-12.elog`, `current.elog` and `x.elog` are ignored by `list_segments`.
  - `tail_link` on a clean file, on a file cut mid-frame (`truncated`), and on a file whose last 1 MiB holds no frame start.
  - Three segments with correct links verify. Deleting the middle one gives `MissingSegment`, unless a later `Retire` names it. A rewritten `SegmentStart.prev_link` gives `HistoryBreak`. With the seed, a run whose `prev_segment` is at or above its own segment gives `SegmentRollback`.
- `SealKey::ratchet_to` never moves backwards, and the dropped key memory is overwritten (checked through a `#[cfg(test)]` accessor on a moved-from buffer).

**eyelid-daemon**
- `Stream::Binary` with 4 threads × 5k frames into a pipe: frames decode with contiguous seq and no anomalies.
- A heartbeat crossing an epoch boundary seals with the old epoch, then the next one uses the new epoch. The persisted state reloads to the new epoch, and the old slot is all zeros.
- `SealStore::open` rejects mode 0640 and a symlink.
- Rotation through the fake `SegmentSource`: 4 writer threads across 3 forced rotations give segments whose history verifies with no anomaly. Each rotated segment ends with a sealed `SegmentEnd`, and each new one starts with `SegmentStart` carrying the previous segment's last link and seq.
- Keeper failure paths through the fake: a refusal keeps writing to the current segment and emits one notice per streak; `Lost` stops rotation.
- `retention_plan`:
  - over `retain_bytes`, it retires the oldest first and never the newest two;
  - `retain_age` retires by last frame time;
  - `retain_min_age` stops it and reports over-budget;
  - an empty or single-segment directory retires nothing.
- Keeper policy: `Size` below the threshold is refused; a second `Start` is refused.
- Keeper process (unprivileged, temp dir): a real `spawn`, `Start`, then `Size` after writing past a 1 MiB limit. The second open returns the next index, `current.elog` points at it, and retention deletes what the plan says. `+a` is skipped with a notice without root.
- `parse_events` with a `DFID_NAME` info record: the name is extracted; a truncated or oversized record stops parsing without a panic.

**eyelid-log**
- `verify` exit codes for:
  - a clean sealed log;
  - an edited frame (exit 1);
  - an unsealed run with and without `--strict`;
  - a missing middle run (run gap);
  - a key file with the wrong seed;
  - a key on argv (usage error, because the flag does not exist).
- `summary` Integrity section counts.
- Coverage still finds heartbeat gaps through `beat`.

**eyelid-tui**
- `FrameSplitter` fed the same frame bytes in 1-byte, 7-byte and whole-buffer chunks yields identical items.
- A tail-seek into the middle of a frame recovers at the next boundary.
- Following `current.elog` in a temp directory across a `SegmentEnd`: items from both segments arrive in order, none twice.

## 9. Final verification (once, after all slices)
1. `cargo test --workspace`, then `cargo build --release`.
2. `cargo tree -e normal | grep -E 'serde'` returns nothing.
3. Unprivileged smoke run:
   - `target/release/eyelidd --format binary --log-dir /tmp/elog ...` (other flags per `config.rs`) with `heartbeat_secs = 10`, `segment_max_age = 1m` and `retain_bytes` small enough to force one retirement, for about 4 minutes, then SIGTERM, then start and stop it once more;
   - `eyelid-log verify /tmp/elog` exits 0: several segments, two runs, linked history, retirements covered by `Retire`, runs reported as unsealed;
   - `rm` of a middle segment makes `verify` exit 1 with `MissingSegment`;
   - `eyelid-log summary /tmp/elog`;
   - `eyelid-top /tmp/elog/current.elog` in a PTY across a rotation.
4. Sealed smoke run with a temp key path and `--seal-key` (`setup-keys --path /tmp/k` needs root):
   - the root steps are listed for you to run;
   - afterwards, `verify --key-file seed.hex` exits 0 and reports sealed;
   - a one-byte edit with `printf | dd conv=notrunc` makes it exit 1 at the right offset.
5. The OpenRC and logrotate path stays manual, as ARCHITECTURE section 10 already states. The commands are listed in the final report.
6. Mandatory `reviewer` pass over all changed files. P0/P1 findings are fixed, and then steps 1–2 are re-run.

## 10. Risks and notes
- **Lock contention**: one mutex now serializes four writer threads. Today the stdout lock already does this, with one syscall per frame as before. Encoding happens inside the lock (about 1 µs) because seq and chain must follow write order.
- **Torn final frame after a crash**: it shows as `TruncatedTail`. The next run's `Boot` re-anchors. `verify` treats a truncated tail followed by a `Boot` as an unclean shutdown (a warning, exit 0 unless `--strict`), because a crash produces exactly that.
- **The seed is the root of trust**: losing it means old seals cannot be verified (the chain still can). Running `setup-keys --force` starts a new fingerprint; `verify` reports runs from the old and new seeds separately.
- **Clock jumps**: epoch math uses wall time, as journald does, but epochs never decrease. A large forward jump ratchets far ahead, permanently and irreversibly. That is safe, but heartbeats sealed in that future epoch then show as `Late` against their own timestamps; `verify` reports them, and they need a human look.
- **Unprivileged daemon runs** (dev and tests) are always unsealed and without `+a`. That is expected.
- **Keeper lost**: the daemon keeps writing one ever-growing segment until restart. That is deliberate (evidence over disk) and announced by a notice. The supervisor's respawn of the daemon brings a new keeper.
- **Over budget with `retain_min_age`**: if a week of logs exceeds `retain_bytes`, the disk fills instead of history being deleted. When writes then fail, the daemon exits as described above. That is a deliberate default (open question 1).
- **Many small segments**: every daemon start opens a new segment. `respawn_max=5` bounds a crash loop, and retention counts bytes, not files.
- **Kernel requirements**: the directory tamper tap needs Linux 5.9 (`FAN_REPORT_DFID_NAME`). The BPF links already prefer 5.15, so no supported target is lost; older kernels run without the tap, as today when it cannot be set up.

## 11. Open questions
1. `retain_min_age = 7d` favours keeping evidence over free disk space. Set it to `0` if a full disk is worse for you than lost history.
2. Defaults: `segment_max_bytes = 64 MiB`, `segment_max_age = 1d`, `retain_bytes = 2 GiB`. The current log grows about 400 MB in a few weeks as NDJSON, so 2 GiB of binary is [INFERENCE] months of history.
