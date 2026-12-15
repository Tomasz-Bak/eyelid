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
| Log file | `/var/log/eyelid/eyelidd.elog` |
| Seal epoch | 15 min (default of `setup-keys --epoch`) |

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
| Compromised daemon user | Out of scope | Out of scope. |

## 3. On-disk format, version 1
All integers are little-endian. A file is a concatenation of frames. A run is the frames from one `Boot` (seq 0) to its `Shutdown`, or up to the next `Boot`. There is no file header, because the daemon cannot know its offset in a file that several runs share.

### 3.1 Frame
```
off      size  field
0        2     magic    0xE7 0x1D
2        1     version  0x01
3        1     kind     FrameKind (exactly one per frame)
4        4     len      payload length; 0 < len <= MAX_PAYLOAD (65536)
8        8     ts       epoch ns = the body's timestamp_ns (not monotonic: snapshot execs, BPF backlog)
16       8     seq      0 for Boot, +1 per frame within the run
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
- `seal_info` = `run u64, epoch_len_s u32, epoch_start_ns u64, fingerprint [u8;16]`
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
- ops mask: bit 0 = close_write, bit 1 = attrib, bit 2 = move_self, bit 3 = delete_self, bit 4 = overflow. It must be non-zero, and no other bits may be set.
- flags: bit 0 = comm

**seal_trailer** (only on Heartbeat and Shutdown): `sealed u8 (0|1), [epoch u64, mac [u8;32]]`. It is always the last field of the payload.

## 4. Integrity
All BLAKE3 domain separation uses `derive_key` contexts with the prefix `"eyelid-logfmt v1 "`.

### 4.1 Chain (always on)
```
s_(-1) = [0; 16]                                   (reset at every Boot)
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
- **Unanchored** (stream start after a seek, or after a resync): a candidate frame is accepted only when its payload decodes and the bytes after it are either the start of another valid header or end of input (EOF, or need-more in follow mode). Its link is adopted without comparison. A `Boot` always re-anchors, with `s = [0;16]` then checked.
- **Seq** within a run: after the first frame, `seq != prev + 1` emits `Anomaly::SeqGap { expected, got }`. A `Boot` with `seq != 0`, or seq 0 on a non-Boot frame, emits `Anomaly::BadSeq`.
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
- The MAC covers the previous chain state, the whole header, and the payload up to but excluding the MAC itself; the epoch field is inside that range. So a seal authenticates every frame of the run before it.
- Comparison goes through `blake3::Hash` `PartialEq`, which is constant-time.
- A verifier derives `K_e` from the seed iteratively and caches it per run. Epochs within a run never decrease. A full year at 15 minutes is about 35k derivations.
- **Sealed late**: `seal.epoch > epoch(ts of the oldest frame since the previous seal) + 1` is reported as `SealLate`. That is the signature of frames forged after compromise and backdated. The `+1` absorbs the heartbeat that crosses an epoch boundary.

### 4.3 Seal state file `/var/lib/eyelid/seal.key`
- Owner `root:root`, mode `0600`, directory `0700 root`. The file is 256 bytes: two 128-byte slots.
- Slot layout:

  ```
  magic "EYSK" | version u8 = 1 | pad [u8;3] | generation u64 | epoch_len_s u32 | pad u32 |
  epoch_start_ns u64 | epoch u64 | run u64 | key [u8;32] | fingerprint [u8;16] |
  check [u8;16] = derive_key("eyelid-logfmt v1 seal state", slot[0..96])[..16] | zero pad to 128
  ```
- The active slot is the valid one with the higher generation. An all-zero slot is invalid.
- **Persist** sequence:
  1. `pwrite` the new state into the inactive slot.
  2. `fdatasync`.
  3. `pwrite` zeros over the old slot.
  4. `fdatasync`.

  A crash at any point leaves exactly one valid slot. The old key is overwritten instead of left behind by a rename. [INFERENCE] On journaling filesystems and SSDs the old blocks may survive physically; journald FSS has the same limitation.
- The daemon opens the file `O_RDWR | O_CLOEXEC | O_NOFOLLOW` in `Coordinator::new` while it is still root, and `fstat` must show uid 0 and `mode & 0o077 == 0`. The descriptor survives the privilege drop the same way the BPF and fanotify descriptors do. The `eyelid` user can never open it by path.

## 5. Crate `crates/eyelid-logfmt`
`Cargo.toml` copies the workspace package fields. Dependencies: `eyelid-common = { path = "../eyelid-common" }` and `blake3 = { workspace = true }`.

```
src/lib.rs        pub mod kind; codec; body; frame; chain; seal; encoder; decoder; reader;
                  pub const DEFAULT_LOG_PATH = "/var/log/eyelid/eyelidd.elog";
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
```

### 5.1 Body and markers
These move out of `eyelid-log/src/reader.rs`.
```rust
pub enum Body {
    Record(TelemetryRecord),
    Boot(Boot), Shutdown(Shutdown), Heartbeat(Heartbeat),
    Notice(Notice), Reload(Reload), LogTamper(LogTamper),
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
pub struct TamperOps(u8);   // CLOSE_WRITE, ATTRIB, MOVE_SELF, DELETE_SELF, OVERFLOW; names() iterator
```
- `boot_id` stays a hyphenated lowercase `String` in the structs, so `eyelid-log` report and summary code is unchanged. The codec converts to and from 16 bytes.
- The seal trailer is not part of `Body`. It is a frame-level property (`Frame::seal`), so the encoder input carries no seal field.

### 5.2 Encoder (pure, no I/O)
```rust
pub struct FrameEncoder { seq: u64, state: ChainState, key: Option<SealKey>, buf: Vec<u8>, started: bool }
impl FrameEncoder {
    pub fn new(key: Option<SealKey>) -> Self;
    /// Bytes of exactly one frame, valid until the next call. A Boot resets seq and chain;
    /// Heartbeat/Shutdown get a seal trailer (sealed with the current key epoch when a key is set).
    pub fn encode(&mut self, body: &Body) -> &[u8];
    pub fn key_epoch(&self) -> Option<u64>;
    pub fn ratchet_to(&mut self, epoch: u64) -> Option<&SealKey>;  // no-op if epoch <= current
}
```
`buf` is reused, so there is no per-frame allocation after warm-up. Encoding a non-Boot body before a Boot is a programming error (`debug_assert`).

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
  - `Tamper.ops: Vec<&'static str>` becomes `TamperOps`, and `ops_for_mask` returns `TamperOps`. The coalescer key becomes `(pid, TamperOps)`.
  - `describe` joins `ops.names()`, and `tamper_line` is deleted.
  - `run(..., emit: impl FnMut(u64, &Tamper))`: the coordinator passes `|ts, t| stream.tamper(ts, t, &path)`.
  - The existing pure tests (`parse_events`, `ops_for_mask`, `Coalescer`) are updated to the new types.
- `log_guard.rs`: unchanged.

### 6.4 eyelid-log
- `Cargo.toml`: remove `serde` and `serde_json`, add `eyelid-logfmt`.
- `reader.rs` is deleted. `main.rs` iterates `FrameReader` items, and `DEFAULT_LOG_PATH` comes from `eyelid_logfmt`. The marker types (`BootMarker` etc.) are replaced by `eyelid_logfmt::body::{Boot, Shutdown, Heartbeat, LogTamper}` in `summary.rs`, `coverage.rs` and `report/{builder,boot}.rs`. `HeartbeatMarker.seq` becomes `Heartbeat.beat`.
- Every `Serialize` derive and `#[serde]` attribute in `summary.rs`, `coverage.rs`, `timeline.rs` and `report/model.rs` is removed. In `main.rs`, `write_json_pretty` and `impl From<serde_json::Error>` go.
- `cli.rs`:
  - Subcommands: `filter | summary | timeline | verify | setup-keys`.
  - `filter` keeps `--color` and `--limit`. `--ndjson` and every `--json` flag are removed. The `Format` enum becomes `color: bool`.
  - `--type` builds a `KindMask` internally. `Filter.types` stays a `Vec<EventType>`, because the filter logic works on records.
  - Usage text says "eyelid log(s)" instead of "NDJSON log(s)" and shows the new default path.
- `summary`: `add_line(&Line)` is replaced by `add_body(&Body)` plus `add_anomaly(&Anomaly)`. The `unparsed`/`malformed` counters are replaced by an **Integrity** section listing per-kind anomaly counts with the first 5 locations (`path:offset`). The `Coverage gaps` section is unchanged.
- **`verify`**: `eyelid-log verify [--key-file PATH|-] [--strict] [PATH...]`.
  - The key is read from a file or from stdin, never from argv, so it does not appear in `ps` output or shell history. The format is 64 hex characters, with surrounding whitespace trimmed.
  - Files are read in the order given (oldest first). `run` counter continuity is checked across them.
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
  - `--format binary` in the default `command_args`, and `output_log="/var/log/eyelid/eyelidd.elog"`.
  - `checkpath` and the two `chattr` calls use the `.elog` path.
  - Add `checkpath --directory --owner root:root --mode 0700 /var/lib/eyelid`.
- `init/openrc/eyelidd.confd`: `EYELID_FORMAT="binary"` and updated comments ("binary log").
- `init/logrotate/eyelidd`: `.elog` paths, and the comment no longer says NDJSON.
- `init/eyelid.toml`: document `seal_key`.
- `scripts/install.sh`:
  - The `log_path` insertion uses `.elog`, and the final echo updates.
  - It creates `/var/lib/eyelid` (0700 root) and, when no seal key exists, prints `run: eyelid-log setup-keys` without running it, because the seed must be shown to a human.
  - Optional: remove a leftover `eyelidd.ndjson` only on explicit `--purge-ndjson`. The default leaves the file alone.
- `scripts/uninstall.sh`: `.elog` paths. `/var/lib/eyelid` is removed only with the existing purge option.
- README: log section (binary format, `verify`, `setup-keys`, key handling); remove `jq`/NDJSON examples.
- ARCHITECTURE:
  - Section 2: crate map and dependency graph with `eyelid-logfmt`.
  - Section 6: the schema becomes the frame and payload tables from section 3.
  - Section 9.3: two external crates.
  - Section 10: section 2 of this plan becomes the 10.3 table, and new controls 7 (chain) and 8 (forward-secure seals).
  - Section 10.5: close the "tamper-evidence enough?" question as "tamper-evidence with off-host seed; shipping still open".

## 7. Execution
Every slice runs only its own crate's tests while in flight. The integrator runs the full checks once at the end.

| slice | owner files | depends on | acceptance |
|---|---|---|---|
| **A. format core** | `crates/eyelid-logfmt/**`, `crates/eyelid-common/**`, root `Cargo.toml` | none | `cargo test -p eyelid-logfmt -p eyelid-common` |
| **B. daemon** | `crates/eyelid-daemon/**`, `crates/eyelid-telemetry/**` | A | `cargo test -p eyelid-daemon -p eyelid-telemetry` |
| **C. eyelid-log** | `crates/eyelid-log/**` | A | `cargo test -p eyelid-log` |
| **D. eyelid-top** | `crates/eyelid-tui/**` | A | `cargo test -p eyelid-tui` |
| **E. init/scripts/docs** | `init/**`, `scripts/**`, `README.md`, `ARCHITECTURE.md` | A (for exact names) | `sh -n scripts/*.sh`, review |

Before A edits the exported types (`exe_hash`, `basis`), it runs `lsp` references, and the call sites go to the slice that owns them: telemetry to B, log to C, TUI to D. A's acceptance therefore covers only its own crates; the workspace build is green after B–D.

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
- `SealKey::ratchet_to` never moves backwards, and the dropped key memory is overwritten (checked through a `#[cfg(test)]` accessor on a moved-from buffer).

**eyelid-daemon**
- `Stream::Binary` with 4 threads × 5k frames into a pipe: frames decode with contiguous seq and no anomalies.
- A heartbeat crossing an epoch boundary seals with the old epoch, then the next one uses the new epoch. The persisted state reloads to the new epoch, and the old slot is all zeros.
- `SealStore::open` rejects mode 0640 and a symlink.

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

## 9. Final verification (once, after all slices)
1. `cargo test --workspace`, then `cargo build --release`.
2. `cargo tree -e normal | grep -E 'serde'` returns nothing.
3. Unprivileged smoke run:
   - `target/release/eyelidd --format binary --no-bpf ... > /tmp/t.elog` (flags per `config.rs`) for about 2 minutes with `heartbeat_secs = 10`, then SIGTERM;
   - `eyelid-log verify /tmp/t.elog` exits 0 and reports the run as unsealed;
   - `eyelid-log summary /tmp/t.elog`;
   - `eyelid-top /tmp/t.elog` in a PTY.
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
- **Unprivileged daemon runs** (dev and tests) are always unsealed. That is expected.
