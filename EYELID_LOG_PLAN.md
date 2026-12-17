<!-- guided-workflow -->
# eyelid-log: NDJSON log parser (library + CLI)

## Context
The user wants a Rust parser for the eyelidd NDJSON log (`/var/log/eyelid/eyelidd.ndjson`, ~412 MB, 2.24M lines) that can later be folded into a bigger suite. It should do three things: **filter/query** records, print a **summary report**, and build a **per-process correlation timeline** (exec → sockets → DNS → exit). It ships as a new workspace crate `crates/eyelid-log`: a library (all logic, reusable) plus a thin `eyelid-log` binary. Rotated `.gz` files are out of scope; users pipe through `zcat … | eyelid-log … -`. Follow mode is out of scope.

Log facts (all checked against the live file):
- Each line is `{"event_type":"<t>","data":{…}}`, which is exactly the serde shape of `eyelid_common::TelemetryRecord` (`crates/eyelid-common/src/events.rs:286-294`, `#[serde(tag="event_type", content="data", rename_all="snake_case")]`). Types: `process_exec`, `process_exit`, `socket_state`, `dns_query`, `encrypted_dns`.
- The daemon also writes non-record lines: `{"event_type":"notice","level":"warning","message":"…"}` (`crates/eyelid-daemon/src/coordinator.rs:415-426`) and `{"event_type":"reload",…}` lines (counted by `eyelid-top`, `crates/eyelid-tui/src/model.rs:152-170`).
- Legacy records: 23,254 `dns_query` lines have `"action":"allowed"` and 3 have `"action":"blocked_nx_domain"`. The current `DnsAction` enum (`observed|listed|malformed`) rejects both. The user chose a one-time `sed` migration of the dev log (Step 0); the parser itself adds no legacy aliases.
- `timestamp_ns` is epoch nanoseconds UTC (last line 1795107715… = 2026-11-19 17:01:55 UTC). Optional fields can be missing: `exe_hash`, `exe_path`, `duration_ms`, `client_pid`, `client_comm`, `server_addr`, `rcode`, `answers`, `remote_domain`. `socket_state.pid` is often `0` (unattributed).
- Repo conventions to copy: no clap; hand-rolled arg parsing like `parse_args` in `crates/eyelid-tui/src/main.rs:34`. Dependencies come from `[workspace.dependencies]` (`serde`, `serde_json`). `libc::isatty` is used directly. Tests are `#[cfg(test)] mod tests` inside each module. The workspace `members = ["crates/*"]` picks up the new crate automatically.

## Approach

Execution model: the executor runs Step 0 (it needs the user), then delegates Slices A–D via `task` with `agent: "worker"`. A runs first. B and C run in parallel after A. D runs after B and C. Each worker gets this plan file's relevant slice text verbatim plus the "Shared API contract" section. **If any worker yields `AMBIGUITY: …`, or any assumption here conflicts with the code during execution, the executor must pause and call `ask` before continuing.** Workers must not run the formatter, lint or the full suite mid-flight. Each worker runs only `cargo test -p eyelid-log` for its own modules.

### Step 0 — migrate legacy actions in the dev log (user-run, root)
`sed -i` swaps in a new inode, but eyelidd keeps its fd on the old one, so the daemon must be stopped first. The executor must not run this itself (it needs root and touches a system file). Show the user this exact block and wait for confirmation before Slice A's verification against the real log (Slices A–C can be implemented meanwhile):
```
sudo rc-service eyelidd stop
sudo sed -i -e 's/"action":"allowed"/"action":"observed"/g' \
            -e 's/"action":"blocked_nx_domain"/"action":"listed"/g' /var/log/eyelid/eyelidd.ndjson
sudo chown eyelid:eyelid /var/log/eyelid/eyelidd.ndjson && sudo chmod 640 /var/log/eyelid/eyelidd.ndjson
sudo rc-service eyelidd start
grep -c '"action":"allowed"\|"action":"blocked_nx_domain"' /var/log/eyelid/eyelidd.ndjson   # expect 0
```
If the user declines, nothing changes in code: those lines show up as "unparsed" in every subcommand.

### Shared API contract (crate `eyelid_log`)
`crates/eyelid-log/Cargo.toml`: package `eyelid-log`, all `*.workspace = true` package fields copied from `crates/eyelid-tui/Cargo.toml`, `description = "Parser, filter, summary and process timeline for eyelidd NDJSON logs"`. Dependencies: `eyelid-common = { path = "../eyelid-common" }`, `serde = { workspace = true }`, `serde_json = { workspace = true }`, `libc = "0.2"`. Add `[[bin]] name = "eyelid-log", path = "src/main.rs"`. No other dependencies.

`src/lib.rs`: `pub mod reader; pub mod time; pub mod filter; pub mod summary; pub mod timeline;`

```rust
// reader.rs
pub const DEFAULT_LOG_PATH: &str = "/var/log/eyelid/eyelidd.ndjson";
#[derive(Debug, Clone, PartialEq)]
pub enum Line {
    Record(eyelid_common::TelemetryRecord),
    Notice { level: Option<String>, message: String },
    Reload,
    Unparsed { error: String },
}
pub fn parse_line(line: &str) -> Option<Line>;                 // None for blank/whitespace-only
pub fn open_input(path: &str) -> std::io::Result<Box<dyn std::io::BufRead>>; // "-" = stdin
pub struct LogReader<R: std::io::BufRead> { /* inner, buf: Vec<u8>, line_no: u64 */ }
impl<R: BufRead> LogReader<R> { pub fn new(inner: R) -> Self; }
impl<R: BufRead> Iterator for LogReader<R> { type Item = std::io::Result<(u64, Line)>; } // 1-based line numbers; blank lines skipped but counted

// time.rs
pub fn parse_time(s: &str, now_ns: u64) -> Result<u64, String>;
pub fn format_utc(ns: u64) -> String;                          // "YYYY-MM-DDTHH:MM:SS.mmmZ"

// filter.rs
#[derive(Debug, Clone, Default)]
pub struct ProcInfo { pub comm: String, pub exe_hash: Option<String>, pub filename: String }
#[derive(Debug, Default)]
pub struct ProcIndex { /* HashMap<u32, ProcInfo> */ }
impl ProcIndex { pub fn observe(&mut self, rec: &TelemetryRecord); pub fn get(&self, pid: u32) -> Option<&ProcInfo>; }
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub types: Vec<eyelid_common::EventType>,   // empty = all
    pub pid: Option<u32>, pub comm: Option<String>, pub domain: Option<String>,
    pub exe_hash: Option<String>, pub since_ns: Option<u64>, pub until_ns: Option<u64>,
}
impl Filter { pub fn matches(&self, rec: &TelemetryRecord, procs: &ProcIndex) -> bool; }
pub fn record_pid(rec: &TelemetryRecord) -> Option<u32>;      // pid / client_pid; None for 0 or absent
```
Call order for every consumer: for each `Line::Record(rec)`, call `procs.observe(&rec)` **before** `filter.matches(&rec, &procs)`, on every record, filtered or not.

### Slice A — crate scaffold, reader, time, filter (worker; first)
Files: `crates/eyelid-log/Cargo.toml`, `src/lib.rs`, `src/reader.rs`, `src/time.rs`, `src/filter.rs`, and a stub `src/main.rs` containing `fn main() {}` so the bin target builds.
- `parse_line`: trim trailing `\r`/whitespace and return `None` if the result is empty. Try `serde_json::from_str::<TelemetryRecord>`; on success return `Record`. On failure, parse as `serde_json::Value`. If `event_type == "notice"` and `message` is a string → `Notice { level: value["level"].as_str().map(Into::into), message }`. If `event_type == "reload"` → `Reload`. Otherwise → `Unparsed { error: <first serde error's Display> }`, and if the line is not JSON at all, the `Value` parse error's Display. Notice parsing is new code: the TUI's `parse_notice` is private to the TUI binary crate, so it can't be reused, and moving it is out of scope.
- `LogReader`: `read_until(b'\n', &mut buf)` into a reused `Vec<u8>`. Non-UTF-8 → `Unparsed { error: "invalid UTF-8".into() }`. EOF without a trailing newline still yields the last line. I/O errors are yielded as `Err` and end iteration.
- `open_input`: `"-"` → `Box::new(io::stdin().lock())`, else `BufReader::with_capacity(1 << 20, File::open(path)?)`.
- `parse_time` accepts, in this order:
  1. Relative `<u64><unit>` with unit `s|m|h|d` → `now_ns - n*unit` (saturating).
  2. Epoch seconds `^\d+(\.\d{1,9})?$` → nanoseconds.
  3. `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM`, `YYYY-MM-DDTHH:MM:SS`, each with an optional trailing `Z`, all UTC. A space instead of `T` is also accepted.

  Use Howard Hinnant's days-from-civil algorithm (new code; nothing equivalent exists in the workspace, since `eyelid_common::format_time` only prints HH:MM:SS.mmm). Validate month 1–12, day 1–31, hour <24, min/sec <60. Error string: `invalid time '<s>' (use epoch seconds, 30m/2h/1d, or YYYY-MM-DD[THH:MM[:SS]])`.
- `format_utc`: civil-from-days, millisecond precision.
- `ProcIndex::observe`: on `ProcessExec`, insert or overwrite `pid → ProcInfo{comm, exe_hash, filename: exe_path.unwrap_or(filename)}`. Never remove on exit, because late DNS records arrive after the exit and pid reuse overwrites the entry.
- `Filter::matches` (all set criteria must hold):
  - `types`: `rec.event_type()` is in the list.
  - `since_ns <= ts <= until_ns`.
  - `pid`: `record_pid(rec) == Some(pid)`. For `ProcessExec`, a match on `ppid` also counts.
  - `comm`: exact comparison against the record's own comm (`ProcessEvent.comm`, `DnsEvent.client_comm`, `EncryptedDnsEvent.comm`) if present, else `procs.get(pid).comm`.
  - `exe_hash`: case-insensitive prefix of `ProcessEvent.exe_hash`, else `procs.get(pid).exe_hash`.
  - `domain`: case-insensitive label-boundary suffix match (`example.com` matches `example.com` and `a.example.com`, not `badexample.com`; a trailing `.` on either side is ignored) against `DnsEvent.domain`, `SocketEvent.remote_domain` or `EncryptedDnsEvent.remote_domain`. Records without a domain do not match.
- Unit tests:
  - `parse_line` on a current `dns_query` → Record.
  - The legacy `"action":"allowed"` line from the real log → `Unparsed`, error mentions `allowed`.
  - Notice line → `Notice`; `{"event_type":"notice","message":7}` → Unparsed.
  - Reload line → `Reload`; `"   "` → None.
  - `parse_time("2026-11-19T00:00:00Z") == 1795046400_000_000_000`; `"2026-11-19 12:34:56"` → `1795091696e9`; `"2000-02-29"` → `951782400e9`; `"1795107715.5"` → `1795107715_500_000_000`; `"30m"` with now=`3600e9` → `1800e9`; `"2026-13-01"` → Err.
  - `format_utc(1795107715_248_111_855) == "2026-11-19T17:01:55.248Z"`.
  - Filter domain boundary cases, and comm join via ProcIndex for a `ProcessExit`.
- Acceptance: `cargo test -p eyelid-log` passes.

### Slice B — summary (worker; after A, parallel with C)
File: `src/summary.rs`.
```rust
pub struct SummaryBuilder { /* top_n: usize, … */ }
impl SummaryBuilder {
    pub fn new(top_n: usize) -> Self;
    pub fn add_line(&mut self, line: &Line);                  // counts notices/reloads/unparsed; records go to add_record
    pub fn add_unparsed_location(&mut self, source: &str, line_no: u64, error: &str); // keeps first 5
    pub fn add_record(&mut self, rec: &TelemetryRecord, procs: &ProcIndex); // caller has already filtered
    pub fn finish(self) -> Summary;
}
#[derive(Debug, serde::Serialize)] pub struct Summary { … }
impl std::fmt::Display for Summary { … }                      // text report
#[derive(Debug, serde::Serialize)] pub struct Count { pub key: String, pub count: u64 }
```
`Summary` fields (serde names = field names):
- `first_ns: Option<u64>`, `last_ns: Option<u64>`, `records: u64`, `by_type: Vec<Count>` (keys = `EventType::as_str`, all 5 types always present, fixed enum order), `notices: Vec<String>` (all notice messages; they are rare), `reloads: u64`, `unparsed: u64`, `unparsed_examples: Vec<UnparsedExample { source: String, line: u64, error: String }>`.
- `top_exec_paths` (key = `exe_path` or else `filename`), `top_exec_comms`, `exit_codes` (every non-zero exit code as key `"<code>"`, sorted by count desc; not truncated to top_n), `top_failing_comms` (comm from ProcIndex for non-zero exits, `"?"` if unknown).
- DNS: `top_domains`, `top_dns_clients` (`client_comm` or else ProcIndex comm or else `"?"`), `rcodes` (key `DnsEvent::rcode_name()`), `listed_domains` (all, desc), `dns_malformed`, `dns_unsolicited`, `dns_truncated: u64`, `dns_latency_us: Option<Latency { p50, p95, max, samples }>` (only records with `rcode.is_some() && !unsolicited`; nearest-rank percentiles over a sorted Vec).
- Socket: `top_remote_endpoints` (only transitions with `new_state == proto::TCP_ESTABLISHED`; key `"<daddr>:<dport>"`, plus ` (<remote_domain>)` when present), `top_connecting_comms` (same transitions; ProcIndex comm, `"?"` for pid 0/unknown), `unattributed_sockets` (count of socket records with pid 0).
- Encrypted DNS: `encrypted_dns: Vec<Count>` keyed `"<kind> <comm|?> -> <daddr>:<dport> [<basis>]"`.

Every `top_*` list is sorted by count desc, then key asc, and truncated to `top_n`. Text `Display`: a `Span: <format_utc(first)> .. <format_utc(last)>` header, then one titled section per group with `  <count:>10>  <key>` rows. Empty sections print `  (none)`.
- Unit tests: feed a handcrafted set of records, then assert the counts, top ordering and tie-break, the exit-code join via ProcIndex, and latency percentiles excluding unanswered queries.
- Acceptance: `cargo test -p eyelid-log summary` passes.

### Slice C — process timeline (worker; after A, parallel with B)
File: `src/timeline.rs`.
```rust
#[derive(Debug, Clone, Default)]
pub struct Selector { pub pid: Option<u32>, pub comm: Option<String>, pub exe: Option<String>, pub exe_hash: Option<String> }
impl Selector { pub fn is_empty(&self) -> bool; }
#[derive(Debug, serde::Serialize)]
pub struct ProcessInstance {
    pub pid: u32, pub ppid: Option<u32>, pub comm: Option<String>, pub exe: Option<String>,
    pub start_ns: Option<u64>, pub end_ns: Option<u64>, pub exit_code: Option<i32>, pub duration_ms: Option<u64>,
    pub events: Vec<TelemetryRecord>,                         // sorted by timestamp_ns at finish
}
pub struct TimelineBuilder { /* selector, event_filter: Filter, open: HashMap<u32, Open>, matched: Vec<ProcessInstance>, matched_by_pid: HashMap<u32, Vec<usize>> */ }
impl TimelineBuilder {
    pub fn new(selector: Selector, event_filter: Filter) -> Self;
    pub fn add(&mut self, rec: &TelemetryRecord);
    pub fn finish(self) -> Vec<ProcessInstance>;              // sorted by (start_ns.unwrap_or(0), pid)
}
pub fn render_text(instances: &[ProcessInstance], out: &mut dyn std::io::Write) -> std::io::Result<()>;
```
Memory stays bounded: only matching instances keep events. `open: HashMap<u32, Open { matched: Option<usize> }>` holds one small entry per live pid.

Rules:
- **Exec** for pid P: if P is open and matched, push the exec into that instance's `events`, update `comm`/`exe` (the exec chain stays in the same process; a pid does not change across exec), and re-evaluate nothing. If P is open and unmatched, re-evaluate the selector against this exec; on a match, create a new instance starting at this exec. Otherwise (P not open) evaluate the selector and open P as `matched: Some(idx)` or `None`.
  - Selector match on exec, all set fields must hold: `pid == P`; `comm` exact; `exe` substring of `exe_path.unwrap_or(filename)`; `exe_hash` case-insensitive prefix.
- **Exit** for P: attach to the open matched instance (set `end_ns`, `exit_code`, `duration_ms`, push event), then remove P from `open`.
- **Other records** (`socket_state` pid, `dns_query` client_pid, `encrypted_dns` pid; pid 0/None → dropped). Attach to the matched instance for that pid with the greatest `start_ns.unwrap_or(0) <= ts` and `ts <= end_ns.unwrap_or(u64::MAX)`; this catches DNS records logged after the process exited. If none matches and P is open-unmatched → drop.
- **Implicit instances**: a record (any type) for pid P that has no open entry and no matched instance covers it, with a selector that is pid-only or pid+comm where the record's own comm agrees. Create an instance with `start_ns: None` and push the record. This covers processes started before the daemon. An `exit` on an implicit instance closes it as above.
- `event_filter` (types/domain/since/until; pid/comm/exe_hash unset) decides only whether a record is pushed into `events`. Exec/exit still update instance state even when filtered out.
- `render_text`: per instance, a header line `== pid <pid> ppid <ppid|?> <comm|?> <exe|?>  <format_utc(start)|?> .. <format_utc(end)|running>  exit <code|?>  <duration_ms|?>ms`, then `  <rec.format_plain()>` per event, then a blank line.
- Unit tests:
  - comm selector picks only matching pids.
  - A DNS record arriving after the exit attaches to the closed instance.
  - Pid reuse: second exec of the same pid after an exit with a non-matching comm → its records are not attached to the first instance.
  - Implicit instance via `--pid` without exec.
  - `event_filter` type restriction keeps exec/exit bookkeeping.
- Acceptance: `cargo test -p eyelid-log timeline` passes.

### Slice D — CLI binary (worker; after B and C)
File: `src/main.rs` (replaces the stub). Copy the hand-rolled style of `crates/eyelid-tui/src/main.rs:34` (`parse_args` returning `Result<Cli, UsageError>`; support both `--opt value` and `--opt=value`). Usage text, printed verbatim on `-h/--help` and to stderr on usage errors:
```
Usage: eyelid-log <filter|summary|timeline> [OPTIONS] [PATH...]
  PATH                 NDJSON log(s), read in order (default /var/log/eyelid/eyelidd.ndjson); - = stdin
Filtering (all subcommands):
  --type T             process_exec|process_exit|socket_state|dns_query|encrypted_dns (repeatable)
  --pid N              record pid / client_pid (process_exec also matches ppid)
  --comm NAME          exact process name (joined via preceding exec for exit/socket records)
  --domain NAME        domain or any subdomain (dns_query, socket remote_domain, encrypted_dns)
  --exe-hash PREFIX    BLAKE3 hex prefix of the executable
  --since T, --until T epoch seconds, 30m/2h/1d ago, or YYYY-MM-DD[THH:MM[:SS]] (UTC)
filter:   --ndjson (raw records) | --color (ANSI badges), --limit N
summary:  --top N (default 10), --json
timeline: --exe SUBSTR (plus --pid/--comm/--exe-hash as selectors; at least one required), --json
  -h, --help / -V, --version
```
Behavior:
- `now_ns = eyelid_common::util::now_epoch_ns()` for `parse_time`.
- Shared loop: for each path, `open_input` and iterate `LogReader`. `Line::Record` → `procs.observe` → per-subcommand work. `Unparsed` → count it and remember the first location `(path, line_no, error)`; summary forwards it to `add_unparsed_location`.
- `filter`: matching records are printed as `format_plain()` (default), `format_ansi()` (`--color`), or `serde_json::to_string(&rec)` (`--ndjson`, which round-trips the schema), and output stops after `--limit` matches. `--color` and `--ndjson` together → usage error.
- `summary`: build with `SummaryBuilder::new(top)`. Notices, reloads and unparsed lines always go into the summary, but records only when the filter matches. `--json` → `serde_json::to_string_pretty(&summary)`, else `Display`.
- `timeline`: a `Selector` built from `--pid/--comm/--exe/--exe-hash`, where an empty selector is a usage error `timeline needs --pid, --comm, --exe or --exe-hash`. `event_filter` = `Filter` with only types/domain/since/until. Output is `render_text` or `--json` (`to_string_pretty` of the Vec).
- Output goes through `BufWriter::new(io::stdout().lock())` with `write!`. An `io::ErrorKind::BrokenPipe` on write/flush → exit 0 silently (release `panic = "abort"`, so never use `println!` for data).
- For filter/timeline, after the run, if unparsed > 0, stderr gets `eyelid-log: skipped <n> unparseable lines (first at <path>:<line>: <error>)`.
- Errors and exit codes: usage → stderr usage, exit 2. Open failure `PermissionDenied` → `eyelid-log: cannot read <path>: <err>\nhint: add your user to group 'eyelid' (as root: gpasswd -a <user> eyelid), then log in again or run: sg eyelid -c eyelid-log`, exit 1. `NotFound` → `eyelid-log: <path> does not exist`, exit 1. Mid-read I/O error → `eyelid-log: <path>: <err>`, exit 1. Bad `--type` value → usage error naming the value.
- Unit tests for `parse_args`: subcommand required; `--type=dns_query` repeated; `--limit` non-numeric → error; `--color --ndjson` → error; timeline without selector → error; default path applied when no PATH.
- Acceptance: `cargo build --release -p eyelid-log` succeeds and `cargo test -p eyelid-log` passes.

## Critical files & anchors
- `crates/eyelid-common/src/events.rs:286-458`: `TelemetryRecord`, `event_type()`, `timestamp_ns()`, `format_plain/format_ansi`. These are reused for deserialization and line rendering, so don't duplicate formatting.
- `crates/eyelid-common/src/proto.rs`: `TCP_ESTABLISHED` and the other constants (use them, don't use magic numbers).
- `crates/eyelid-common/src/util.rs`: `now_epoch_ns`.
- `crates/eyelid-tui/src/main.rs:17-60`: arg-parsing style and usage-text layout to mirror. The permission-hint wording is at lines 105-120.
- `crates/eyelid-daemon/src/coordinator.rs:415-426`: exact notice line shape.

## Verification
Run all commands from `/home/gherd/Projects/eyelid`. The user `gherd` must be able to read the log (group `eyelid`); if not, run the binary via `sg eyelid -c '…'`.
1. `cargo test -p eyelid-log` → all unit tests from Slices A–D pass. Then `cargo test --workspace` → existing suites are unaffected (no shared crate was changed).
2. `cargo build --release -p eyelid-log`.
3. After Step 0: `./target/release/eyelid-log summary --top 5` → `process_exec` ≈590k, `process_exit` ≈720k, `socket_state` ≈903k, `dns_query` ≈23k (the counts grow while the daemon runs), `unparsed 0`, and a span ending at today's UTC date. Before Step 0 it should report `unparsed` ≈23,257 with an example error mentioning `allowed`.
4. `./target/release/eyelid-log filter --type dns_query --domain mullvad.net --limit 3` → 3 `[DNS-SEEN]` lines for `*.mullvad.net`. Compare with `grep -c 'mullvad.net' /var/log/eyelid/eyelidd.ndjson`, which should be non-zero.
5. `./target/release/eyelid-log filter --ndjson --type process_exec --limit 2 | jq -c .event_type` → two `"process_exec"`. `./target/release/eyelid-log filter | head -1` exits 0 with no panic or error (broken-pipe handling).
6. `./target/release/eyelid-log timeline --comm grep --type process_exec --type process_exit | head -20` → `== pid …` headers with `grep` exec/exit pairs and exit codes 0/1, matching the log tail seen during planning.
7. `./target/release/eyelid-log timeline` → exit 2 with `timeline needs --pid, --comm, --exe or --exe-hash`. `eyelid-log summary --since 2026-13-01` → exit 2 with the invalid-time message.
8. Performance sanity: `time ./target/release/eyelid-log summary >/dev/null` on the 412 MB log completes. Record the wall time in the final report; no target is set.
9. **Mandatory final step:** spawn `task` with `agent: "reviewer"` over all files under `crates/eyelid-log/` (and `Cargo.lock`), with the Context section as user intent. Fix every `P0`/`P1` finding, re-run steps 1–2, and only then report completion.

## Assumptions & contingencies
- Crate/binary name `eyelid-log`. If the user wants a different suite name, rename the package and `[[bin]]` only.
- The parser accepts only the current schema. Legacy `allowed`/`blocked_nx_domain` records are fixed by the Step 0 `sed`, not by code. If new legacy values show up later, they surface as `unparsed` with an example location, by design.
- If Step 0 can't run (the user declines or isn't available), proceed. Verification step 3 then expects the pre-migration `unparsed` count instead.
- If `cargo test --workspace` fails in crates this plan doesn't touch (e.g. root-only tests), note it and don't fix it; only `eyelid-log` must be green.
