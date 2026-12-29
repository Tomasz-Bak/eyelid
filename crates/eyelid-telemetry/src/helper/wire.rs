//! Fixed-layout messages exchanged with the exe helper. One message per `SOCK_SEQPACKET`
//! datagram, so there is no framing; every decoder requires the exact length.
//!
//! Every request starts with a tag byte ([`Message`]):
//!
//! - `1` resolve an executable (21 bytes): tag, then `pid: u32 LE`, `comm: [u8; 16]` (NUL padded,
//!   at most 15 name bytes). Answered with a [`Response`] (49 + n + c + u + l bytes): `status: u8`,
//!   `hash: [u8; 32]`, `kind: u8` ([`FileKind`]), `mntns: u64 LE`, `path_len: u16 LE`,
//!   `cgroup_len: u8`, `upper_len: u16 LE`, `layer_len: u16 LE`, then `path`, `cgroup`,
//!   `upperdir`, `layer`.
//! - `2` read a privileged sysfs attribute (3 + n bytes): tag, `path_len: u16 LE` (1..=4096),
//!   `path: [u8; n]` (no NUL). Answered with an [`AttrResponse`] (3 + m bytes): `status: u8`,
//!   `data_len: u16 LE` (0 unless the status is ok), `data: [u8; m]` (at most 4096).
//! - `3` the executable path of a process, no hashing (21 bytes, the same body as tag `1`), sent
//!   on the attribute channel. Answered with an [`AttrResponse`] whose data is the path.

/// Kernel `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;
/// Encoded request length in bytes.
pub const REQUEST_LEN: usize = 4 + COMM_LEN;
/// Longest executable path the helper returns (Linux `PATH_MAX`).
pub const MAX_PATH_LEN: usize = 4096;
/// Tag of a resolve request.
pub const TAG_RESOLVE: u8 = 1;
/// Tag of a sysfs attribute read request.
pub const TAG_READ_SYS_ATTR: u8 = 2;
/// Tag of an executable path request (no hashing).
pub const TAG_EXE_PATH: u8 = 3;
/// Longest attribute path accepted (Linux `PATH_MAX`).
pub const MAX_ATTR_PATH_LEN: usize = 4096;
/// Most attribute bytes the helper returns.
pub const MAX_ATTR_DATA_LEN: usize = 4096;
const ATTR_HEADER_LEN: usize = 1 + 2;
/// Largest encoded request in bytes.
pub const MAX_MESSAGE_LEN: usize = ATTR_HEADER_LEN + MAX_ATTR_PATH_LEN;
/// Largest encoded attribute response in bytes.
pub const MAX_ATTR_RESPONSE_LEN: usize = ATTR_HEADER_LEN + MAX_ATTR_DATA_LEN;
/// Longest cgroup leaf the helper reports.
pub const MAX_CGROUP_LEN: usize = 128;
const RESPONSE_HEADER_LEN: usize = 1 + 32 + 1 + 8 + 2 + 1 + 2 + 2;
/// Largest encoded response in bytes.
pub const MAX_RESPONSE_LEN: usize =
    RESPONSE_HEADER_LEN + MAX_PATH_LEN + MAX_CGROUP_LEN + MAX_PATH_LEN + MAX_PATH_LEN;

/// "Resolve the executable of `pid`, which exec'd with command name `comm`."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub pid: u32,
    pub comm: [u8; COMM_LEN],
}

impl Request {
    /// Builds a request, truncating `comm` to the 15 bytes the kernel keeps.
    pub fn new(pid: u32, comm: &str) -> Self {
        let mut buf = [0u8; COMM_LEN];
        let n = comm.len().min(COMM_LEN - 1);
        buf[..n].copy_from_slice(&comm.as_bytes()[..n]);
        Self { pid, comm: buf }
    }

    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut out = [0u8; REQUEST_LEN];
        out[..4].copy_from_slice(&self.pid.to_le_bytes());
        out[4..].copy_from_slice(&self.comm);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != REQUEST_LEN {
            return None;
        }
        let pid = u32::from_le_bytes(buf[..4].try_into().ok()?);
        let mut comm = [0u8; COMM_LEN];
        comm.copy_from_slice(&buf[4..]);
        Some(Self { pid, comm })
    }
}

/// A tagged request datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Resolve(Request),
    /// The path of the executable only; answered with an [`AttrResponse`].
    ExePath(Request),
    /// Raw path bytes; the helper validates them, the decoder only bounds them.
    ReadSysAttr(Vec<u8>),
}

impl Message {
    /// Encodes the message. A `ReadSysAttr` path that is empty, over [`MAX_ATTR_PATH_LEN`] or
    /// contains a NUL cannot be represented and yields `None`.
    pub fn encode(&self) -> Option<Vec<u8>> {
        match self {
            Self::Resolve(req) => {
                let mut out = Vec::with_capacity(1 + REQUEST_LEN);
                out.push(TAG_RESOLVE);
                out.extend_from_slice(&req.encode());
                Some(out)
            }
            Self::ExePath(req) => {
                let mut out = Vec::with_capacity(1 + REQUEST_LEN);
                out.push(TAG_EXE_PATH);
                out.extend_from_slice(&req.encode());
                Some(out)
            }
            Self::ReadSysAttr(path) => {
                if !valid_attr_path(path) {
                    return None;
                }
                let mut out = Vec::with_capacity(ATTR_HEADER_LEN + path.len());
                out.push(TAG_READ_SYS_ATTR);
                out.extend_from_slice(&(path.len() as u16).to_le_bytes());
                out.extend_from_slice(path);
                Some(out)
            }
        }
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        let (&tag, body) = buf.split_first()?;
        match tag {
            TAG_RESOLVE => Request::decode(body).map(Self::Resolve),
            TAG_EXE_PATH => Request::decode(body).map(Self::ExePath),
            TAG_READ_SYS_ATTR => {
                if body.len() < 2 {
                    return None;
                }
                let len = u16::from_le_bytes([body[0], body[1]]) as usize;
                let path = &body[2..];
                if path.len() != len || !valid_attr_path(path) {
                    return None;
                }
                Some(Self::ReadSysAttr(path.to_vec()))
            }
            _ => None,
        }
    }
}

fn valid_attr_path(path: &[u8]) -> bool {
    !path.is_empty() && path.len() <= MAX_ATTR_PATH_LEN && !path.contains(&0)
}

/// Outcome of a sysfs attribute read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AttrStatus {
    /// `data` holds the (possibly truncated) attribute contents.
    Ok = 0,
    /// The path is not on the helper's allowlist (after canonicalization).
    Denied = 1,
    /// The path is allowed but could not be read.
    Error = 2,
}

impl AttrStatus {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::Denied),
            2 => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrResponse {
    pub status: AttrStatus,
    pub data: Vec<u8>,
}

impl AttrResponse {
    pub fn failed(status: AttrStatus) -> Self {
        Self {
            status,
            data: Vec::new(),
        }
    }

    /// Encodes the response; data is cut at [`MAX_ATTR_DATA_LEN`] and dropped unless `Ok`.
    pub fn encode(&self) -> Vec<u8> {
        let data: &[u8] = if self.status == AttrStatus::Ok {
            &self.data[..self.data.len().min(MAX_ATTR_DATA_LEN)]
        } else {
            &[]
        };
        let mut out = Vec::with_capacity(ATTR_HEADER_LEN + data.len());
        out.push(self.status as u8);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < ATTR_HEADER_LEN {
            return None;
        }
        let status = AttrStatus::from_u8(buf[0])?;
        let len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
        if len > MAX_ATTR_DATA_LEN
            || buf.len() != ATTR_HEADER_LEN + len
            || (status != AttrStatus::Ok && len != 0)
        {
            return None;
        }
        Some(Self {
            status,
            data: buf[ATTR_HEADER_LEN..].to_vec(),
        })
    }
}

/// Outcome of a resolution attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// `hash` and `path` are valid.
    Ok = 0,
    /// The process (or its executable link) no longer exists.
    Gone = 1,
    /// The PID now runs something with a different comm: it exec'd again or the PID was reused.
    Mismatch = 2,
    /// The executable could not be opened or hashed (not a regular file, I/O error, bad request).
    Unreadable = 3,
}

impl Status {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::Gone),
            2 => Some(Self::Mismatch),
            3 => Some(Self::Unreadable),
            _ => None,
        }
    }
}

/// Whose file an executable is, as judged by the helper in the host mount namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum FileKind {
    /// Not decided: `memfd:` and deleted executables, or no answer.
    #[default]
    Unknown = 0,
    /// The file the host's own path names (same device and inode).
    Host = 1,
    /// A file of another mount namespace's filesystem (container image layers).
    Foreign = 2,
    /// A foreign file that exists in the writable overlayfs upper layer.
    ForeignDropped = 3,
}

impl FileKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::Host),
            2 => Some(Self::Foreign),
            3 => Some(Self::ForeignDropped),
            _ => None,
        }
    }

    /// Foreign file, from the image or the writable layer.
    pub fn is_foreign(self) -> bool {
        matches!(self, Self::Foreign | Self::ForeignDropped)
    }
}

/// Where the executed file comes from. `mntns`, `cgroup`, `upperdir` and `layer` are only
/// filled for foreign files.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Origin {
    pub kind: FileKind,
    /// Inode of `/proc/<pid>/ns/mnt` (0: unknown).
    pub mntns: u64,
    /// Last component of the cgroup v2 path, sanitized, at most [`MAX_CGROUP_LEN`] bytes.
    pub cgroup: String,
    /// Overlayfs upper directory holding the file; set for [`FileKind::ForeignDropped`].
    pub upperdir: String,
    /// Canonical path of the topmost overlayfs lower layer holding the file; set for
    /// [`FileKind::Foreign`] on overlayfs, at most [`MAX_PATH_LEN`] bytes (empty: unknown).
    pub layer: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: Status,
    pub hash: [u8; 32],
    pub path: String,
    pub origin: Origin,
}

/// `s` cut to at most `max` bytes at a char boundary.
fn clip(s: &str, max: usize) -> &str {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

impl Response {
    pub fn failed(status: Status) -> Self {
        Self {
            status,
            hash: [0; 32],
            path: String::new(),
            origin: Origin::default(),
        }
    }

    /// Fields are cut at their maximum lengths (at char boundaries).
    pub fn encode(&self) -> Vec<u8> {
        let path = clip(&self.path, MAX_PATH_LEN).as_bytes();
        let cgroup = clip(&self.origin.cgroup, MAX_CGROUP_LEN).as_bytes();
        let upper = clip(&self.origin.upperdir, MAX_PATH_LEN).as_bytes();
        let layer = clip(&self.origin.layer, MAX_PATH_LEN).as_bytes();
        let mut out = Vec::with_capacity(
            RESPONSE_HEADER_LEN + path.len() + cgroup.len() + upper.len() + layer.len(),
        );
        out.push(self.status as u8);
        out.extend_from_slice(&self.hash);
        out.push(self.origin.kind as u8);
        out.extend_from_slice(&self.origin.mntns.to_le_bytes());
        out.extend_from_slice(&(path.len() as u16).to_le_bytes());
        out.push(cgroup.len() as u8);
        out.extend_from_slice(&(upper.len() as u16).to_le_bytes());
        out.extend_from_slice(&(layer.len() as u16).to_le_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(cgroup);
        out.extend_from_slice(upper);
        out.extend_from_slice(layer);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < RESPONSE_HEADER_LEN {
            return None;
        }
        let status = Status::from_u8(buf[0])?;
        let hash: [u8; 32] = buf[1..33].try_into().ok()?;
        let kind = FileKind::from_u8(buf[33])?;
        let mntns = u64::from_le_bytes(buf[34..42].try_into().ok()?);
        let path_len = u16::from_le_bytes(buf[42..44].try_into().ok()?) as usize;
        let cgroup_len = buf[44] as usize;
        let upper_len = u16::from_le_bytes(buf[45..47].try_into().ok()?) as usize;
        let layer_len = u16::from_le_bytes(buf[47..49].try_into().ok()?) as usize;
        if path_len > MAX_PATH_LEN
            || cgroup_len > MAX_CGROUP_LEN
            || upper_len > MAX_PATH_LEN
            || layer_len > MAX_PATH_LEN
            || buf.len() != RESPONSE_HEADER_LEN + path_len + cgroup_len + upper_len + layer_len
        {
            return None;
        }
        let body = &buf[RESPONSE_HEADER_LEN..];
        let (path, rest) = body.split_at(path_len);
        let (cgroup, rest) = rest.split_at(cgroup_len);
        let (upper, layer) = rest.split_at(upper_len);
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).ok();
        Some(Self {
            status,
            hash,
            path: text(path)?,
            origin: Origin {
                kind,
                mntns,
                cgroup: text(cgroup)?,
                upperdir: text(upper)?,
                layer: text(layer)?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_response(path: &str) -> Response {
        Response {
            status: Status::Ok,
            hash: [0xAA; 32],
            path: path.to_string(),
            origin: Origin::default(),
        }
    }

    #[test]
    fn exe_path_is_its_own_tag_with_the_resolve_body() {
        let req = Request::new(7, "sh");
        let wire = Message::ExePath(req).encode().unwrap();
        assert_eq!(wire[0], TAG_EXE_PATH);
        assert_eq!(&wire[1..], &req.encode());
        assert_eq!(Message::decode(&wire), Some(Message::ExePath(req)));
        let mut as_resolve = wire.clone();
        as_resolve[0] = TAG_RESOLVE;
        assert_eq!(Message::decode(&as_resolve), Some(Message::Resolve(req)));
        assert_eq!(Message::decode(&wire[..wire.len() - 1]), None);
    }

    #[test]
    fn request_round_trip_and_layout() {
        let req = Request::new(0x0102_0304, "bash");
        let buf = req.encode();
        assert_eq!(buf.len(), REQUEST_LEN);
        assert_eq!(&buf[..4], &[4, 3, 2, 1], "pid is little endian");
        assert_eq!(&buf[4..8], b"bash");
        assert!(buf[8..].iter().all(|&b| b == 0), "comm is NUL padded");
        assert_eq!(Request::decode(&buf), Some(req));
    }

    #[test]
    fn request_comm_is_truncated_to_15_bytes_keeping_a_nul() {
        let req = Request::new(1, "a-very-long-command-name");
        assert_eq!(&req.comm[..15], b"a-very-long-com");
        assert_eq!(req.comm[15], 0);
        assert_eq!(Request::new(1, "123456789012345").comm[15], 0);
    }

    #[test]
    fn request_decode_requires_exact_length() {
        let buf = Request::new(1, "x").encode();
        assert_eq!(Request::decode(&[]), None);
        assert_eq!(Request::decode(&buf[..REQUEST_LEN - 1]), None);
        let mut long = buf.to_vec();
        long.push(0);
        assert_eq!(Request::decode(&long), None);
    }

    #[test]
    fn request_decode_keeps_raw_comm_bytes() {
        let mut buf = [0xFFu8; REQUEST_LEN];
        buf[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let req = Request::decode(&buf).unwrap();
        assert_eq!(req.pid, u32::MAX);
        assert_eq!(req.comm, [0xFF; COMM_LEN]);
    }

    #[test]
    fn response_round_trip_for_every_status() {
        for status in [
            Status::Ok,
            Status::Gone,
            Status::Mismatch,
            Status::Unreadable,
        ] {
            let r = Response {
                status,
                hash: [7; 32],
                path: "/usr/bin/ls".into(),
                origin: Origin::default(),
            };
            assert_eq!(Response::decode(&r.encode()), Some(r));
        }
    }

    #[test]
    fn response_layout_and_failed_constructor() {
        let enc = ok_response("/a").encode();
        assert_eq!(enc.len(), RESPONSE_HEADER_LEN + 2);
        assert_eq!(enc[0], 0);
        assert_eq!(&enc[1..33], &[0xAA; 32], "hash follows the status byte");
        assert_eq!(enc[33], FileKind::Unknown as u8);
        assert_eq!(&enc[42..44], &[2, 0], "path_len is little endian");
        assert_eq!(&enc[RESPONSE_HEADER_LEN..], b"/a");

        let failed = Response::failed(Status::Gone);
        assert_eq!(failed.encode().len(), RESPONSE_HEADER_LEN);
        assert_eq!(Response::decode(&failed.encode()), Some(failed));
    }

    #[test]
    fn response_path_is_capped_at_max_path_len() {
        let r = ok_response(&"a".repeat(MAX_PATH_LEN + 100));
        let enc = r.encode();
        assert_eq!(enc.len(), RESPONSE_HEADER_LEN + MAX_PATH_LEN);
        let back = Response::decode(&enc).unwrap();
        assert_eq!(back.path.len(), MAX_PATH_LEN);

        let exact = ok_response(&"b".repeat(MAX_PATH_LEN));
        assert_eq!(Response::decode(&exact.encode()), Some(exact));
    }

    #[test]
    fn response_path_is_cut_at_a_char_boundary() {
        // U+FFFD is 3 bytes; 1400 of them is 4200 bytes, and byte 4096 falls inside a char.
        let r = ok_response(&"\u{FFFD}".repeat(1400));
        let back = Response::decode(&r.encode()).expect("frame must stay decodable");
        assert_eq!(back.path, "\u{FFFD}".repeat(1365));
        assert_eq!(back.path.len(), 4095);
    }

    #[test]
    fn response_decode_rejects_truncated_and_padded_frames() {
        let enc = ok_response("/usr/bin/ls").encode();
        for len in 0..enc.len() {
            assert_eq!(Response::decode(&enc[..len]), None, "len {len}");
        }
        let mut padded = enc.clone();
        padded.push(0);
        assert_eq!(Response::decode(&padded), None);
    }

    #[test]
    fn response_decode_rejects_unknown_status() {
        let mut enc = ok_response("/x").encode();
        enc[0] = 4;
        assert_eq!(Response::decode(&enc), None);
        enc[0] = 0xFF;
        assert_eq!(Response::decode(&enc), None);
    }

    #[test]
    fn response_decode_rejects_oversized_declared_length() {
        let mut enc = ok_response("").encode();
        let too_long = (MAX_PATH_LEN + 1) as u16;
        enc[42..44].copy_from_slice(&too_long.to_le_bytes());
        enc.extend(std::iter::repeat_n(b'a', MAX_PATH_LEN + 1));
        assert_eq!(Response::decode(&enc), None);
    }

    #[test]
    fn response_decode_rejects_non_utf8_path() {
        let mut enc = ok_response("ab").encode();
        enc[RESPONSE_HEADER_LEN] = 0xFF;
        assert_eq!(Response::decode(&enc), None);
    }

    #[test]
    fn response_origin_round_trips_in_the_documented_layout() {
        let r = Response {
            status: Status::Ok,
            hash: [1; 32],
            path: "/usr/bin/tr".into(),
            origin: Origin {
                kind: FileKind::ForeignDropped,
                mntns: 0x0102,
                cgroup: "libpod-abc.scope".into(),
                upperdir: "/srv/overlay/u/diff".into(),
                layer: "/srv/overlay/l/diff".into(),
            },
        };
        let enc = r.encode();
        assert_eq!(enc[33], 3);
        assert_eq!(
            &enc[34..42],
            &[2, 1, 0, 0, 0, 0, 0, 0],
            "mntns is little endian"
        );
        assert_eq!(enc[44] as usize, "libpod-abc.scope".len());
        assert_eq!(&enc[45..47], &[19, 0], "upper_len is little endian");
        assert_eq!(&enc[47..49], &[19, 0], "layer_len is little endian");
        assert_eq!(
            &enc[RESPONSE_HEADER_LEN..],
            b"/usr/bin/trlibpod-abc.scope/srv/overlay/u/diff/srv/overlay/l/diff"
        );
        assert_eq!(Response::decode(&enc), Some(r));
    }

    #[test]
    fn response_cgroup_upperdir_and_layer_are_capped_and_kind_is_validated() {
        let mut r = ok_response("/a");
        r.origin.cgroup = "c".repeat(MAX_CGROUP_LEN + 50);
        r.origin.upperdir = "u".repeat(MAX_PATH_LEN + 50);
        r.origin.layer = "l".repeat(MAX_PATH_LEN + 50);
        let enc = r.encode();
        assert_eq!(
            enc.len(),
            RESPONSE_HEADER_LEN + 2 + MAX_CGROUP_LEN + 2 * MAX_PATH_LEN
        );
        assert!(enc.len() <= MAX_RESPONSE_LEN);
        let back = Response::decode(&enc).unwrap();
        assert_eq!(back.origin.cgroup.len(), MAX_CGROUP_LEN);
        assert_eq!(back.origin.upperdir.len(), MAX_PATH_LEN);
        assert_eq!(back.origin.layer.len(), MAX_PATH_LEN);
        let mut bad = ok_response("/a").encode();
        bad[33] = 4;
        assert_eq!(Response::decode(&bad), None);
        let mut over = ok_response("/a").encode();
        over[44] = (MAX_CGROUP_LEN + 1) as u8;
        over.extend(std::iter::repeat_n(b'c', MAX_CGROUP_LEN + 1));
        assert_eq!(Response::decode(&over), None);
        let mut long_layer = ok_response("/a").encode();
        long_layer[47..49].copy_from_slice(&((MAX_PATH_LEN + 1) as u16).to_le_bytes());
        long_layer.extend(std::iter::repeat_n(b'l', MAX_PATH_LEN + 1));
        assert_eq!(Response::decode(&long_layer), None);
        let mut short = ok_response("/a").encode();
        short[47] = 1;
        assert_eq!(Response::decode(&short), None, "declared layer is missing");
    }

    #[test]
    fn message_resolve_round_trip_and_layout() {
        let m = Message::Resolve(Request::new(9, "sh"));
        let enc = m.encode().unwrap();
        assert_eq!(enc.len(), 1 + REQUEST_LEN);
        assert_eq!(enc[0], TAG_RESOLVE);
        assert_eq!(Message::decode(&enc), Some(m));
    }

    #[test]
    fn message_attr_round_trip_and_layout() {
        let m = Message::ReadSysAttr(b"/sys/class/dmi/id/product_serial".to_vec());
        let enc = m.encode().unwrap();
        assert_eq!(enc[0], TAG_READ_SYS_ATTR);
        assert_eq!(&enc[1..3], &[32, 0], "path_len is little endian");
        assert_eq!(&enc[3..], b"/sys/class/dmi/id/product_serial");
        assert_eq!(Message::decode(&enc), Some(m));

        let longest = Message::ReadSysAttr(vec![b'a'; MAX_ATTR_PATH_LEN]);
        let enc = longest.encode().unwrap();
        assert_eq!(enc.len(), MAX_MESSAGE_LEN);
        assert_eq!(Message::decode(&enc), Some(longest));
    }

    #[test]
    fn message_attr_encode_refuses_unrepresentable_paths() {
        for bad in [
            vec![],
            vec![b'a'; MAX_ATTR_PATH_LEN + 1],
            b"/sys/a\0b".to_vec(),
        ] {
            assert_eq!(Message::ReadSysAttr(bad).encode(), None);
        }
    }

    #[test]
    fn message_decode_rejects_malformed_input() {
        assert_eq!(Message::decode(&[]), None);
        assert_eq!(Message::decode(&[0]), None, "tag 0 is unused");
        assert_eq!(Message::decode(&[3, 0, 0]), None, "unknown tag");
        // A bare untagged 20 byte request is no longer valid.
        assert_eq!(Message::decode(&Request::new(1, "x").encode()), None);
        let resolve = Message::Resolve(Request::new(1, "x")).encode().unwrap();
        assert_eq!(Message::decode(&resolve[..resolve.len() - 1]), None);

        let attr = Message::ReadSysAttr(b"/sys/x".to_vec()).encode().unwrap();
        for len in 0..attr.len() {
            assert_eq!(Message::decode(&attr[..len]), None, "truncated to {len}");
        }
        let mut padded = attr.clone();
        padded.push(b'y');
        assert_eq!(Message::decode(&padded), None);
        // Declared length zero, oversize, or containing NUL.
        assert_eq!(Message::decode(&[TAG_READ_SYS_ATTR, 0, 0]), None);
        let mut over = vec![TAG_READ_SYS_ATTR];
        over.extend_from_slice(&((MAX_ATTR_PATH_LEN + 1) as u16).to_le_bytes());
        over.extend(std::iter::repeat_n(b'a', MAX_ATTR_PATH_LEN + 1));
        assert_eq!(Message::decode(&over), None);
        assert_eq!(Message::decode(&[TAG_READ_SYS_ATTR, 2, 0, b'a', 0]), None);
    }

    #[test]
    fn attr_response_round_trip_for_every_status() {
        let ok = AttrResponse {
            status: AttrStatus::Ok,
            data: b"SERIAL\n".to_vec(),
        };
        assert_eq!(AttrResponse::decode(&ok.encode()), Some(ok));
        let empty = AttrResponse {
            status: AttrStatus::Ok,
            data: vec![],
        };
        assert_eq!(AttrResponse::decode(&empty.encode()), Some(empty));
        for s in [AttrStatus::Denied, AttrStatus::Error] {
            let r = AttrResponse::failed(s);
            assert_eq!(r.encode(), vec![s as u8, 0, 0]);
            assert_eq!(AttrResponse::decode(&r.encode()), Some(r));
        }
    }

    #[test]
    fn attr_response_data_is_capped_and_dropped_on_failure() {
        let big = AttrResponse {
            status: AttrStatus::Ok,
            data: vec![1; MAX_ATTR_DATA_LEN + 10],
        };
        let enc = big.encode();
        assert_eq!(enc.len(), MAX_ATTR_RESPONSE_LEN);
        assert_eq!(
            AttrResponse::decode(&enc).unwrap().data.len(),
            MAX_ATTR_DATA_LEN
        );
        let denied = AttrResponse {
            status: AttrStatus::Denied,
            data: b"leak".to_vec(),
        };
        assert_eq!(denied.encode().len(), 3);
    }

    #[test]
    fn attr_response_decode_rejects_malformed_frames() {
        let enc = AttrResponse {
            status: AttrStatus::Ok,
            data: b"abc".to_vec(),
        }
        .encode();
        for len in 0..enc.len() {
            assert_eq!(AttrResponse::decode(&enc[..len]), None, "len {len}");
        }
        let mut padded = enc.clone();
        padded.push(0);
        assert_eq!(AttrResponse::decode(&padded), None);
        let mut bad_status = enc.clone();
        bad_status[0] = 3;
        assert_eq!(AttrResponse::decode(&bad_status), None);
        // Failure statuses never carry data.
        assert_eq!(AttrResponse::decode(&[1, 1, 0, b'x']), None);
        // Oversized declared length.
        let mut over = vec![0u8];
        over.extend_from_slice(&((MAX_ATTR_DATA_LEN + 1) as u16).to_le_bytes());
        over.extend(std::iter::repeat_n(0u8, MAX_ATTR_DATA_LEN + 1));
        assert_eq!(AttrResponse::decode(&over), None);
    }
}
