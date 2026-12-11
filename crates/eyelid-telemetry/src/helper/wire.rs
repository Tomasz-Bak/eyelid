//! Fixed-layout messages exchanged with the exe helper. One message per `SOCK_SEQPACKET`
//! datagram, so there is no framing; every decoder requires the exact length.
//!
//! Request  (20 bytes): `pid: u32 LE`, `comm: [u8; 16]` (NUL padded, at most 15 name bytes).
//! Response (35 + n bytes): `status: u8`, `hash: [u8; 32]`, `path_len: u16 LE`, `path: [u8; n]`.

/// Kernel `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;
/// Encoded request length in bytes.
pub const REQUEST_LEN: usize = 4 + COMM_LEN;
/// Longest executable path the helper returns (Linux `PATH_MAX`).
pub const MAX_PATH_LEN: usize = 4096;
const RESPONSE_HEADER_LEN: usize = 1 + 32 + 2;
/// Largest encoded response in bytes.
pub const MAX_RESPONSE_LEN: usize = RESPONSE_HEADER_LEN + MAX_PATH_LEN;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: Status,
    pub hash: [u8; 32],
    pub path: String,
}

impl Response {
    pub fn failed(status: Status) -> Self {
        Self { status, hash: [0; 32], path: String::new() }
    }

    pub fn encode(&self) -> Vec<u8> {
        let path = self.path.as_bytes();
        let n = path.len().min(MAX_PATH_LEN);
        let mut out = Vec::with_capacity(RESPONSE_HEADER_LEN + n);
        out.push(self.status as u8);
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out.extend_from_slice(&path[..n]);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < RESPONSE_HEADER_LEN {
            return None;
        }
        let status = Status::from_u8(buf[0])?;
        let hash: [u8; 32] = buf[1..33].try_into().ok()?;
        let path_len = u16::from_le_bytes(buf[33..35].try_into().ok()?) as usize;
        if path_len > MAX_PATH_LEN || buf.len() != RESPONSE_HEADER_LEN + path_len {
            return None;
        }
        let path = String::from_utf8(buf[RESPONSE_HEADER_LEN..].to_vec()).ok()?;
        Some(Self { status, hash, path })
    }
}
