//! Newline-delimited JSON framing with size bounds (§C.api Bounds).
//!
//! [`read_frame`] checks the bound while it reads, so a peer that never sends
//! a newline cannot grow memory past `max`. It keeps a partial line in a
//! caller-owned buffer, which makes it safe to cancel (e.g. in `select!`).

use std::io;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Largest Client->Daemon frame, newline excluded.
pub const CLIENT_FRAME_MAX: usize = 1 << 20;
/// Largest Daemon->Client frame, newline excluded.
pub const DAEMON_FRAME_MAX: usize = 4 << 20;
/// Per-Client outbound queue; overflow drops the Client.
pub const OUTBOUND_QUEUE: usize = 1024;
/// Connections beyond this get `too_many_clients` and a close.
pub const MAX_CONNECTIONS: usize = 64;
/// A connection without `hello` this long after accept is closed.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// Frame longer than the bound. The stream is out of step: close it.
    TooLarge {
        max: usize,
    },
    /// EOF in the middle of a frame.
    Truncated,
    /// Frame is not the expected JSON message.
    Json(serde_json::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "frame: {e}"),
            Self::TooLarge { max } => write!(f, "frame: longer than {max} bytes"),
            Self::Truncated => f.write_str("frame: connection closed mid-frame"),
            Self::Json(e) => write!(f, "frame: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for FrameError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

/// Reads one frame (without its newline). `Ok(None)` = clean EOF.
/// `partial` must start empty and be kept between calls on one stream.
pub async fn read_frame<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max: usize,
    partial: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, FrameError> {
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return if partial.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::Truncated)
            };
        }
        let newline = avail.iter().position(|&b| b == b'\n');
        let chunk = &avail[..newline.unwrap_or(avail.len())];
        if partial.len() + chunk.len() > max {
            return Err(FrameError::TooLarge { max });
        }
        partial.extend_from_slice(chunk);
        let used = newline.map_or(avail.len(), |i| i + 1);
        r.consume(used);
        if newline.is_some() {
            return Ok(Some(std::mem::take(partial)));
        }
    }
}

/// [`read_frame`] + JSON decode.
pub async fn read_msg<T: DeserializeOwned, R: AsyncBufRead + Unpin>(
    r: &mut R,
    max: usize,
    partial: &mut Vec<u8>,
) -> Result<Option<T>, FrameError> {
    match read_frame(r, max, partial).await? {
        Some(frame) => Ok(Some(serde_json::from_slice(&frame)?)),
        None => Ok(None),
    }
}

/// Encodes `msg` as one line and writes it. Refuses (writes nothing) when
/// the encoding is longer than `max`.
pub async fn write_msg<W: AsyncWrite + Unpin, T: Serialize + ?Sized>(
    w: &mut W,
    msg: &T,
    max: usize,
) -> Result<(), FrameError> {
    let mut buf = serde_json::to_vec(msg)?;
    if buf.len() > max {
        return Err(FrameError::TooLarge { max });
    }
    buf.push(b'\n');
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}
