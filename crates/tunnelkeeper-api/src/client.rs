//! Async Client over the Daemon socket.
//!
//! One owner, `&mut self`: [`Client::request`] sends a command and waits for
//! its reply; events that arrive meanwhile go into the [`Mirror`] and a queue
//! that [`Client::next_update`] drains. Both are safe to cancel: a request
//! cancelled while writing drops the connection (the next call re-attaches,
//! the command may or may not have reached the Daemon); one cancelled while
//! waiting leaves its late reply to be skipped.
//!
//! Resync (§C.api): on a seq gap, an EOF or a broken frame the Client
//! re-attaches (new connection, new `hello`, new snapshot) and yields
//! [`Update::Resynced`]. A request in flight on the old connection fails with
//! [`ClientError::Disconnected`] and is never sent again: `connect` and
//! `answer` are not idempotent.

use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};

use tokio::io::BufReader;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use crate::codec::{CLIENT_FRAME_MAX, DAEMON_FRAME_MAX, FrameError, read_msg, write_msg};
use crate::error::ApiError;
use crate::mirror::{Mirror, Step};
use crate::wire::{
    API_VERSION, ClientMsg, Command, DaemonMsg, Event, EventFrame, Hello, Reply, Request, Snapshot,
};

/// Default socket path (§C.arch).
pub const SOCKET_PATH: &str = "/var/run/tunnelkeeper/tunnelkeeper.sock";

#[derive(Debug)]
pub enum ClientError {
    /// Socket connect failed (Daemon down, no permission).
    Connect(io::Error),
    /// Daemon refused the request or the hello.
    Api(ApiError),
    /// Connection lost before the reply; the request may or may not have run.
    Disconnected,
    /// Command too large to send; nothing was sent.
    TooLarge,
    /// Daemon speaks another API version.
    UnsupportedApi(u32),
    /// Daemon sent something out of order.
    Protocol(&'static str),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "cannot reach Daemon: {e}"),
            Self::Api(e) => e.fmt(f),
            Self::Disconnected => f.write_str("connection to Daemon lost"),
            Self::TooLarge => f.write_str("request too large"),
            Self::UnsupportedApi(v) => write!(f, "Daemon speaks API {v}, we speak {API_VERSION}"),
            Self::Protocol(what) => write!(f, "protocol error: {what}"),
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// Already applied to [`Client::mirror`].
    Event(Event),
    /// Mirror replaced by a fresh snapshot; re-read it.
    Resynced,
}

struct Conn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    partial: Vec<u8>,
}

impl Conn {
    async fn recv(&mut self) -> Result<Option<DaemonMsg>, FrameError> {
        read_msg(&mut self.reader, DAEMON_FRAME_MAX, &mut self.partial).await
    }

    async fn send(&mut self, msg: &ClientMsg) -> Result<(), FrameError> {
        write_msg(&mut self.writer, msg, CLIENT_FRAME_MAX).await
    }
}

pub struct Client {
    path: PathBuf,
    caps: Vec<String>,
    conn: Option<Conn>,
    /// Events after a gap are dropped until the next re-attach.
    stale: bool,
    mirror: Mirror,
    queue: VecDeque<Update>,
    next_id: u64,
}

async fn attach(path: &Path, caps: &[String]) -> Result<(Conn, Snapshot), ClientError> {
    let stream = UnixStream::connect(path)
        .await
        .map_err(ClientError::Connect)?;
    let (r, w) = stream.into_split();
    let mut conn = Conn {
        reader: BufReader::new(r),
        writer: w,
        partial: Vec::new(),
    };
    let hello = ClientMsg::Hello(Hello {
        v: API_VERSION,
        caps: caps.to_vec(),
    });
    conn.send(&hello)
        .await
        .map_err(|_| ClientError::Disconnected)?;
    match conn.recv().await {
        Ok(Some(DaemonMsg::Snapshot(s))) if s.api == API_VERSION => Ok((conn, s)),
        Ok(Some(DaemonMsg::Snapshot(s))) => Err(ClientError::UnsupportedApi(s.api)),
        Ok(Some(DaemonMsg::Reply(r))) => Err(reply_error(r)),
        Ok(Some(DaemonMsg::Event(_))) => Err(ClientError::Protocol("event before snapshot")),
        Ok(None) | Err(_) => Err(ClientError::Disconnected),
    }
}

fn reply_error(r: Reply) -> ClientError {
    match r.error {
        Some(e) => ClientError::Api(e),
        None => ClientError::Protocol("failed reply without error"),
    }
}

fn on_event(mirror: &mut Mirror, queue: &mut VecDeque<Update>, stale: &mut bool, f: EventFrame) {
    if *stale {
        return;
    }
    match mirror.apply(&f) {
        Step::Applied => queue.push_back(Update::Event(f.event)),
        Step::Resync => *stale = true,
    }
}

impl Client {
    /// Connects to the Daemon socket and attaches (`hello` -> snapshot).
    pub async fn connect(path: impl Into<PathBuf>, caps: Vec<String>) -> Result<Self, ClientError> {
        let path = path.into();
        let (conn, snapshot) = attach(&path, &caps).await?;
        Ok(Self {
            path,
            caps,
            conn: Some(conn),
            stale: false,
            mirror: Mirror::new(snapshot),
            queue: VecDeque::new(),
            next_id: 1,
        })
    }

    pub fn mirror(&self) -> &Mirror {
        &self.mirror
    }

    pub fn mirror_mut(&mut self) -> &mut Mirror {
        &mut self.mirror
    }

    async fn reattach(&mut self) -> Result<(), ClientError> {
        self.conn = None;
        let (conn, snapshot) = attach(&self.path, &self.caps).await?;
        self.queue.clear();
        self.stale = false;
        self.mirror.reset(snapshot);
        self.conn = Some(conn);
        self.queue.push_back(Update::Resynced);
        Ok(())
    }

    /// Sends one command, waits for its reply. `ok: false` -> `Err(Api)`.
    /// Re-attaches first if the connection was lost earlier.
    pub async fn request(&mut self, command: Command) -> Result<Reply, ClientError> {
        if self.conn.is_none() {
            self.reattach().await?;
        }
        let id = self.next_id;
        self.next_id += 1;
        // Out of its slot while writing: a cancel mid-write drops the
        // connection instead of leaving half a frame on it.
        let Some(mut conn) = self.conn.take() else {
            return Err(ClientError::Disconnected);
        };
        match conn
            .send(&ClientMsg::Request(Request { id, command }))
            .await
        {
            Ok(()) => {}
            Err(FrameError::TooLarge { .. }) => {
                // Refused before writing anything; the connection is intact.
                self.conn = Some(conn);
                return Err(ClientError::TooLarge);
            }
            Err(_) => return Err(ClientError::Disconnected),
        }
        let Self {
            conn: conn_slot,
            mirror,
            queue,
            stale,
            ..
        } = self;
        let conn = conn_slot.insert(conn);
        loop {
            match conn.recv().await {
                Ok(Some(DaemonMsg::Reply(r))) if r.re == Some(id) => {
                    return if r.ok { Ok(r) } else { Err(reply_error(r)) };
                }
                Ok(Some(DaemonMsg::Reply(r))) if r.re.is_none() => {
                    // bad_frame: the Daemon closes this connection.
                    *conn_slot = None;
                    return Err(reply_error(r));
                }
                // Late reply to a request whose caller gave up.
                Ok(Some(DaemonMsg::Reply(_))) => {}
                Ok(Some(DaemonMsg::Event(f))) => on_event(mirror, queue, stale, f),
                Ok(Some(DaemonMsg::Snapshot(_))) => {
                    *conn_slot = None;
                    return Err(ClientError::Protocol("snapshot after attach"));
                }
                Ok(None) | Err(_) => {
                    *conn_slot = None;
                    return Err(ClientError::Disconnected);
                }
            }
        }
    }

    /// Next event or resync. Re-attaches when needed; an `Err` means the
    /// Daemon could not be reached, and the next call tries again.
    pub async fn next_update(&mut self) -> Result<Update, ClientError> {
        loop {
            if let Some(u) = self.queue.pop_front() {
                return Ok(u);
            }
            if self.stale || self.conn.is_none() {
                self.reattach().await?;
                continue;
            }
            let Self {
                conn: conn_slot,
                mirror,
                queue,
                stale,
                ..
            } = self;
            let Some(conn) = conn_slot.as_mut() else {
                continue;
            };
            match conn.recv().await {
                Ok(Some(DaemonMsg::Event(f))) => on_event(mirror, queue, stale, f),
                Ok(Some(DaemonMsg::Reply(_))) => {}
                Ok(Some(DaemonMsg::Snapshot(_))) | Ok(None) | Err(_) => *conn_slot = None,
            }
        }
    }
}
