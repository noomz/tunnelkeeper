//! Daemon socket listener (§C.api, I.api).
//!
//! [`bind`] creates the runtime dir (0750) and the socket (0660), both owned
//! by the `tunnelkeeper` group; file permissions are the only gate. [`serve`]
//! accepts Clients up to [`Limits::max_connections`]. Per connection: peer
//! uid from the socket, `hello` within [`Limits::hello_timeout`], frames
//! bounded both ways, strict per-type schema, stale ids refused, then the
//! command goes to the [`Handler`].
//!
//! Authorization is socket group + peer uid only (V27): [`Caller`] carries
//! no `caps`. A closed connection only detaches its outbox; nothing here can
//! cancel or disconnect a Tunnel (V24). Rejected frames are never logged,
//! only their error kind and size (V7).

use std::fs::{self, DirBuilder};
use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt, chown};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout, timeout_at};
use tunnelkeeper_api::codec::{self, FrameError, read_frame, write_msg};
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{API_VERSION, Command, DaemonMsg, Hello, Reply, Request};
use zeroize::Zeroize;

use crate::hub::Hub;

/// Socket path, both OSes (§C.arch).
pub const SOCKET_PATH: &str = "/var/run/tunnelkeeper/tunnelkeeper.sock";
/// Group that may use the socket (§C.api).
pub const GROUP: &str = "tunnelkeeper";

/// Bounds per §C.api; tests shrink them.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_connections: usize,
    pub queue: usize,
    pub hello_timeout: Duration,
    pub frame_in: usize,
    pub frame_out: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: codec::MAX_CONNECTIONS,
            queue: codec::OUTBOUND_QUEUE,
            hello_timeout: codec::HELLO_TIMEOUT,
            frame_in: codec::CLIENT_FRAME_MAX,
            frame_out: codec::DAEMON_FRAME_MAX,
        }
    }
}

/// Who sent a command. No `caps`: they never grant or deny (V27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    pub conn: u64,
    pub uid: u32,
}

/// Runs commands that passed the listener's checks. `Ok` replies get
/// `re` and `ok: true` set by the listener; only the typed fields matter.
pub trait Handler: Send + Sync + 'static {
    fn handle(
        &self,
        caller: Caller,
        command: Command,
    ) -> impl Future<Output = Result<Reply, ApiError>> + Send;
}

/// Creates the runtime dir and binds the socket, both group `gid`. Replaces
/// a stale socket; refuses any other file at `path`.
pub fn bind(path: &Path, gid: u32) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        DirBuilder::new().recursive(true).mode(0o750).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o750))?;
        chown(dir, None, Some(gid))?;
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    chown(path, None, Some(gid))?;
    Ok(listener)
}

/// Accepts Clients until the listener fails for good.
pub async fn serve<H: Handler>(
    listener: UnixListener,
    hub: Arc<Hub>,
    handler: Arc<H>,
    limits: Limits,
) {
    let live = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // EMFILE and friends pass; do not spin on them.
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if live.load(Ordering::Acquire) >= limits.max_connections {
            tokio::spawn(refuse(stream, limits));
            continue;
        }
        live.fetch_add(1, Ordering::AcqRel);
        let slot = Slot(live.clone());
        let (hub, handler) = (hub.clone(), handler.clone());
        tokio::spawn(async move {
            let _slot = slot;
            Conn::run(stream, &hub, &*handler, limits).await;
        });
    }
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn refuse(mut stream: UnixStream, limits: Limits) {
    tracing::warn!("too many clients; refusing one");
    let reply = DaemonMsg::Reply(Reply::err(None, ApiError::new(ErrorCode::TooManyClients)));
    let _ = timeout(limits.hello_timeout, async {
        let _ = write_msg(&mut stream, &reply, limits.frame_out).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

/// One frame, checked against the schema (§C.api listener rules).
enum Parsed {
    Hello(Hello),
    Request(Request),
    /// Usable `id`, bad shape: `bad_request`, connection stays.
    Invalid {
        id: u64,
        detail: String,
    },
    /// No usable `id` or a bad `hello`: `bad_frame`, then close.
    BadFrame,
}

/// Keys each command may carry besides `type` and `id`.
fn allowed_keys(ty: &str) -> Option<&'static [&'static str]> {
    Some(match ty {
        "connect" => &["profile"],
        "disconnect" => &["tunnel"],
        "answer" => &["prompt", "values"],
        "profile_list" => &[],
        "profile_get" => &["name"],
        "profile_put" => &["name", "toml", "base_rev"],
        "profile_delete" => &["name", "base_rev"],
        "profile_validate" => &["toml"],
        _ => return None,
    })
}

const HELLO_KEYS: [&str; 3] = ["type", "v", "caps"];

fn parse(frame: &[u8]) -> Parsed {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(frame) else {
        return Parsed::BadFrame;
    };
    let ty = obj.get("type").and_then(Value::as_str);
    if ty == Some("hello") {
        if obj.keys().any(|k| !HELLO_KEYS.contains(&k.as_str())) {
            return Parsed::BadFrame;
        }
        return match Hello::deserialize(Value::Object(obj)) {
            Ok(h) => Parsed::Hello(h),
            Err(_) => Parsed::BadFrame,
        };
    }
    let Some(id) = obj.get("id").and_then(Value::as_u64) else {
        return Parsed::BadFrame;
    };
    let invalid = |detail: String| Parsed::Invalid { id, detail };
    let Some(ty) = ty else {
        return invalid("missing type".into());
    };
    let Some(allowed) = allowed_keys(ty) else {
        return invalid(format!("unknown type {ty:?}"));
    };
    if let Some(k) = unknown_key(&obj, allowed) {
        return invalid(format!("unknown key {k:?} for {ty}"));
    }
    match Request::deserialize(Value::Object(obj)) {
        Ok(r) => Parsed::Request(r),
        Err(e) => invalid(e.to_string()),
    }
}

fn unknown_key<'a>(obj: &'a Map<String, Value>, allowed: &[&str]) -> Option<&'a str> {
    obj.keys()
        .map(String::as_str)
        .find(|k| *k != "type" && *k != "id" && !allowed.contains(k))
}

/// Ids name an epoch; refuse malformed and earlier-epoch ones before the
/// Handler sees them (V26).
fn check_ids(command: &Command, epoch: u64) -> Result<(), ApiError> {
    let (id_epoch, missing) = match command {
        Command::Disconnect { tunnel } => (tunnel.epoch(), ErrorCode::NoSuchTunnel),
        Command::Answer { prompt, .. } => (prompt.epoch(), ErrorCode::NoSuchPrompt),
        _ => return Ok(()),
    };
    match id_epoch {
        None => Err(ApiError::new(missing)),
        Some(e) if e != epoch => Err(ApiError::new(ErrorCode::StaleEpoch)),
        Some(_) => Ok(()),
    }
}

fn send(tx: &mpsc::Sender<DaemonMsg>, reply: Reply) -> bool {
    tx.try_send(DaemonMsg::Reply(reply)).is_ok()
}

fn reply_err(re: Option<u64>, code: ErrorCode) -> Reply {
    Reply::err(re, ApiError::new(code))
}

fn bad_request(re: Option<u64>, detail: String) -> Reply {
    let mut e = ApiError::new(ErrorCode::BadRequest);
    e.detail = Some(detail);
    Reply::err(re, e)
}

fn frame_error_kind(e: &FrameError) -> &'static str {
    match e {
        FrameError::Io(_) => "io",
        FrameError::TooLarge { .. } => "too_large",
        FrameError::Truncated => "truncated",
        FrameError::Json(_) => "json",
    }
}

type Reader = BufReader<tokio::net::unix::OwnedReadHalf>;

struct Conn {
    rd: Reader,
    partial: Vec<u8>,
    writer: tokio::task::JoinHandle<()>,
    writer_done: bool,
    frame_in: usize,
    hello_timeout: Duration,
}

/// What reading one frame gave.
enum Read {
    Frame(Vec<u8>),
    /// EOF, I/O error, timeout, or the writer ended (peer gone, or the hub
    /// dropped this Client). Close quietly.
    Gone,
    /// Oversize or torn frame: `bad_frame`, then close.
    Bad,
}

impl Conn {
    async fn run<H: Handler>(stream: UnixStream, hub: &Hub, handler: &H, limits: Limits) {
        let uid = match stream.peer_cred() {
            Ok(cred) => cred.uid(),
            Err(e) => {
                tracing::warn!(error = %e, "no peer credentials; closing");
                return;
            }
        };
        let (rd, wr) = stream.into_split();
        let (tx, rx) = mpsc::channel(limits.queue.max(1));
        let mut conn = Self {
            rd: BufReader::new(rd),
            partial: Vec::new(),
            writer: tokio::spawn(write_loop(wr, rx, limits.frame_out)),
            writer_done: false,
            frame_in: limits.frame_in,
            hello_timeout: limits.hello_timeout,
        };
        let Some(id) = conn.handshake(hub, uid, tx).await else {
            conn.close().await;
            return;
        };
        conn.serve(hub, handler, Caller { conn: id, uid }).await;
        hub.detach(id);
        conn.close().await;
    }

    async fn read(&mut self, deadline: Option<Instant>) -> Read {
        if self.writer_done {
            return Read::Gone;
        }
        let read = read_frame(&mut self.rd, self.frame_in, &mut self.partial);
        let result = tokio::select! {
            r = async {
                match deadline {
                    Some(d) => timeout_at(d, read).await.ok(),
                    None => Some(read.await),
                }
            } => r,
            _ = &mut self.writer => {
                self.writer_done = true;
                return Read::Gone;
            }
        };
        match result {
            None => {
                tracing::debug!("no hello in time; closing");
                Read::Gone
            }
            Some(Ok(Some(frame))) => Read::Frame(frame),
            Some(Ok(None)) | Some(Err(FrameError::Io(_))) => Read::Gone,
            Some(Err(e)) => {
                tracing::debug!(kind = frame_error_kind(&e), "bad frame");
                Read::Bad
            }
        }
    }

    /// Until `hello`: refuses commands, then attaches. `None` = close.
    /// `tx` is dropped on return unless the hub took it.
    async fn handshake(&mut self, hub: &Hub, uid: u32, tx: mpsc::Sender<DaemonMsg>) -> Option<u64> {
        let deadline = Instant::now() + self.hello_timeout;
        loop {
            let frame = match self.read(Some(deadline)).await {
                Read::Frame(f) => f,
                Read::Gone => return None,
                Read::Bad => {
                    send(&tx, reply_err(None, ErrorCode::BadFrame));
                    return None;
                }
            };
            match parse(&frame) {
                Parsed::Hello(h) if h.v == API_VERSION => {
                    return hub.attach(uid, tx, self.writer.abort_handle());
                }
                Parsed::Hello(_) => {
                    send(&tx, reply_err(None, ErrorCode::UnsupportedVersion));
                    return None;
                }
                Parsed::Request(Request { id, .. }) | Parsed::Invalid { id, .. } => {
                    if !send(&tx, reply_err(Some(id), ErrorCode::HelloRequired)) {
                        return None;
                    }
                }
                Parsed::BadFrame => {
                    tracing::debug!(len = frame.len(), "unparseable frame");
                    send(&tx, reply_err(None, ErrorCode::BadFrame));
                    return None;
                }
            }
        }
    }

    async fn serve<H: Handler>(&mut self, hub: &Hub, handler: &H, caller: Caller) {
        loop {
            let mut frame = match self.read(None).await {
                Read::Frame(f) => f,
                Read::Gone => return,
                Read::Bad => {
                    hub.reply(caller.conn, reply_err(None, ErrorCode::BadFrame));
                    return;
                }
            };
            let len = frame.len();
            let parsed = parse(&frame);
            // An `answer` carries secrets in these bytes (V7; best effort).
            frame.zeroize();
            let reply = match parsed {
                Parsed::Hello(_) => bad_request(None, "hello already sent".into()),
                Parsed::Invalid { id, detail } => {
                    tracing::debug!(len, "invalid request");
                    bad_request(Some(id), detail)
                }
                Parsed::BadFrame => {
                    tracing::debug!(len, "unparseable frame");
                    hub.reply(caller.conn, reply_err(None, ErrorCode::BadFrame));
                    return;
                }
                Parsed::Request(Request { id, command }) => {
                    let outcome = match check_ids(&command, hub.epoch()) {
                        Ok(()) => handler.handle(caller, command).await,
                        Err(e) => Err(e),
                    };
                    match outcome {
                        Ok(reply) => Reply {
                            re: Some(id),
                            ok: true,
                            error: None,
                            ..reply
                        },
                        Err(e) => Reply::err(Some(id), e),
                    }
                }
            };
            if !hub.reply(caller.conn, reply) {
                return;
            }
        }
    }

    /// Lets the writer flush what is queued (bounded), then drops the socket.
    async fn close(mut self) {
        if self.writer_done {
            return;
        }
        if timeout(self.hello_timeout, &mut self.writer).await.is_err() {
            self.writer.abort();
        }
    }
}

/// Writes queued messages in order. Ends when every sender is gone (Client
/// detached or dropped) or a write fails.
async fn write_loop(mut wr: OwnedWriteHalf, mut rx: mpsc::Receiver<DaemonMsg>, max: usize) {
    while let Some(msg) = rx.recv().await {
        if let Err(e) = write_msg(&mut wr, &msg, max).await {
            if !matches!(e, FrameError::Io(_)) {
                tracing::warn!(
                    kind = frame_error_kind(&e),
                    "outbound frame refused; closing"
                );
            }
            return;
        }
    }
    let _ = wr.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnelkeeper_api::wire::{AnswerValues, PromptId, TunnelId};

    /// Every command's own encoding passes the allowlist, so a new field
    /// cannot be added to `Command` without updating it.
    #[test]
    fn allowlist_covers_every_command() {
        let full = Some("r1".to_string());
        let commands = [
            Command::Connect {
                profile: "a".into(),
            },
            Command::Disconnect {
                tunnel: TunnelId::new(1, 1),
            },
            Command::Answer {
                prompt: PromptId::new(1, 1),
                values: AnswerValues::default(),
            },
            Command::ProfileList,
            Command::ProfileGet { name: "a".into() },
            Command::ProfilePut {
                name: "a".into(),
                toml: String::new(),
                base_rev: full.clone(),
            },
            Command::ProfileDelete {
                name: "a".into(),
                base_rev: full,
            },
            Command::ProfileValidate {
                toml: String::new(),
            },
        ];
        for command in commands {
            let frame = serde_json::to_vec(&Request {
                id: 7,
                command: command.clone(),
            })
            .unwrap();
            match parse(&frame) {
                Parsed::Request(r) => assert_eq!(r.command, command),
                _ => panic!("refused own encoding of {command:?}"),
            }
        }
    }
}
