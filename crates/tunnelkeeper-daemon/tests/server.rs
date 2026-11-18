//! L0: Daemon socket listener (T11). V24 socket_close_no_cancel, V26
//! epoch_seq_rules, V27 caps_grant_nothing, plus §C.api bounds and the
//! listener rules. Runs unprivileged on a socket in a temp dir.
#![forbid(unsafe_code)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tunnelkeeper_api::Client;
use tunnelkeeper_api::codec::read_frame;
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::mirror::{Mirror, Step};
use tunnelkeeper_api::wire::{
    Command, DaemonMsg, Engine, Event, Reply, TunnelId, TunnelInfo, TunnelState,
};
use tunnelkeeper_daemon::epoch;
use tunnelkeeper_daemon::hub::Hub;
use tunnelkeeper_daemon::server::{self, Caller, Handler, Limits};

const WAIT: Duration = Duration::from_secs(5);

fn id_of(flag: &str) -> u32 {
    let out = std::process::Command::new("id").arg(flag).output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn tunnel(id: TunnelId, profile: &str, state: TunnelState) -> TunnelInfo {
    TunnelInfo {
        id,
        profile: profile.into(),
        state,
        engine: Engine::Openvpn2,
        gateway: None,
        prompt: None,
        reason: None,
        attempt: None,
        retry_in_s: None,
        profile_outdated: false,
        warnings: Vec::new(),
    }
}

/// Records every command. `connect` adds a Tunnel, `disconnect` removes it.
struct Fake {
    hub: Arc<Hub>,
    calls: Mutex<Vec<(Caller, Command)>>,
    next: AtomicU64,
}

impl Handler for Fake {
    async fn handle(&self, caller: Caller, command: Command) -> Result<Reply, ApiError> {
        self.calls.lock().unwrap().push((caller, command.clone()));
        match command {
            Command::Connect { profile } => {
                let id = TunnelId::new(self.hub.epoch(), self.next.fetch_add(1, Ordering::SeqCst));
                self.hub.publish(Event::Tunnel(tunnel(
                    id.clone(),
                    &profile,
                    TunnelState::Connecting,
                )));
                Ok(Reply {
                    tunnel: Some(id),
                    ..Reply::default()
                })
            }
            Command::Disconnect { tunnel } => {
                self.hub.publish(Event::TunnelRemoved {
                    id: tunnel,
                    reason: "disconnected".into(),
                });
                Ok(Reply::default())
            }
            Command::ProfileList => Ok(Reply {
                profiles: Some(Vec::new()),
                ..Reply::default()
            }),
            _ => Err(ApiError::new(ErrorCode::NoSuchPrompt)),
        }
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    path: PathBuf,
    hub: Arc<Hub>,
    fake: Arc<Fake>,
}

impl Rig {
    async fn start(epoch: u64, limits: Limits) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/tunnelkeeper.sock");
        let listener = server::bind(&path, id_of("-g")).unwrap();
        let hub = Arc::new(Hub::new(epoch));
        let fake = Arc::new(Fake {
            hub: hub.clone(),
            calls: Mutex::new(Vec::new()),
            next: AtomicU64::new(1),
        });
        tokio::spawn(server::serve(listener, hub.clone(), fake.clone(), limits));
        Self {
            _dir: dir,
            path,
            hub,
            fake,
        }
    }

    fn calls(&self) -> Vec<(Caller, Command)> {
        self.fake.calls.lock().unwrap().clone()
    }

    async fn raw(&self) -> Raw {
        let (r, w) = UnixStream::connect(&self.path).await.unwrap().into_split();
        Raw {
            r: BufReader::new(r),
            w,
            partial: Vec::new(),
        }
    }

    /// Raw connection past `hello`; returns it and its snapshot.
    async fn attached(&self, caps: &[&str]) -> (Raw, Value) {
        let mut raw = self.raw().await;
        raw.send(&json!({"type": "hello", "v": 1, "caps": caps}))
            .await;
        let snap = raw.recv().await.expect("snapshot");
        assert_eq!(snap["type"], "snapshot");
        (raw, snap)
    }
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !f() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

struct Raw {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    partial: Vec<u8>,
}

impl Raw {
    async fn send_line(&mut self, line: &str) {
        self.w.write_all(line.as_bytes()).await.unwrap();
        self.w
            .write_all(
                b"
",
            )
            .await
            .unwrap();
    }

    async fn send(&mut self, v: &Value) {
        self.send_line(&v.to_string()).await;
    }

    /// Next message; `None` = closed (EOF, or reset on Linux).
    async fn recv(&mut self) -> Option<Value> {
        let frame = tokio::time::timeout(WAIT, read_frame(&mut self.r, 4 << 20, &mut self.partial))
            .await
            .expect("timed out reading");
        match frame {
            Ok(Some(f)) => Some(serde_json::from_slice(&f).unwrap()),
            Ok(None) | Err(_) => None,
        }
    }

    /// Next reply, skipping events.
    async fn reply(&mut self) -> Value {
        loop {
            let msg = self.recv().await.expect("connection closed");
            if msg["type"] == "reply" {
                return msg;
            }
        }
    }

    async fn closed(&mut self) {
        while let Some(msg) = self.recv().await {
            assert_ne!(msg["type"], "reply", "unexpected reply before close: {msg}");
        }
    }
}

fn code(reply: &Value) -> &str {
    reply["error"]["code"].as_str().unwrap_or("")
}

// ---- invariants ----

/// V24: closing a Client socket never cancels or disconnects a Tunnel.
#[tokio::test]
async fn socket_close_no_cancel() {
    let rig = Rig::start(3, Limits::default()).await;
    let mut a = Client::connect(&rig.path, Vec::new()).await.unwrap();
    let reply = a
        .request(Command::Connect {
            profile: "work".into(),
        })
        .await
        .unwrap();
    let id = reply.tunnel.expect("tunnel id");
    drop(a);
    until("client A detached", || rig.hub.connections() == 0).await;

    let calls = rig.calls();
    assert_eq!(calls.len(), 1, "close sent a command: {calls:?}");
    assert!(matches!(calls[0].1, Command::Connect { .. }));

    let b = Client::connect(&rig.path, Vec::new()).await.unwrap();
    let t = b.mirror().tunnel(&id).expect("tunnel survived its Client");
    assert_eq!(t.state, TunnelState::Connecting);
}

/// V27: `caps` change nothing; the Handler sees conn + uid only.
#[tokio::test]
async fn caps_grant_nothing() {
    let rig = Rig::start(4, Limits::default()).await;
    let (mut plain, snap_plain) = rig.attached(&[]).await;
    let (mut rich, snap_rich) = rig.attached(&["saml", "admin", "root"]).await;
    assert_eq!(snap_plain["uid"], snap_rich["uid"]);
    assert_eq!(snap_plain["uid"], id_of("-u"));

    let script = [
        json!({"type": "profile_list", "id": 1}),
        json!({"type": "disconnect", "id": 2, "tunnel": "t3.1"}),
        json!({"type": "answer", "id": 3, "prompt": "p4.9", "values": {"password": "x"}}),
        json!({"type": "profile_get", "id": 4, "name": "work"}),
    ];
    for msg in &script {
        plain.send(msg).await;
        rich.send(msg).await;
        assert_eq!(plain.reply().await, rich.reply().await, "differs for {msg}");
    }
    let calls = rig.calls();
    let uid = id_of("-u");
    assert!(calls.iter().all(|(c, _)| c.uid == uid));
    let conns: Vec<u64> = calls.iter().map(|(c, _)| c.conn).collect();
    assert_eq!(conns.len(), 6, "stale disconnect never reaches the Handler");
}

/// V26: earlier-epoch ids refused before the Handler; events `seq`
/// strictly rising; snapshot + subscribe atomic under concurrent publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epoch_seq_rules() {
    let rig = Rig::start(7, Limits::default()).await;
    let (mut raw, snap) = rig.attached(&[]).await;
    assert_eq!(snap["epoch"], 7);
    for (msg, want) in [
        (
            json!({"type": "disconnect", "id": 1, "tunnel": "t6.1"}),
            "stale_epoch",
        ),
        (
            json!({"type": "answer", "id": 2, "prompt": "p6.1", "values": {}}),
            "stale_epoch",
        ),
        (
            json!({"type": "disconnect", "id": 3, "tunnel": "nonsense"}),
            "no_such_tunnel",
        ),
        (
            json!({"type": "answer", "id": 4, "prompt": "t7.1", "values": {}}),
            "no_such_prompt",
        ),
    ] {
        raw.send(&msg).await;
        let reply = raw.reply().await;
        assert_eq!(reply["re"], msg["id"]);
        assert_eq!(code(&reply), want, "{msg}");
    }
    assert!(
        rig.calls().is_empty(),
        "stale or malformed id reached the Handler"
    );

    const EVENTS: u64 = 600;
    let hub = rig.hub.clone();
    let publisher = tokio::spawn(async move {
        for n in 1..=EVENTS {
            let id = TunnelId::new(7, n % 5);
            hub.publish(Event::Tunnel(tunnel(id, "p", TunnelState::Up)));
            if n % 50 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });
    let mut watchers = Vec::new();
    for i in 0..12u64 {
        let path = rig.path.clone();
        watchers.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_micros(i * 300)).await;
            watch(&path, EVENTS).await
        }));
    }
    publisher.await.unwrap();
    let mut finals = Vec::new();
    for w in watchers {
        finals.push(w.await.unwrap());
    }
    assert!(
        finals.windows(2).all(|w| w[0] == w[1]),
        "Clients ended with different state"
    );
}

/// Attaches, then folds events until `seq == last`; any gap or repeat
/// fails. Returns the final Tunnel list.
async fn watch(path: &Path, last: u64) -> Vec<TunnelInfo> {
    let (r, w) = UnixStream::connect(path).await.unwrap().into_split();
    let mut raw = Raw {
        r: BufReader::new(r),
        w,
        partial: Vec::new(),
    };
    raw.send(&json!({"type": "hello", "v": 1})).await;
    let DaemonMsg::Snapshot(snap) = serde_json::from_value(raw.recv().await.unwrap()).unwrap()
    else {
        panic!("first message is not the snapshot");
    };
    let mut mirror = Mirror::new(snap);
    while mirror.seq() < last {
        let msg = raw.recv().await.expect("closed early");
        let DaemonMsg::Event(frame) = serde_json::from_value(msg).unwrap() else {
            panic!("expected an event");
        };
        assert_eq!(
            mirror.apply(&frame),
            Step::Applied,
            "seq gap or repeat at {}",
            frame.seq
        );
    }
    mirror.tunnels().cloned().collect()
}

// ---- handshake and listener rules ----

#[tokio::test]
async fn command_before_hello_refused() {
    let rig = Rig::start(1, Limits::default()).await;
    let mut raw = rig.raw().await;
    raw.send(&json!({"type": "profile_list", "id": 9})).await;
    let reply = raw.reply().await;
    assert_eq!(
        (reply["re"].as_u64(), code(&reply)),
        (Some(9), "hello_required")
    );
    raw.send(&json!({"type": "hello", "v": 1})).await;
    assert_eq!(raw.recv().await.unwrap()["type"], "snapshot");
    assert!(rig.calls().is_empty());
}

#[tokio::test]
async fn unsupported_version_closes() {
    let rig = Rig::start(1, Limits::default()).await;
    let mut raw = rig.raw().await;
    raw.send(&json!({"type": "hello", "v": 2})).await;
    let reply = raw.reply().await;
    assert_eq!(
        (reply["re"].clone(), code(&reply)),
        (Value::Null, "unsupported_version")
    );
    raw.closed().await;
}

#[tokio::test]
async fn bad_hello_is_bad_frame() {
    let rig = Rig::start(1, Limits::default()).await;
    let mut raw = rig.raw().await;
    raw.send(&json!({"type": "hello", "v": 1, "admin": true}))
        .await;
    let reply = raw.reply().await;
    assert_eq!(
        (reply["re"].clone(), code(&reply)),
        (Value::Null, "bad_frame")
    );
    raw.closed().await;
}

#[tokio::test]
async fn hello_timeout_closes() {
    let limits = Limits {
        hello_timeout: Duration::from_millis(200),
        ..Limits::default()
    };
    let rig = Rig::start(1, limits).await;
    let mut raw = rig.raw().await;
    raw.closed().await;
}

#[tokio::test]
async fn strict_schema_is_bad_request() {
    let rig = Rig::start(1, Limits::default()).await;
    let (mut raw, _) = rig.attached(&[]).await;
    for msg in [
        json!({"type": "connect", "id": 1, "profile": "a", "remember": true}),
        json!({"type": "forget", "id": 2, "profile": "a"}),
        json!({"type": "connect", "id": 3, "profile": 5}),
        json!({"id": 4}),
    ] {
        raw.send(&msg).await;
        let reply = raw.reply().await;
        assert_eq!(reply["re"], msg["id"]);
        assert_eq!(code(&reply), "bad_request", "{msg}");
        assert!(reply["error"]["detail"].is_string());
    }
    raw.send(&json!({"type": "hello", "v": 1})).await;
    let reply = raw.reply().await;
    assert_eq!(
        (reply["re"].clone(), code(&reply)),
        (Value::Null, "bad_request")
    );
    raw.send(&json!({"type": "profile_list", "id": 5})).await;
    let reply = raw.reply().await;
    assert_eq!(
        (reply["re"].as_u64(), reply["ok"].as_bool()),
        (Some(5), Some(true))
    );
    assert_eq!(
        rig.calls().len(),
        1,
        "only the valid command reached the Handler"
    );
}

#[tokio::test]
async fn frame_without_id_is_bad_frame() {
    let rig = Rig::start(1, Limits::default()).await;
    for line in [r#"{"type":"connect","profile":"a"}"#, "not json", "[1,2]"] {
        let (mut raw, _) = rig.attached(&[]).await;
        raw.send_line(line).await;
        let reply = raw.reply().await;
        assert_eq!(
            (reply["re"].clone(), code(&reply)),
            (Value::Null, "bad_frame"),
            "{line}"
        );
        raw.closed().await;
    }
}

#[tokio::test]
async fn oversize_frame_is_bad_frame() {
    let limits = Limits {
        frame_in: 1024,
        ..Limits::default()
    };
    let rig = Rig::start(1, limits).await;
    let (raw, _) = rig.attached(&[]).await;
    let Raw { r, mut w, partial } = raw;
    // The Daemon stops reading mid-frame; the write may block or fail.
    tokio::spawn(async move {
        let _ = w.write_all(&vec![b'x'; 64 * 1024]).await;
        tokio::time::sleep(WAIT).await;
    });
    let mut raw_r = Raw {
        r,
        w: UnixStream::pair().unwrap().0.into_split().1,
        partial,
    };
    let reply = raw_r.reply().await;
    assert_eq!(
        (reply["re"].clone(), code(&reply)),
        (Value::Null, "bad_frame")
    );
    raw_r.closed().await;
}

#[tokio::test]
async fn too_many_clients_refused() {
    let limits = Limits {
        max_connections: 2,
        ..Limits::default()
    };
    let rig = Rig::start(1, limits).await;
    let (a, _) = rig.attached(&[]).await;
    let (_b, _) = rig.attached(&[]).await;
    let mut c = rig.raw().await;
    let reply = c.reply().await;
    assert_eq!(
        (reply["re"].clone(), code(&reply)),
        (Value::Null, "too_many_clients")
    );
    c.closed().await;

    drop(a);
    until("slot freed", || rig.hub.connections() == 1).await;
    // The slot is released when the connection task ends, just after detach.
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let mut d = rig.raw().await;
        d.send(&json!({"type": "hello", "v": 1})).await;
        match d.recv().await {
            Some(m) if m["type"] == "snapshot" => break,
            _ => assert!(tokio::time::Instant::now() < deadline, "slot never freed"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A Client that stops reading overflows its queue and is dropped: its
/// socket closes and its connection slot is freed, even while the writer
/// is stuck on a full socket buffer.
#[tokio::test]
async fn slow_client_dropped() {
    let limits = Limits {
        max_connections: 1,
        queue: 4,
        ..Limits::default()
    };
    let rig = Rig::start(1, limits).await;
    // Never read from `stalled` until the end: it must stay stalled.
    let (stalled, _) = rig.attached(&[]).await;
    let big = "g".repeat(256 * 1024);
    let mut n = 0;
    until("stalled client dropped from the hub", || {
        n += 1;
        let mut t = tunnel(TunnelId::new(1, n), "p", TunnelState::Up);
        t.gateway = Some(big.clone());
        rig.hub.publish(Event::Tunnel(t));
        rig.hub.connections() == 0
    })
    .await;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let mut d = rig.raw().await;
        d.send(&json!({"type": "hello", "v": 1})).await;
        match d.recv().await {
            Some(m) if m["type"] == "snapshot" => break,
            _ => assert!(
                tokio::time::Instant::now() < deadline,
                "slot of the dropped Client never freed"
            ),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(stalled);
}

// ---- socket and epoch files ----

#[tokio::test]
async fn socket_mode_and_group() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run/tunnelkeeper.sock");
    let gid = id_of("-g");
    let first = server::bind(&path, gid).unwrap();
    let run = std::fs::metadata(path.parent().unwrap()).unwrap();
    let sock = std::fs::symlink_metadata(&path).unwrap();
    assert_eq!(run.permissions().mode() & 0o7777, 0o750);
    assert_eq!(sock.permissions().mode() & 0o7777, 0o660);
    assert_eq!((run.gid(), sock.gid()), (gid, gid));

    drop(first);
    server::bind(&path, gid).expect("stale socket replaced");

    let file = dir.path().join("run/not-a-socket");
    std::fs::write(&file, "keep").unwrap();
    assert!(server::bind(&file, gid).is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep");
}

#[test]
fn epoch_never_repeats() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    assert_eq!(epoch::bump(&state).unwrap(), 1);
    assert_eq!(epoch::bump(&state).unwrap(), 2);
    let file = state.join(epoch::FILE);
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "2
"
    );
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    for bad in [
        "",
        "2",
        "x
",
        "-1
",
        "18446744073709551615
",
    ] {
        std::fs::write(&file, bad).unwrap();
        assert!(epoch::bump(&state).is_err(), "accepted {bad:?}");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            bad,
            "rewrote corrupt file"
        );
    }
}
