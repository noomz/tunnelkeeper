//! Client against a scripted fake Daemon on a Unix socket: handshake, reply
//! matching, events before replies, gap -> resync, EOF -> re-attach, and
//! in-flight requests failing without replay.
#![forbid(unsafe_code)]

use std::path::PathBuf;

use tempfile::TempDir;
use tokio::io::BufReader;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tunnelkeeper_api::codec::{CLIENT_FRAME_MAX, DAEMON_FRAME_MAX, read_msg, write_msg};
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::*;
use tunnelkeeper_api::{Client, ClientError, Update};

struct Fake {
    _dir: TempDir,
    path: PathBuf,
    listener: UnixListener,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tk.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        Self {
            _dir: dir,
            path,
            listener,
        }
    }

    /// Accepts one connection and reads its hello.
    async fn accept(&self) -> Peer {
        let (stream, _) = self.listener.accept().await.expect("accept");
        let mut peer = Peer::new(stream);
        match peer.recv().await {
            Some(ClientMsg::Hello(h)) => assert_eq!(
                h,
                Hello {
                    v: API_VERSION,
                    caps: vec!["saml".into()]
                }
            ),
            other => panic!("expected hello, got {other:?}"),
        }
        peer
    }
}

struct Peer {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    partial: Vec<u8>,
}

impl Peer {
    fn new(s: UnixStream) -> Self {
        let (r, w) = s.into_split();
        Self {
            r: BufReader::new(r),
            w,
            partial: Vec::new(),
        }
    }

    async fn recv(&mut self) -> Option<ClientMsg> {
        read_msg(&mut self.r, CLIENT_FRAME_MAX, &mut self.partial)
            .await
            .expect("frame")
    }

    async fn request(&mut self) -> Request {
        match self.recv().await {
            Some(ClientMsg::Request(r)) => r,
            other => panic!("expected request, got {other:?}"),
        }
    }

    async fn send(&mut self, msg: DaemonMsg) {
        write_msg(&mut self.w, &msg, DAEMON_FRAME_MAX)
            .await
            .expect("send");
    }

    async fn snapshot(&mut self, epoch: u64, seq: u64, conn: u64, prompts: Vec<PromptInfo>) {
        self.send(DaemonMsg::Snapshot(Snapshot {
            api: API_VERSION,
            epoch,
            seq,
            conn,
            uid: 501,
            tunnels: vec![],
            prompts,
            profiles: vec![],
        }))
        .await;
    }

    async fn event(&mut self, seq: u64, event: Event) {
        self.send(DaemonMsg::Event(EventFrame { seq, event })).await;
    }
}

fn tunnel(n: u64, state: TunnelState) -> Event {
    Event::Tunnel(TunnelInfo {
        id: TunnelId::new(1, n),
        profile: "office".into(),
        state,
        engine: Engine::Openconnect,
        gateway: None,
        prompt: None,
        reason: None,
        attempt: None,
        retry_in_s: None,
        profile_outdated: false,
        warnings: vec![],
    })
}

fn caps() -> Vec<String> {
    vec!["saml".into()]
}

#[tokio::test]
async fn client_against_fake_daemon_event_before_reply() {
    let fake = Fake::new();
    let daemon = async {
        let mut p = fake.accept().await;
        p.snapshot(1, 5, 11, vec![]).await;
        let req = p.request().await;
        assert_eq!(
            req.command,
            Command::Connect {
                profile: "office".into()
            }
        );
        // The tunnel event for the new id goes out before the reply.
        p.event(6, tunnel(1, TunnelState::Connecting)).await;
        p.send(DaemonMsg::Reply(Reply {
            tunnel: Some(TunnelId::new(1, 1)),
            ..Reply::ok(req.id)
        }))
        .await;
        let req = p.request().await;
        p.send(DaemonMsg::Reply(Reply::err(
            Some(req.id),
            ApiError::new(ErrorCode::ProfileBusy),
        )))
        .await;
        p
    };
    let client = async {
        let mut c = Client::connect(&fake.path, caps()).await.expect("connect");
        assert_eq!(
            (c.mirror().epoch(), c.mirror().seq(), c.mirror().conn()),
            (1, 5, 11)
        );
        let reply = c
            .request(Command::Connect {
                profile: "office".into(),
            })
            .await
            .expect("reply");
        let id = reply.tunnel.expect("tunnel id");
        assert_eq!(
            c.mirror().tunnel(&id).map(|t| t.state),
            Some(TunnelState::Connecting)
        );
        assert_eq!(
            c.next_update().await.expect("update"),
            Update::Event(tunnel(1, TunnelState::Connecting))
        );
        match c
            .request(Command::Connect {
                profile: "office".into(),
            })
            .await
        {
            Err(ClientError::Api(e)) => assert_eq!(e.code, ErrorCode::ProfileBusy),
            other => panic!("expected profile_busy, got {other:?}"),
        }
    };
    let (_peer, ()) = tokio::join!(daemon, client);
}

#[tokio::test]
async fn client_against_fake_daemon_gap_resyncs() {
    let fake = Fake::new();
    let own = PromptInfo {
        id: PromptId::new(1, 1),
        tunnel: TunnelId::new(1, 1),
        kind: PromptKind::Otp,
        fields: vec![],
        login_url: None,
        saml_server: None,
        gp_stage: None,
        expires_in_s: 100,
        requested_by: Some(11),
    };
    let daemon = async {
        let mut p = fake.accept().await;
        p.snapshot(1, 5, 11, vec![]).await;
        p.event(6, tunnel(1, TunnelState::Connecting)).await;
        p.event(8, tunnel(1, TunnelState::Up)).await; // seq 7 lost
        p.event(9, tunnel(1, TunnelState::Up)).await; // after a gap: ignored
        let mut p2 = fake.accept().await;
        p2.snapshot(1, 9, 12, vec![own.clone()]).await;
        p2.event(10, tunnel(1, TunnelState::NeedsInput)).await;
        (p, p2)
    };
    let client = async {
        let mut c = Client::connect(&fake.path, caps()).await.expect("connect");
        assert_eq!(
            c.next_update().await.expect("u"),
            Update::Event(tunnel(1, TunnelState::Connecting))
        );
        assert_eq!(c.next_update().await.expect("u"), Update::Resynced);
        assert_eq!((c.mirror().seq(), c.mirror().conn()), (9, 12));
        // Prompt raised for this Client's first conn is still its own.
        assert!(c.mirror().is_own(&own));
        assert_eq!(
            c.next_update().await.expect("u"),
            Update::Event(tunnel(1, TunnelState::NeedsInput))
        );
    };
    let (_peers, ()) = tokio::join!(daemon, client);
}

#[tokio::test]
async fn client_against_fake_daemon_eof_reattaches_new_epoch() {
    let fake = Fake::new();
    let daemon = async {
        let mut p = fake.accept().await;
        p.snapshot(1, 5, 11, vec![]).await;
        drop(p); // Daemon restart
        let mut p2 = fake.accept().await;
        p2.snapshot(2, 0, 1, vec![]).await;
        p2
    };
    let client = async {
        let mut c = Client::connect(&fake.path, caps()).await.expect("connect");
        assert_eq!(c.next_update().await.expect("u"), Update::Resynced);
        assert_eq!((c.mirror().epoch(), c.mirror().conns()), (2, &[1][..]));
    };
    let (_peer, ()) = tokio::join!(daemon, client);
}

#[tokio::test]
async fn client_in_flight_request_fails_not_replayed() {
    let fake = Fake::new();
    let daemon = async {
        let mut p = fake.accept().await;
        p.snapshot(1, 5, 11, vec![]).await;
        let req = p.request().await;
        assert!(matches!(req.command, Command::Answer { .. }));
        drop(p); // connection lost before the reply
        let mut p2 = fake.accept().await;
        p2.snapshot(1, 6, 12, vec![]).await;
        // First frame on the new connection is the next command, not the
        // lost answer sent again.
        let req = p2.request().await;
        assert_eq!(req.command, Command::ProfileList);
        p2.send(DaemonMsg::Reply(Reply {
            profiles: Some(vec![]),
            ..Reply::ok(req.id)
        }))
        .await;
        p2
    };
    let client = async {
        let mut c = Client::connect(&fake.path, caps()).await.expect("connect");
        let answer = Command::Answer {
            prompt: PromptId::new(1, 1),
            values: AnswerValues::default(),
        };
        assert!(matches!(
            c.request(answer).await,
            Err(ClientError::Disconnected)
        ));
        let reply = c.request(Command::ProfileList).await.expect("reply");
        assert_eq!(reply.profiles, Some(vec![]));
        assert_eq!(c.next_update().await.expect("u"), Update::Resynced);
        assert_eq!(c.mirror().conns(), [11, 12]);
    };
    let (_peer, ()) = tokio::join!(daemon, client);
}

#[tokio::test]
async fn client_request_cancelled_mid_write_reattaches() {
    let fake = Fake::new();
    let daemon = async {
        let mut p = fake.accept().await;
        p.snapshot(1, 0, 1, vec![]).await;
        // Never read the big request: the client's write stalls.
        let mut p2 = fake.accept().await;
        p2.snapshot(1, 0, 2, vec![]).await;
        // The new connection starts with a whole frame, not a torn one.
        let req = p2.request().await;
        assert_eq!(req.command, Command::ProfileList);
        p2.send(DaemonMsg::Reply(Reply {
            profiles: Some(vec![]),
            ..Reply::ok(req.id)
        }))
        .await;
        (p, p2)
    };
    let client = async {
        let mut c = Client::connect(&fake.path, caps()).await.expect("connect");
        let big = Command::ProfilePut {
            name: "big".into(),
            toml: "#".repeat(512 * 1024),
            base_rev: None,
        };
        tokio::select! {
            biased;
            r = c.request(big) => panic!("write should stall, got {r:?}"),
            () = tokio::task::yield_now() => {}
        }
        c.request(Command::ProfileList).await.expect("reply");
        assert_eq!(c.next_update().await.expect("u"), Update::Resynced);
        assert_eq!(c.mirror().conn(), 2);
    };
    let (_peers, ()) = tokio::join!(daemon, client);
}

#[tokio::test]
async fn client_hello_refused() {
    let fake = Fake::new();
    let daemon = async {
        let mut p = fake.accept().await;
        p.send(DaemonMsg::Reply(Reply::err(
            None,
            ApiError::new(ErrorCode::TooManyClients),
        )))
        .await;
        p
    };
    let client = async {
        match Client::connect(&fake.path, caps()).await {
            Err(ClientError::Api(e)) => assert_eq!(e.code, ErrorCode::TooManyClients),
            Err(e) => panic!("expected too_many_clients, got {e}"),
            Ok(_) => panic!("expected too_many_clients, got a client"),
        }
    };
    let (_peer, ()) = tokio::join!(daemon, client);
}

#[tokio::test]
async fn client_bad_frame_reply_drops_connection() {
    let fake = Fake::new();
    let daemon = async {
        let mut p = fake.accept().await;
        p.snapshot(1, 0, 1, vec![]).await;
        let _ = p.request().await;
        p.send(DaemonMsg::Reply(Reply::err(
            None,
            ApiError::new(ErrorCode::BadFrame),
        )))
        .await;
        drop(p);
        let mut p2 = fake.accept().await;
        p2.snapshot(1, 0, 2, vec![]).await;
        p2
    };
    let client = async {
        let mut c = Client::connect(&fake.path, caps()).await.expect("connect");
        match c.request(Command::ProfileList).await {
            Err(ClientError::Api(e)) => assert_eq!(e.code, ErrorCode::BadFrame),
            other => panic!("expected bad_frame, got {other:?}"),
        }
        assert_eq!(c.next_update().await.expect("u"), Update::Resynced);
        assert_eq!(c.mirror().conn(), 2);
    };
    let (_peer, ()) = tokio::join!(daemon, client);
}
