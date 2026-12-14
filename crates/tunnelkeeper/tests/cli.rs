//! L0: the CLI binary against a scripted fake Daemon on a Unix socket
//! (T26, I.cli). V24 at the Client end: Ctrl-C detaches without sending
//! `disconnect`. Prompts: only the CLI's own `requested_by`, re-asked on
//! `answer_invalid`, secrets never echoed to output (V6).
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command as Proc};
use tunnelkeeper_api::codec::{CLIENT_FRAME_MAX, DAEMON_FRAME_MAX, read_msg, write_msg};
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::*;

const EXE: &str = env!("CARGO_BIN_EXE_tunnelkeeper");
const WAIT: Duration = Duration::from_secs(20);
const OVPN: &str = "version = 1\nprotocol = \"openvpn\"\n[openvpn]\nconfig = '''\nclient\ndev tun\nremote vpn.example.com 1194\n'''\n";

struct Fake {
    dir: TempDir,
    path: PathBuf,
    listener: UnixListener,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tk.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        Self {
            dir,
            path,
            listener,
        }
    }

    /// Accepts one Client, reads its hello, sends `snapshot`.
    async fn accept(&self, snapshot: Snapshot) -> Peer {
        let (stream, _) = tokio::time::timeout(WAIT, self.listener.accept())
            .await
            .expect("CLI never connected")
            .expect("accept");
        let mut peer = Peer::new(stream);
        match peer.recv().await {
            Some(ClientMsg::Hello(h)) => assert_eq!(h.v, API_VERSION),
            other => panic!("expected hello, got {other:?}"),
        }
        peer.send(DaemonMsg::Snapshot(snapshot)).await;
        peer
    }

    fn cli(&self, args: &[&str]) -> Proc {
        cli_at(&self.path, args)
    }
}

fn cli_at(socket: &Path, args: &[&str]) -> Proc {
    let mut c = Proc::new(EXE);
    c.args(args)
        .env("TUNNELKEEPER_SOCKET", socket)
        // Never a real keychain; keychain tests switch to a file store.
        .env("TUNNELKEEPER_KEYCHAIN", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    c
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
        tokio::time::timeout(
            WAIT,
            read_msg(&mut self.r, CLIENT_FRAME_MAX, &mut self.partial),
        )
        .await
        .expect("CLI went quiet")
        .ok()
        .flatten()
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

    async fn reply(&mut self, r: Reply) {
        self.send(DaemonMsg::Reply(r)).await;
    }

    async fn event(&mut self, seq: u64, event: Event) {
        self.send(DaemonMsg::Event(EventFrame { seq, event })).await;
    }
}

fn snapshot(conn: u64, tunnels: Vec<TunnelInfo>, prompts: Vec<PromptInfo>) -> Snapshot {
    Snapshot {
        api: API_VERSION,
        epoch: 1,
        seq: 0,
        conn,
        uid: 501,
        tunnels,
        prompts,
        profiles: vec![],
    }
}

fn tunnel(n: u64, state: TunnelState) -> TunnelInfo {
    TunnelInfo {
        id: TunnelId::new(1, n),
        profile: "office".into(),
        state,
        engine: Engine::Openvpn2,
        gateway: None,
        prompt: None,
        reason: None,
        attempt: None,
        retry_in_s: None,
        profile_outdated: false,
        warnings: vec![],
    }
}

fn field(name: &str, secret: bool) -> PromptField {
    PromptField {
        name: name.into(),
        label: Some(name.into()),
        secret,
        one_time: false,
        blob: false,
    }
}

fn password_prompt(n: u64, requested_by: u64) -> PromptInfo {
    PromptInfo {
        id: PromptId::new(1, n),
        tunnel: TunnelId::new(1, 1),
        kind: PromptKind::Password,
        fields: vec![field("username", false), field("password", true)],
        login_url: None,
        saml_server: None,
        gp_stage: None,
        expires_in_s: 120,
        requested_by: Some(requested_by),
    }
}

fn connect_reply(id: u64) -> Reply {
    Reply {
        tunnel: Some(TunnelId::new(1, 1)),
        ..Reply::ok(id)
    }
}

async fn expect_connect(peer: &mut Peer) {
    let req = peer.request().await;
    assert_eq!(
        req.command,
        Command::Connect {
            profile: "office".into()
        }
    );
    peer.reply(connect_reply(req.id)).await;
}

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

async fn finish(mut child: Child) -> Out {
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut o = child.stdout.take().unwrap();
    // A test that read stderr itself took the pipe already.
    let e = child.stderr.take();
    let (st, _, _) = tokio::time::timeout(WAIT, async {
        tokio::join!(child.wait(), o.read_to_string(&mut stdout), async {
            if let Some(mut e) = e {
                let _ = e.read_to_string(&mut stderr).await;
            }
        })
    })
    .await
    .expect("CLI did not exit");
    Out {
        code: st.unwrap().code(),
        stdout,
        stderr,
    }
}

async fn run(mut cmd: Proc) -> Out {
    finish(cmd.spawn().expect("spawn")).await
}

/// V24, T59: Ctrl-C is handled from the moment `connect` prints
/// "connecting to", whatever order the first `select!` polled in. The
/// reply is queued before the request (a fast Daemon), so the request ends on
/// its first poll; then a saved answer keeps the CLI waiting on the Daemon,
/// and SIGINT lands there. Repeated: `select!` branch order is random.
#[tokio::test]
async fn ctrl_c_while_answering_after_instant_reply_detaches() {
    for round in 0..16 {
        let fake = Fake::new();
        let kc = Kc::new(&[
            ("office/username", "alice", false),
            ("office/password", "pw", false),
        ]);
        let mut child = kc.cli(&fake, &["connect", "office"]).spawn().unwrap();
        drop(child.stdin.take());
        let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
        // Request ids start at 1: event + reply wait before the request.
        peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
        peer.reply(connect_reply(1)).await;
        let req = peer.request().await;
        assert_eq!(req.id, 1);
        let answer = peer.request().await;
        assert!(
            matches!(answer.command, Command::Answer { .. }),
            "{answer:?}"
        );
        // The CLI now waits for this reply.
        let pid = nix::unistd::Pid::from_raw(child.id().unwrap() as i32);
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGINT).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // A killed CLI has closed the socket: the write may fail.
        let _ = write_msg(
            &mut peer.w,
            &DaemonMsg::Reply(Reply::ok(answer.id)),
            DAEMON_FRAME_MAX,
        )
        .await;
        let out = finish(child).await;
        assert_eq!(out.code, Some(130), "round {round}: {}", out.stdout);
        assert!(
            out.stdout.contains("t1.1 detached"),
            "round {round}: {}",
            out.stdout
        );
        assert_eq!(peer.recv().await, None, "round {round}: no disconnect");
    }
}

/// V24 (Client end): Ctrl-C closes the socket, sends no `disconnect`, and
/// prints the id with the line that would stop the Tunnel.
#[tokio::test]
async fn ctrl_c_detaches_without_disconnect() {
    let fake = Fake::new();
    let mut child = fake.cli(&["connect", "office"]).spawn().unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Tunnel(tunnel(1, TunnelState::Connecting)))
        .await;
    let mut err = BufReader::new(child.stderr.take().unwrap()).lines();
    loop {
        let line = tokio::time::timeout(WAIT, err.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("stderr line");
        if line.contains("t1.1: connecting to office") {
            break;
        }
    }
    let pid = nix::unistd::Pid::from_raw(child.id().unwrap() as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGINT).unwrap();
    let out = finish(child).await;
    assert_eq!(out.code, Some(130), "{}", out.stdout);
    assert!(out.stdout.contains("t1.1 detached"), "{}", out.stdout);
    assert!(
        out.stdout.contains("tunnelkeeper disconnect t1.1"),
        "{}",
        out.stdout
    );
    // EOF and nothing else: no `disconnect` was sent.
    assert_eq!(peer.recv().await, None);
}

/// Only the prompt this CLI's `connect` raised is answered; `answer_invalid`
/// asks again; exit 0 at `up`; secrets never appear in output (V6).
#[tokio::test]
async fn answers_own_prompts_only() {
    let fake = Fake::new();
    let mut child = fake.cli(&["connect", "office"]).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"alice\ns3cr3t-one\nalice\ns3cr3t-two\n")
        .await
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Tunnel(tunnel(1, TunnelState::NeedsInput)))
        .await;
    // Another Client's prompt first: must stay unanswered.
    peer.event(2, Event::Prompt(password_prompt(1, 99))).await;
    peer.event(3, Event::Prompt(password_prompt(2, 7))).await;

    let values = |r: &Request| match &r.command {
        Command::Answer { prompt, values } => (prompt.clone(), values.0.clone()),
        other => panic!("expected answer, got {other:?}"),
    };
    let first = peer.request().await;
    let (prompt, v) = values(&first);
    assert_eq!(prompt, PromptId::new(1, 2));
    assert_eq!(v["username"], "alice");
    assert_eq!(v["password"], "s3cr3t-one");
    let mut invalid = ApiError::new(ErrorCode::AnswerInvalid);
    invalid.errors = vec!["password: bad".into()];
    peer.reply(Reply::err(Some(first.id), invalid)).await;

    let second = peer.request().await;
    let (prompt, v) = values(&second);
    assert_eq!(prompt, PromptId::new(1, 2));
    assert_eq!(v["password"], "s3cr3t-two");
    peer.reply(Reply::ok(second.id)).await;
    peer.event(
        4,
        Event::PromptClosed {
            id: PromptId::new(1, 2),
            outcome: PromptOutcome::Answered,
            by: Some(7),
        },
    )
    .await;
    let mut up = tunnel(1, TunnelState::Up);
    up.gateway = Some("gw.example.com".into());
    peer.event(5, Event::Tunnel(up)).await;

    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}\n{}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("t1.1 up: office via gw.example.com"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("tunnelkeeper disconnect t1.1"),
        "{}",
        out.stdout
    );
    assert!(out.stderr.contains("password: bad"), "{}", out.stderr);
    for s in ["s3cr3t-one", "s3cr3t-two"] {
        assert!(
            !out.stdout.contains(s) && !out.stderr.contains(s),
            "secret in output"
        );
    }
    // Nothing more: the other Client's prompt was never answered.
    assert_eq!(peer.recv().await, None);
}

#[tokio::test]
async fn failed_tunnel_exits_nonzero_with_reason() {
    let fake = Fake::new();
    let child = fake.cli(&["connect", "office"]).spawn().unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    let mut failed = tunnel(1, TunnelState::Failed);
    failed.reason = Some(FailReason::AuthFailed);
    peer.event(1, Event::Tunnel(failed)).await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(1));
    assert!(
        out.stderr.contains("t1.1: failed: auth_failed"),
        "{}",
        out.stderr
    );
}

#[tokio::test]
async fn connect_refused_by_daemon() {
    let fake = Fake::new();
    let child = fake.cli(&["connect", "office"]).spawn().unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    let req = peer.request().await;
    peer.reply(Reply::err(
        Some(req.id),
        ApiError::new(ErrorCode::ProfileBusy),
    ))
    .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(1));
    assert!(out.stderr.contains("profile_busy"), "{}", out.stderr);
}

#[tokio::test]
async fn status_table_and_json() {
    let mut failed = tunnel(1, TunnelState::Failed);
    failed.reason = Some(FailReason::AuthFailed);
    let mut retry = tunnel(2, TunnelState::Reconnecting);
    retry.profile = "lab".into();
    retry.attempt = Some(2);
    retry.retry_in_s = Some(8);
    let mut input = tunnel(3, TunnelState::NeedsInput);
    input.profile = "corp".into();
    input.prompt = Some(PromptId::new(1, 9));
    let mut otp = password_prompt(9, 1);
    otp.kind = PromptKind::Otp;
    otp.tunnel = TunnelId::new(1, 3);
    let tunnels = vec![failed, retry, input];

    let fake = Fake::new();
    let snap = snapshot(1, tunnels.clone(), vec![otp]);
    let table = async {
        let child = fake.cli(&["status"]).spawn().unwrap();
        let _peer = fake.accept(snap.clone()).await;
        finish(child).await
    }
    .await;
    assert_eq!(table.code, Some(0), "{}", table.stderr);
    let lines: Vec<&str> = table.stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{}", table.stdout);
    assert!(
        lines[0].starts_with("ID") && lines[0].contains("PROFILE") && lines[0].ends_with("DETAIL")
    );
    assert!(
        lines[1].contains("t1.1")
            && lines[1].contains("failed")
            && lines[1].ends_with("auth_failed")
    );
    assert!(lines[2].contains("reconnecting") && lines[2].ends_with("attempt 2, retry in 8s"));
    assert!(lines[3].contains("needs_input") && lines[3].ends_with("needs otp"));

    let json = async {
        let child = fake.cli(&["status", "--json"]).spawn().unwrap();
        let _peer = fake.accept(snap.clone()).await;
        finish(child).await
    }
    .await;
    assert_eq!(json.code, Some(0));
    let parsed: Vec<TunnelInfo> = serde_json::from_str(&json.stdout).expect("json array");
    assert_eq!(parsed, tunnels);
}

/// Daemon unreachable → non-zero exit + hint (I.cli).
#[tokio::test]
async fn unreachable_daemon_hint() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(cli_at(&dir.path().join("none.sock"), &["status"])).await;
    assert_eq!(out.code, Some(3));
    let hint = if cfg!(target_os = "macos") {
        "open Tunnelkeeper.app"
    } else {
        "systemctl start tunnelkeeper"
    };
    assert!(out.stderr.contains(hint), "{}", out.stderr);
}

fn editor_script(dir: &Path) -> PathBuf {
    let path = dir.join("editor.sh");
    std::fs::write(
        &path,
        "#!/bin/sh\nn=$(cat \"$COUNT\" 2>/dev/null || echo 0)\nn=$((n+1))\necho $n > \"$COUNT\"\nif [ $n = 1 ]; then printf 'version = 1\\nprotocol = \"nope\"\\n' > \"$1\"; else printf '%s' \"$GOOD\" > \"$1\"; fi\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

const OVPN_EDITED: &str = "version = 1\nprotocol = \"openvpn\"\n[openvpn]\nconfig = '''\nclient\ndev tun\nremote vpn2.example.com 1194\n'''\n";

async fn edit_session(conflict: bool) -> (Out, String) {
    let fake = Fake::new();
    let editor = editor_script(fake.dir.path());
    let count = fake.dir.path().join("count");
    let mut cmd = fake.cli(&["profile", "edit", "office"]);
    cmd.env("VISUAL", &editor)
        .env("COUNT", &count)
        .env("GOOD", OVPN_EDITED);
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"e\n").await.unwrap();
    let mut peer = fake.accept(snapshot(1, vec![], vec![])).await;
    let get = peer.request().await;
    assert_eq!(
        get.command,
        Command::ProfileGet {
            name: "office".into()
        }
    );
    peer.reply(Reply {
        toml: Some(OVPN.into()),
        rev: Some("r1".into()),
        ..Reply::ok(get.id)
    })
    .await;
    // The invalid first edit never reaches the Daemon.
    let put = peer.request().await;
    assert_eq!(
        put.command,
        Command::ProfilePut {
            name: "office".into(),
            toml: OVPN_EDITED.into(),
            base_rev: Some("r1".into()),
        }
    );
    let reply = if conflict {
        Reply::err(Some(put.id), ApiError::new(ErrorCode::ProfileConflict))
    } else {
        Reply {
            rev: Some("r2".into()),
            ..Reply::ok(put.id)
        }
    };
    peer.reply(reply).await;
    let out = finish(child).await;
    let edits = std::fs::read_to_string(&count).unwrap();
    (out, edits)
}

#[tokio::test]
async fn edit_visudo_reedits_invalid_then_saves_with_base_rev() {
    let (out, edits) = edit_session(false).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(edits.trim(), "2");
    assert!(
        out.stderr.contains("protocol"),
        "validation errors shown: {}",
        out.stderr
    );
    assert!(out.stderr.contains("office: saved"), "{}", out.stderr);
}

#[tokio::test]
async fn edit_conflict_keeps_copy() {
    let (out, _) = edit_session(true).await;
    assert_eq!(out.code, Some(1));
    let kept = out
        .stderr
        .lines()
        .find_map(|l| l.strip_prefix("Your copy: "))
        .expect("kept path printed");
    assert_eq!(std::fs::read_to_string(kept).unwrap(), OVPN_EDITED);
    std::fs::remove_file(kept).unwrap();
}

#[tokio::test]
async fn profile_add_globalprotect() {
    let fake = Fake::new();
    let child = fake
        .cli(&[
            "profile",
            "add",
            "corp",
            "--protocol",
            "globalprotect",
            "--portal",
            "https://portal.example.com/global-protect",
        ])
        .spawn()
        .unwrap();
    let mut peer = fake.accept(snapshot(1, vec![], vec![])).await;
    let put = peer.request().await;
    let Command::ProfilePut {
        name,
        toml,
        base_rev,
    } = &put.command
    else {
        panic!("expected put, got {:?}", put.command);
    };
    assert_eq!((name.as_str(), base_rev), ("corp", &None), "create-only");
    tunnelkeeper_profile::validate(toml).expect("valid GP Profile");
    assert!(toml.contains("portal = \"https://portal.example.com/global-protect\""));
    peer.reply(Reply::ok(put.id)).await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);

    // Bad name: refused locally, the Daemon is never asked.
    let dir = tempfile::tempdir().unwrap();
    let out = run(cli_at(
        &dir.path().join("none.sock"),
        &[
            "profile",
            "add",
            "Bad Name",
            "--protocol",
            "globalprotect",
            "--portal",
            "portal.example.com",
        ],
    ))
    .await;
    assert_eq!(out.code, Some(1));
    assert!(out.stderr.contains("name:"), "{}", out.stderr);
}

/// `import --print` and `validate` work without a Daemon (I.cli, §C.profile).
#[tokio::test]
async fn import_print_and_validate_offline() {
    let dir = tempfile::tempdir().unwrap();
    let none = dir.path().join("none.sock");
    let ovpn = dir.path().join("office.ovpn");
    std::fs::write(&ovpn, "client\ndev tun\nremote vpn.example.com 1194\n").unwrap();
    let out = run(cli_at(
        &none,
        &["profile", "import", ovpn.to_str().unwrap(), "--print"],
    ))
    .await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    tunnelkeeper_profile::validate(&out.stdout).expect("printed TOML valid");

    let good = dir.path().join("good.toml");
    std::fs::write(&good, OVPN).unwrap();
    let out = run(cli_at(
        &none,
        &["profile", "validate", good.to_str().unwrap()],
    ))
    .await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let bad = dir.path().join("bad.toml");
    std::fs::write(
        &bad,
        "version = 1\nprotocol = \"openvpn\"\nusername = \"alice\"\n",
    )
    .unwrap();
    let out = run(cli_at(
        &none,
        &["profile", "validate", bad.to_str().unwrap()],
    ))
    .await;
    assert_eq!(out.code, Some(1));
    assert!(out.stderr.contains("username"), "{}", out.stderr);
}

/// Collects a child's stderr lines as they come.
fn collect_stderr(child: &mut Child) -> std::sync::Arc<std::sync::Mutex<String>> {
    let buf = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let b = buf.clone();
    tokio::spawn(async move {
        while let Ok(Some(l)) = lines.next_line().await {
            let mut s = b.lock().unwrap();
            s.push_str(&l);
            s.push('\n');
        }
    });
    buf
}

async fn wait_for(buf: &std::sync::Mutex<String>, needle: &str) {
    tokio::time::timeout(WAIT, async {
        while !buf.lock().unwrap().contains(needle) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("stderr never showed {needle:?}: {}", buf.lock().unwrap()));
}

/// A prompt that closes mid-read leaves that read pending; the next prompt
/// waits until its line came back and was dropped, so that line never
/// answers it (and a secret is never typed into an echoing read).
#[tokio::test]
async fn closed_prompt_read_never_answers_next_prompt() {
    let fake = Fake::new();
    let mut child = fake.cli(&["connect", "office"]).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let err = collect_stderr(&mut child);
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    let mut otp = password_prompt(1, 7);
    otp.kind = PromptKind::Otp;
    otp.fields = vec![field("code", false)];
    peer.event(1, Event::Prompt(otp)).await;
    wait_for(&err, "one-time code needed").await;
    peer.event(
        2,
        Event::PromptClosed {
            id: PromptId::new(1, 1),
            outcome: PromptOutcome::Answered,
            by: Some(99),
        },
    )
    .await;
    peer.event(3, Event::Prompt(password_prompt(2, 7))).await;
    wait_for(&err, "press Enter to continue").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !err.lock().unwrap().contains("password needed"),
        "shown too early"
    );
    stdin.write_all(b"typed-for-old-prompt\n").await.unwrap();
    wait_for(&err, "password needed").await;
    stdin.write_all(b"alice\nsecret-two\n").await.unwrap();
    let req = peer.request().await;
    let Command::Answer { prompt, values } = &req.command else {
        panic!("expected answer, got {:?}", req.command);
    };
    assert_eq!(prompt, &PromptId::new(1, 2));
    assert_eq!(values.0["username"], "alice");
    assert_eq!(values.0["password"], "secret-two");
    peer.reply(Reply::ok(req.id)).await;
    peer.event(4, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0));
    assert_eq!(peer.recv().await, None);
}

/// V32 (Client check): a SAML `login_url` that is not https is refused;
/// no answer is ever sent.
#[tokio::test]
async fn saml_non_https_never_answered() {
    let fake = Fake::new();
    let mut child = fake.cli(&["connect", "office"]).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"SVPNCOOKIE=v\n")
        .await
        .unwrap();
    let err = collect_stderr(&mut child);
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    let saml = PromptInfo {
        id: PromptId::new(1, 1),
        tunnel: TunnelId::new(1, 1),
        kind: PromptKind::Saml,
        fields: vec![field("cookie", true)],
        login_url: Some("http://gw.example.com/remote/saml/start".into()),
        saml_server: None,
        gp_stage: None,
        expires_in_s: 300,
        requested_by: Some(7),
    };
    peer.event(1, Event::Prompt(saml)).await;
    wait_for(&err, "not https").await;
    let mut failed = tunnel(1, TunnelState::Failed);
    failed.reason = Some(FailReason::AuthNeeded);
    peer.event(2, Event::Tunnel(failed)).await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(1));
    assert_eq!(peer.recv().await, None, "no answer sent");
}

// ---- Saved credentials (T27, V33, §C.secret) ----
//
// The debug build's file store (`TUNNELKEEPER_KEYCHAIN=file:<path>`) stands
// in for the keychain; stdin is a pipe, so the save question never shows
// and nothing is saved without `--save` (B25).

struct Kc {
    _dir: TempDir,
    path: PathBuf,
}

impl Kc {
    fn new(items: &[(&str, &str, bool)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kc.json");
        if !items.is_empty() {
            let m: serde_json::Map<String, serde_json::Value> = items
                .iter()
                .map(|(k, v, s)| ((*k).to_owned(), serde_json::json!({"value": v, "stale": s})))
                .collect();
            std::fs::write(&path, serde_json::to_vec(&m).unwrap()).unwrap();
        }
        Self { _dir: dir, path }
    }

    /// (key, value, stale), sorted.
    fn items(&self) -> Vec<(String, String, bool)> {
        let Ok(b) = std::fs::read(&self.path) else {
            return vec![];
        };
        let m: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&b).unwrap();
        m.into_iter()
            .map(|(k, v)| {
                (
                    k,
                    v["value"].as_str().unwrap().to_owned(),
                    v["stale"].as_bool().unwrap(),
                )
            })
            .collect()
    }

    fn cli(&self, fake: &Fake, args: &[&str]) -> Proc {
        let mut c = fake.cli(args);
        c.env(
            "TUNNELKEEPER_KEYCHAIN",
            format!("file:{}", self.path.display()),
        );
        c
    }
}

fn item(k: &str, v: &str, stale: bool) -> (String, String, bool) {
    (k.into(), v.into(), stale)
}

fn answer_of(r: &Request) -> (PromptId, std::collections::BTreeMap<String, String>) {
    match &r.command {
        Command::Answer { prompt, values } => (prompt.clone(), values.0.clone()),
        other => panic!("expected answer, got {other:?}"),
    }
}

async fn accept_answer(
    peer: &mut Peer,
    seq: u64,
    n: u64,
) -> std::collections::BTreeMap<String, String> {
    let req = peer.request().await;
    let (prompt, v) = answer_of(&req);
    assert_eq!(prompt, PromptId::new(1, n));
    peer.reply(Reply::ok(req.id)).await;
    peer.event(
        seq,
        Event::PromptClosed {
            id: PromptId::new(1, n),
            outcome: PromptOutcome::Answered,
            by: Some(7),
        },
    )
    .await;
    v
}

fn failed(reason: FailReason) -> TunnelInfo {
    let mut t = tunnel(1, TunnelState::Failed);
    t.reason = Some(reason);
    t
}

/// Typed values are written only once the Tunnel is up.
#[tokio::test]
async fn keychain_saves_typed_values_at_up() {
    let fake = Fake::new();
    let kc = Kc::new(&[]);
    let mut child = kc
        .cli(&fake, &["connect", "office", "--save"])
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"alice\ns3cr3t\n")
        .await
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    let v = accept_answer(&mut peer, 2, 1).await;
    assert_eq!(v["password"], "s3cr3t");
    assert!(kc.items().is_empty(), "nothing saved before up");
    peer.event(3, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(
        kc.items(),
        [
            item("office/password", "s3cr3t", false),
            item("office/username", "alice", false)
        ]
    );
    assert!(
        out.stderr.contains("Saved password, username for office"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains("tunnelkeeper forget office"),
        "{}",
        out.stderr
    );
    assert!(!out.stdout.contains("s3cr3t") && !out.stderr.contains("s3cr3t"));
}

#[tokio::test]
async fn keychain_no_save_flag_writes_nothing() {
    let fake = Fake::new();
    let kc = Kc::new(&[]);
    let mut child = kc
        .cli(&fake, &["connect", "office", "--no-save"])
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"alice\ns3cr3t\n")
        .await
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    accept_answer(&mut peer, 2, 1).await;
    peer.event(3, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(kc.items().is_empty());
}

/// Every field saved and fresh: answered with no input at all.
#[tokio::test]
async fn keychain_answers_silently() {
    let fake = Fake::new();
    let kc = Kc::new(&[
        ("office/username", "alice", false),
        ("office/password", "pw", false),
    ]);
    let mut child = kc.cli(&fake, &["connect", "office"]).spawn().unwrap();
    drop(child.stdin.take()); // EOF: any read would fail
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    let v = accept_answer(&mut peer, 2, 1).await;
    assert_eq!(
        (v["username"].as_str(), v["password"].as_str()),
        ("alice", "pw")
    );
    peer.event(3, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(
        out.stderr.contains("using saved credentials"),
        "{}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("Saved "),
        "nothing new to save: {}",
        out.stderr
    );
}

/// auth_failed after a silent answer: items marked stale, not deleted.
#[tokio::test]
async fn keychain_auth_failed_marks_stale() {
    let fake = Fake::new();
    let kc = Kc::new(&[
        ("office/username", "alice", false),
        ("office/password", "old", false),
    ]);
    let child = kc.cli(&fake, &["connect", "office"]).spawn().unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    accept_answer(&mut peer, 2, 1).await;
    peer.event(3, Event::Tunnel(failed(FailReason::AuthFailed)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert_eq!(
        kc.items(),
        [
            item("office/password", "old", true),
            item("office/username", "alice", true)
        ]
    );
}

/// Other failures leave saved items alone.
#[tokio::test]
async fn keychain_other_failure_keeps_items_fresh() {
    let fake = Fake::new();
    let kc = Kc::new(&[
        ("office/username", "alice", false),
        ("office/password", "pw", false),
    ]);
    let child = kc.cli(&fake, &["connect", "office"]).spawn().unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    accept_answer(&mut peer, 2, 1).await;
    peer.event(3, Event::Tunnel(failed(FailReason::ReconnectExhausted)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(1));
    assert!(kc.items().iter().all(|(_, _, s)| !s));
}

/// The same prompt again (the Daemon could not reuse it) is answered from
/// saved values again: not a rejection (B25), nothing goes stale.
#[tokio::test]
async fn keychain_reask_reuses_saved() {
    let fake = Fake::new();
    let kc = Kc::new(&[
        ("office/username", "alice", false),
        ("office/password", "pw", false),
    ]);
    let mut child = kc.cli(&fake, &["connect", "office"]).spawn().unwrap();
    drop(child.stdin.take());
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    accept_answer(&mut peer, 2, 1).await;
    peer.event(3, Event::Prompt(password_prompt(2, 7))).await;
    let v = accept_answer(&mut peer, 4, 2).await;
    assert_eq!(v["password"], "pw");
    peer.event(5, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(kc.items().iter().all(|(_, _, s)| !s));
}

/// A stale field is asked (the fresh one is filled); the new value
/// replaces it once the Tunnel is up.
#[tokio::test]
async fn keychain_stale_asked_and_replaced() {
    let fake = Fake::new();
    let kc = Kc::new(&[
        ("office/username", "alice", false),
        ("office/password", "old", true),
    ]);
    let mut child = kc
        .cli(&fake, &["connect", "office", "--save"])
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"new-pw\n")
        .await
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    let v = accept_answer(&mut peer, 2, 1).await;
    assert_eq!(
        (v["username"].as_str(), v["password"].as_str()),
        ("alice", "new-pw")
    );
    peer.event(3, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(
        out.stderr.contains("username: alice (saved)"),
        "{}",
        out.stderr
    );
    assert_eq!(
        kc.items(),
        [
            item("office/password", "new-pw", false),
            item("office/username", "alice", false)
        ]
    );
}

/// No terminal and no flag: typed values are not saved (B25), and the
/// CLI says how to save them.
#[tokio::test]
async fn keychain_non_tty_does_not_save() {
    let fake = Fake::new();
    let kc = Kc::new(&[]);
    let mut child = kc.cli(&fake, &["connect", "office"]).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"alice\ns3cr3t\n")
        .await
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    peer.event(1, Event::Prompt(password_prompt(1, 7))).await;
    accept_answer(&mut peer, 2, 1).await;
    peer.event(3, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(kc.items().is_empty());
    assert!(
        out.stderr.contains("connect --save office"),
        "{}",
        out.stderr
    );
}

#[tokio::test]
async fn keychain_forget_removes_only_that_profile() {
    let fake = Fake::new();
    let kc = Kc::new(&[
        ("office/username", "alice", false),
        ("office/password", "pw", true),
        ("home/password", "x", false),
    ]);
    let out = run(kc.cli(&fake, &["forget", "office"])).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stderr.contains("removed 2"), "{}", out.stderr);
    assert_eq!(kc.items(), [item("home/password", "x", false)]);
    let out = run(kc.cli(&fake, &["forget", "office"])).await;
    assert!(out.stderr.contains("nothing saved"), "{}", out.stderr);
    let out = run(fake.cli(&["forget", "office"])).await;
    assert_eq!(out.code, Some(1), "keychain off: {}", out.stderr);
}

/// The certificate prompt takes a .p12: a wrong password is asked again;
/// the answer is PEM cert + key.
#[tokio::test]
async fn cert_prompt_accepts_pkcs12() {
    let p12 = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tunnelkeeper-import/tests/fixtures/p12/"
    );
    let fake = Fake::new();
    let mut child = fake.cli(&["connect", "office"]).spawn().unwrap();
    let input = format!("{p12}legacy-rc2.p12\nwrong\ntunnelkeeper\n");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .await
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    let blob = |name: &str| PromptField {
        name: name.into(),
        label: None,
        secret: true,
        one_time: false,
        blob: true,
    };
    let p = PromptInfo {
        id: PromptId::new(1, 1),
        tunnel: TunnelId::new(1, 1),
        kind: PromptKind::Certificate,
        fields: vec![blob("cert"), blob("key")],
        login_url: None,
        saml_server: None,
        gp_stage: None,
        expires_in_s: 120,
        requested_by: Some(7),
    };
    peer.event(1, Event::Prompt(p)).await;
    let v = accept_answer(&mut peer, 2, 1).await;
    let pem = |f: &str| std::fs::read_to_string(format!("{p12}{f}")).unwrap();
    assert_eq!(v["cert"], pem("cert.pem"));
    assert_eq!(v["key"], pem("key.pem"));
    peer.event(3, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stderr.contains("Wrong password"), "{}", out.stderr);
    assert!(!out.stderr.contains("PRIVATE KEY"));
}

/// `profile import --connect`: the file's credentials answer the prompt
/// and are saved once the Tunnel is up (V33), not at import.
#[tokio::test]
async fn import_connect_saves_offers_after_up() {
    let fake = Fake::new();
    let kc = Kc::new(&[]);
    let src = fake.dir.path().join("office.ovpn");
    std::fs::write(
        &src,
        "client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n<auth-user-pass>\nbob\nfile-pw\n</auth-user-pass>\n",
    )
    .unwrap();
    let child = kc
        .cli(
            &fake,
            &["profile", "import", src.to_str().unwrap(), "--connect"],
        )
        .spawn()
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    let put = peer.request().await;
    assert!(matches!(&put.command, Command::ProfilePut { name, .. } if name == "office"));
    peer.reply(Reply::ok(put.id)).await;
    assert!(kc.items().is_empty(), "nothing saved at import");
    let mut peer = fake.accept(snapshot(8, vec![], vec![])).await;
    let req = peer.request().await;
    assert_eq!(
        req.command,
        Command::Connect {
            profile: "office".into()
        }
    );
    peer.reply(connect_reply(req.id)).await;
    peer.event(1, Event::Prompt(password_prompt(1, 8))).await;
    let v = accept_answer(&mut peer, 2, 1).await;
    assert_eq!(
        (v["username"].as_str(), v["password"].as_str()),
        ("bob", "file-pw")
    );
    assert!(kc.items().is_empty(), "nothing saved before up");
    peer.event(3, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(
        kc.items(),
        [
            item("office/password", "file-pw", false),
            item("office/username", "bob", false)
        ]
    );
    assert!(!out.stderr.contains("file-pw"));
}

#[tokio::test]
async fn import_no_connect_keeps_nothing() {
    let fake = Fake::new();
    let kc = Kc::new(&[]);
    let src = fake.dir.path().join("office.ovpn");
    std::fs::write(
        &src,
        "client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n<auth-user-pass>\nbob\nfile-pw\n</auth-user-pass>\n",
    )
    .unwrap();
    let child = kc
        .cli(&fake, &["profile", "import", src.to_str().unwrap()])
        .spawn()
        .unwrap();
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    let put = peer.request().await;
    peer.reply(Reply::ok(put.id)).await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stderr.contains("not saved"), "{}", out.stderr);
    assert!(kc.items().is_empty());
}

/// A prompt answered from saved values while an abandoned read is still
/// pending: the Enter that ends that read must not re-show it or open a
/// read of its own, so the next secret goes to a fresh no-echo read.
#[tokio::test]
async fn keychain_silent_answer_during_abandoned_read() {
    let fake = Fake::new();
    let kc = Kc::new(&[
        ("office/username", "alice", false),
        ("office/password", "pw", false),
    ]);
    let mut child = kc.cli(&fake, &["connect", "office"]).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let err = collect_stderr(&mut child);
    let mut peer = fake.accept(snapshot(7, vec![], vec![])).await;
    expect_connect(&mut peer).await;
    let mut otp = password_prompt(1, 7);
    otp.kind = PromptKind::Otp;
    otp.fields = vec![field("code", false)];
    peer.event(1, Event::Prompt(otp)).await;
    wait_for(&err, "one-time code needed").await;
    peer.event(
        2,
        Event::PromptClosed {
            id: PromptId::new(1, 1),
            outcome: PromptOutcome::Answered,
            by: Some(99),
        },
    )
    .await;
    peer.event(3, Event::Prompt(password_prompt(2, 7))).await;
    let req = peer.request().await;
    assert_eq!(
        answer_of(&req).0,
        PromptId::new(1, 2),
        "answered from saved values"
    );
    // Enter for the abandoned read, before the saved answer's prompt closes.
    stdin.write_all(b"\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !err.lock().unwrap().contains("Press Enter to dismiss"),
        "{}",
        err.lock().unwrap()
    );
    peer.reply(Reply::ok(req.id)).await;
    peer.event(
        4,
        Event::PromptClosed {
            id: PromptId::new(1, 2),
            outcome: PromptOutcome::Answered,
            by: Some(7),
        },
    )
    .await;
    peer.event(5, Event::Prompt(psk_prompt(3, 7))).await;
    wait_for(&err, "pre-shared key needed").await;
    stdin.write_all(b"the-psk\n").await.unwrap();
    let req = peer.request().await;
    let (prompt, v) = answer_of(&req);
    assert_eq!(prompt, PromptId::new(1, 3));
    assert_eq!(v["psk"], "the-psk");
    peer.reply(Reply::ok(req.id)).await;
    peer.event(6, Event::Tunnel(tunnel(1, TunnelState::Up)))
        .await;
    let out = finish(child).await;
    assert_eq!(out.code, Some(0), "{}", err.lock().unwrap());
}

fn psk_prompt(n: u64, requested_by: u64) -> PromptInfo {
    PromptInfo {
        id: PromptId::new(1, n),
        tunnel: TunnelId::new(1, 1),
        kind: PromptKind::Psk,
        fields: vec![field("psk", true)],
        login_url: None,
        saml_server: None,
        gp_stage: None,
        expires_in_s: 120,
        requested_by: Some(requested_by),
    }
}

/// An unknown `TUNNELKEEPER_KEYCHAIN` value switches saved credentials
/// off instead of falling back to the real keychain.
#[tokio::test]
async fn keychain_unknown_env_fails_closed() {
    let fake = Fake::new();
    let mut c = fake.cli(&["forget", "office"]);
    c.env("TUNNELKEEPER_KEYCHAIN", "Off");
    let out = run(c).await;
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("switched off"), "{}", out.stderr);
}
