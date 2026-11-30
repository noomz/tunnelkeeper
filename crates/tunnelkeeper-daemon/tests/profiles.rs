//! T16: Daemon Profile store, L0. V17 `profile_store_writes`; plus listing,
//! `profile_busy`, `profile_outdated`, connect lookup, a connect/delete race and
//! the watcher (real clock).
#![forbid(unsafe_code)]

mod common;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{FakeEngines, H, code};
use tempfile::TempDir;
use tunnelkeeper_api::codec::DAEMON_FRAME_MAX;
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{
    Command, DaemonMsg, Engine, Event, ProfileMeta, Protocol, Reply, TunnelState,
};
use tunnelkeeper_daemon::daemon::Daemon;
use tunnelkeeper_daemon::profiles::{MAX_FILE, Store, rev};
use tunnelkeeper_daemon::server::{Caller, Handler};
use tunnelkeeper_daemon::tunnels::Tunnels;
use tunnelkeeper_platform::fake::FakePlatform;

type D = Daemon<Tunnels<FakePlatform, FakeEngines>>;

const OVPN: &str = "version = 1\nprotocol = \"openvpn\"\n[openvpn]\nconfig = '''\nclient\ndev tun\nremote vpn.example.com 1194\n'''\n";
const OVPN2: &str = "version = 1\nprotocol = \"openvpn\"\n[openvpn]\nconfig = '''\nclient\ndev tun\nremote vpn2.example.com 1194\n'''\n";
const IPSEC: &str = r#"version = 1
protocol = "ipsec"
gateway = "vpn.example.com"
routes = ["10.8.0.0/16"]
[ipsec]
ike = "v2"
auth = "psk+eap"
ike_proposals = ["aes256-sha256-modp2048"]
esp_proposals = ["aes256-sha256"]
"#;
const BROKEN: &str = "version = 1\nprotocol = \"openvpn\"\nusername = \"alice\"\n";

struct S {
    h: H,
    d: Arc<D>,
    store: Arc<Store>,
    dir: TempDir,
}

impl S {
    async fn new() -> Self {
        let h = H::new().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            Arc::new(Store::open(&dir.path().join("profiles"), h.hub.clone()).expect("open"));
        let d = Arc::new(Daemon::new(store.clone(), h.tunnels.clone()));
        Self { h, d, store, dir }
    }

    fn root(&self) -> &Path {
        self.store.dir()
    }

    fn file(&self, name: &str) -> std::path::PathBuf {
        self.root().join(format!("{name}.toml"))
    }

    async fn run(&self, command: Command) -> Result<Reply, ApiError> {
        let caller = Caller {
            conn: self.h.conn,
            uid: 0,
        };
        self.d.handle(caller, command).await
    }

    async fn put(&self, name: &str, toml: &str, base_rev: Option<&str>) -> Result<Reply, ApiError> {
        self.run(Command::ProfilePut {
            name: name.into(),
            toml: toml.into(),
            base_rev: base_rev.map(Into::into),
        })
        .await
    }

    async fn delete(&self, name: &str, base_rev: Option<&str>) -> Result<Reply, ApiError> {
        self.run(Command::ProfileDelete {
            name: name.into(),
            base_rev: base_rev.map(Into::into),
        })
        .await
    }

    async fn get(&self, name: &str) -> Result<Reply, ApiError> {
        self.run(Command::ProfileGet { name: name.into() }).await
    }

    async fn connect(&self, name: &str) -> Result<Reply, ApiError> {
        self.run(Command::Connect {
            profile: name.into(),
        })
        .await
    }

    async fn list(&self) -> Vec<ProfileMeta> {
        self.run(Command::ProfileList)
            .await
            .expect("list")
            .profiles
            .expect("profiles")
    }

    /// Every file name in the store dir, sorted.
    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.root())
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().into_string().expect("utf8"))
            .collect();
        names.sort();
        names
    }

    fn changed(&mut self) -> Vec<Vec<String>> {
        self.h
            .drain()
            .into_iter()
            .filter_map(|e| match e {
                Event::ProfilesChanged { names } => Some(names),
                _ => None,
            })
            .collect()
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
}

fn meta(name: &str, valid: bool, protocol: Option<Protocol>) -> ProfileMeta {
    ProfileMeta {
        name: name.into(),
        valid,
        protocol,
    }
}

#[tokio::test]
async fn profile_store_writes() {
    // V17: only after validation, atomically, base_rev checked.
    let s = S::new().await;
    assert_eq!(mode(s.root()), 0o700);

    // Invalid TOML and bad names write nothing.
    let e = s.put("a", BROKEN, None).await.expect_err("invalid");
    assert_eq!(e.code, ErrorCode::ProfileInvalid);
    assert!(!e.errors.is_empty());
    for bad in ["../evil", "a/b", "A", "-a", "", ".a"] {
        let e = s.put(bad, OVPN, None).await.expect_err(bad);
        assert_eq!(e.code, ErrorCode::ProfileInvalid, "{bad}");
        assert!(
            e.errors.iter().any(|m| m.starts_with("name: ")),
            "{bad}: {:?}",
            e.errors
        );
    }
    let e = s.put("../evil", BROKEN, None).await.expect_err("both");
    assert!(
        e.errors.len() >= 2,
        "name and TOML errors listed: {:?}",
        e.errors
    );
    assert!(s.entries().is_empty());
    assert!(!s.dir.path().join("evil.toml").exists());

    // Create: bytes as sent, 0600, no temp file left, rev = SHA-256.
    let r1 = s.put("a", OVPN, None).await.expect("put").rev.expect("rev");
    assert_eq!(r1, rev(OVPN.as_bytes()));
    assert_eq!(std::fs::read_to_string(s.file("a")).expect("read"), OVPN);
    assert_eq!(mode(&s.file("a")), 0o600);
    assert_eq!(s.entries(), ["a.toml"]);

    let got = s.get("a").await.expect("get");
    assert_eq!(
        (got.toml.as_deref(), got.rev.as_deref()),
        (Some(OVPN), Some(r1.as_str()))
    );

    // No base_rev = create only; stale base_rev = conflict; file unchanged.
    for base in [None, Some("0000"), Some(rev(b"other").as_str())] {
        let e = s.put("a", OVPN2, base).await.expect_err("conflict");
        assert_eq!(e.code, ErrorCode::ProfileConflict, "{base:?}");
    }
    let e = s
        .put("b", OVPN, Some(&r1))
        .await
        .expect_err("base_rev on missing");
    assert_eq!(e.code, ErrorCode::ProfileConflict);
    assert_eq!(std::fs::read_to_string(s.file("a")).expect("read"), OVPN);

    // Matching base_rev replaces.
    let r2 = s
        .put("a", OVPN2, Some(&r1))
        .await
        .expect("update")
        .rev
        .expect("rev");
    assert_eq!(r2, rev(OVPN2.as_bytes()));
    assert_eq!(std::fs::read_to_string(s.file("a")).expect("read"), OVPN2);
    assert_eq!(s.entries(), ["a.toml"]);

    // Delete: stale base_rev refused, matching one or none removes.
    let e = s.delete("a", Some(&r1)).await.expect_err("stale");
    assert_eq!(e.code, ErrorCode::ProfileConflict);
    assert!(s.file("a").exists());
    s.delete("a", Some(&r2)).await.expect("delete");
    assert!(s.entries().is_empty());
    s.put("a", OVPN, None).await.expect("put");
    s.delete("a", None).await.expect("unconditional delete");
    assert!(s.entries().is_empty());

    // Names that are no slug never touch the filesystem.
    std::fs::write(s.dir.path().join("outside.toml"), OVPN).expect("write");
    for bad in ["../outside", "../profiles/../outside", "a.toml"] {
        assert_eq!(
            code(s.get(bad).await.expect_err(bad)),
            ErrorCode::NoSuchProfile
        );
        assert_eq!(
            code(s.delete(bad, None).await.expect_err(bad)),
            ErrorCode::NoSuchProfile
        );
    }
    assert!(s.dir.path().join("outside.toml").exists());
    assert_eq!(
        code(s.get("a").await.expect_err("gone")),
        ErrorCode::NoSuchProfile
    );

    // profile_validate is a dry run.
    let ok = s
        .run(Command::ProfileValidate { toml: OVPN.into() })
        .await
        .expect("validate");
    assert_eq!(ok.errors, Some(Vec::new()));
    let bad = s
        .run(Command::ProfileValidate {
            toml: BROKEN.into(),
        })
        .await
        .expect("validate");
    assert!(!bad.errors.expect("errors").is_empty());
    assert!(s.entries().is_empty());
}

#[tokio::test]
async fn store_lists_and_publishes() {
    let mut s = S::new().await;
    s.h.drain();
    s.put("a", OVPN, None).await.expect("put");
    assert_eq!(s.changed(), [vec!["a".to_string()]]);
    assert_eq!(s.list().await, [meta("a", true, Some(Protocol::Openvpn))]);

    // Root edits: an invalid Profile is listed; other files are not.
    std::fs::write(s.file("broken"), BROKEN).expect("write");
    std::fs::write(s.root().join("notes.txt"), "x").expect("write");
    std::fs::write(s.root().join(".a.toml.swp"), "x").expect("write");
    std::fs::write(s.root().join("4913"), "x").expect("write");
    std::fs::write(s.root().join("Upper.toml"), OVPN).expect("write");
    std::fs::write(s.root().join("big.toml"), vec![b'#'; MAX_FILE as usize + 1]).expect("write");
    std::fs::create_dir(s.root().join("dir.toml")).expect("mkdir");
    symlink(s.file("a"), s.file("link")).expect("symlink");
    s.d.rescan().await;
    assert_eq!(s.changed(), [vec!["broken".to_string()]]);
    assert_eq!(
        s.list().await,
        [
            meta("a", true, Some(Protocol::Openvpn)),
            meta("broken", false, None)
        ]
    );
    // Rescan with nothing new is silent (the watcher's echo of own writes).
    s.d.rescan().await;
    assert!(s.changed().is_empty());

    // An invalid Profile can still be fetched (to fix it), not connected.
    let got = s.get("broken").await.expect("get");
    assert_eq!(got.toml.as_deref(), Some(BROKEN));
    let e = s.connect("broken").await.expect_err("invalid");
    assert_eq!(e.code, ErrorCode::ProfileInvalid);
    assert!(!e.errors.is_empty());
    // Worst file at the cap (every byte JSON-escaped) still fits one frame (B5).
    std::fs::write(s.file("max"), vec![1u8; MAX_FILE as usize]).expect("write");
    s.d.rescan().await;
    let got = s.get("max").await.expect("get at cap");
    let frame = serde_json::to_vec(&DaemonMsg::Reply(got)).expect("encode");
    assert!(frame.len() < DAEMON_FRAME_MAX, "{} bytes", frame.len());
    std::fs::remove_file(s.file("max")).expect("rm");
    s.d.rescan().await;
    s.changed();

    for hidden in ["link", "big", "dir", "Upper"] {
        assert_eq!(
            code(s.get(hidden).await.expect_err(hidden)),
            ErrorCode::NoSuchProfile
        );
    }

    // A Client attaching now gets the list in its snapshot.
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let writer = tokio::spawn(async {}).abort_handle();
    s.h.hub.attach(0, tx, writer).expect("attach");
    let Some(DaemonMsg::Snapshot(snap)) = rx.recv().await else {
        panic!("snapshot first")
    };
    assert_eq!(snap.profiles, s.list().await);

    // Removing a file directly is a change too.
    std::fs::remove_file(s.file("broken")).expect("rm");
    s.d.rescan().await;
    assert_eq!(s.changed(), [vec!["broken".to_string()]]);
}

#[tokio::test]
async fn store_loads_existing_dir() {
    let h = H::new().await;
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(dir.path().join("a.toml"), IPSEC).expect("write");
    let store = Store::open(dir.path(), h.hub.clone()).expect("open");
    assert_eq!(mode(dir.path()), 0o700);
    assert_eq!(
        store.lock().await.list(),
        [meta("a", true, Some(Protocol::Ipsec))]
    );
}

#[tokio::test]
async fn connect_reads_store() {
    let s = S::new().await;
    assert_eq!(
        code(s.connect("nope").await.expect_err("missing")),
        ErrorCode::NoSuchProfile
    );
    assert_eq!(
        code(s.connect("../x").await.expect_err("bad")),
        ErrorCode::NoSuchProfile
    );
    s.put("v", IPSEC, None).await.expect("put");
    let id = s.connect("v").await.expect("connect").tunnel.expect("id");
    let info = s.h.info(&id).await;
    assert_eq!((info.profile.as_str(), info.engine), ("v", Engine::Charon));
    assert!(!info.profile_outdated);
}

#[tokio::test]
async fn delete_refused_while_tunnel_live() {
    let s = S::new().await;
    s.put("a", OVPN, None).await.expect("put");
    let id = s.connect("a").await.expect("connect").tunnel.expect("id");
    let e = s.delete("a", None).await.expect_err("busy");
    assert_eq!(e.code, ErrorCode::ProfileBusy);
    assert!(s.file("a").exists());
    // base_rev is checked first: a stale one is a conflict, not busy.
    let e = s.delete("a", Some("0")).await.expect_err("stale");
    assert_eq!(e.code, ErrorCode::ProfileConflict);

    s.run(Command::Disconnect { tunnel: id.clone() })
        .await
        .expect("disconnect");
    assert_ne!(
        s.h.tunnels.info(&id).await.map(|i| i.state),
        Some(TunnelState::Up)
    );
    s.delete("a", None).await.expect("delete once not live");
    assert!(!s.file("a").exists());
}

#[tokio::test]
async fn profile_outdated_after_edit() {
    let mut s = S::new().await;
    s.put("a", OVPN, None).await.expect("put");
    s.put("b", IPSEC, None).await.expect("put");
    let a = s.connect("a").await.expect("connect").tunnel.expect("id");
    let b = s.connect("b").await.expect("connect").tunnel.expect("id");
    s.h.drain();

    let outdated = |events: Vec<Event>| -> Vec<(String, bool)> {
        events
            .into_iter()
            .filter_map(|e| match e {
                Event::Tunnel(t) => Some((t.id.0, t.profile_outdated)),
                _ => None,
            })
            .collect()
    };

    // Root edits "a" directly: only a's Tunnel is marked, once.
    std::fs::write(s.file("a"), OVPN2).expect("write");
    s.d.rescan().await;
    let events = s.h.drain();
    assert!(matches!(&events[0], Event::ProfilesChanged { names } if names == &["a"]));
    assert_eq!(outdated(events), [(a.0.clone(), true)]);
    assert!(s.h.info(&a).await.profile_outdated);
    assert!(!s.h.info(&b).await.profile_outdated);
    s.d.rescan().await;
    assert!(s.h.drain().is_empty());

    // Later state events keep the flag.
    s.h.event(
        &a,
        tunnelkeeper_daemon::engine::EngineEvent::Configured(common::pushed(&["10.1.0.0/16"], &[])),
    )
    .await;
    let ups: Vec<_> =
        s.h.drain()
            .into_iter()
            .filter_map(|e| match e {
                Event::Tunnel(t) => Some(t.profile_outdated),
                _ => None,
            })
            .collect();
    assert!(!ups.is_empty() && ups.iter().all(|o| *o), "{ups:?}");

    // Back to the connect-time bytes: no longer outdated.
    let cur = rev(OVPN2.as_bytes());
    s.put("a", OVPN, Some(&cur)).await.expect("put back");
    assert_eq!(outdated(s.h.drain()), [(a.0.clone(), false)]);

    // An edit through the API and a direct removal mark it too.
    let cur = rev(IPSEC.as_bytes());
    let edited = IPSEC.replace("10.8.0.0/16", "10.9.0.0/16");
    s.put("b", &edited, Some(&cur)).await.expect("edit");
    assert_eq!(outdated(s.h.drain()), [(b.0.clone(), true)]);
    std::fs::remove_file(s.file("a")).expect("rm");
    s.d.rescan().await;
    assert_eq!(outdated(s.h.drain()), [(a.0.clone(), true)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_delete_race() {
    // Store lock held across connect and across delete's busy check: never
    // a live Tunnel on a deleted Profile.
    let s = Arc::new(S::new().await);
    for _ in 0..40 {
        s.put("a", OVPN, None).await.expect("put");
        let (c, d) = (s.clone(), s.clone());
        let connect = tokio::spawn(async move { c.connect("a").await });
        let delete = tokio::spawn(async move { d.delete("a", None).await });
        let (connect, delete) = (connect.await.expect("join"), delete.await.expect("join"));
        match (connect, delete) {
            (Ok(reply), Err(e)) => {
                assert_eq!(e.code, ErrorCode::ProfileBusy);
                let id = reply.tunnel.expect("id");
                s.run(Command::Disconnect { tunnel: id })
                    .await
                    .expect("disconnect");
                s.delete("a", None).await.expect("delete");
            }
            (Err(e), Ok(_)) => assert_eq!(e.code, ErrorCode::NoSuchProfile),
            other => panic!("inconsistent outcome {other:?}"),
        }
        assert!(!s.file("a").exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_watch_reloads() {
    // Real clock: FSEvents/inotify deliver on their own schedule.
    let mut s = S::new().await;
    let (_watcher, events) = s.store.watch().expect("watch");
    let d = s.d.clone();
    tokio::spawn(async move { d.follow(events).await });
    s.h.drain();
    std::fs::write(s.file("w"), OVPN).expect("write");
    let names = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match s.h.events.recv().await {
                Some(DaemonMsg::Event(f)) => {
                    if let Event::ProfilesChanged { names } = f.event {
                        return names;
                    }
                }
                Some(_) => {}
                None => panic!("hub closed"),
            }
        }
    })
    .await
    .expect("profiles_changed within 10 s");
    assert_eq!(names, ["w"]);
    assert_eq!(s.list().await, [meta("w", true, Some(Protocol::Openvpn))]);
}

#[tokio::test]
async fn store_failed_on_disk_error() {
    // B5: a store that cannot be written answers store_failed, not
    // bad_request; nothing half-written stays behind.
    if nix::unistd::Uid::effective().is_root() {
        return; // root ignores the read-only mode below
    }
    let s = S::new().await;
    s.put("a", OVPN, None).await.expect("put");
    let perms = |m| std::fs::Permissions::from_mode(m);
    std::fs::set_permissions(s.root(), perms(0o500)).expect("chmod");
    let put = s.put("b", OVPN, None).await;
    let update = s.put("a", OVPN2, Some(&rev(OVPN.as_bytes()))).await;
    let delete = s.delete("a", None).await;
    std::fs::set_permissions(s.root(), perms(0o700)).expect("chmod back");
    for r in [put, update, delete] {
        let e = r.expect_err("read-only store");
        assert_eq!(e.code, ErrorCode::StoreFailed);
        assert!(
            e.detail
                .as_deref()
                .is_some_and(|d| d.starts_with("profile store: ")),
            "{e:?}"
        );
    }
    assert_eq!(s.entries(), ["a.toml"]);
    assert_eq!(std::fs::read_to_string(s.file("a")).expect("read"), OVPN);
}
