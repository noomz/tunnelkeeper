//! V1: the state journal records every apply and reverts all on start and stop.
//! L0 on the in-memory fake; the real kill -9 test `journal_cleanup_after_kill9`
//! runs at L1/L2 (T28, T29).
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use tempfile::TempDir;
use tunnelkeeper_daemon::journal::{Journal, JournalError};
use tunnelkeeper_platform::fake::{FakePlatform, Op};
use tunnelkeeper_platform::{
    Address, Applied, DnsConfig, DnsScope, Platform, PlatformError, Route, RouteVia,
};

fn journal_path() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("state").join("journal");
    (dir, path)
}

fn into(iface: &str, dest: &str) -> Route {
    Route {
        dest: dest.parse().expect("valid net"),
        via: RouteVia::Interface {
            iface: iface.to_owned(),
        },
    }
}

/// Full-tunnel apply set through the journal; returns the tun name.
async fn full_tunnel(j: &mut Journal, os: &FakePlatform) -> String {
    let uplink = os.uplink().await.expect("uplink").expect("network up");
    let (tun, _) = j.create_tun(os).await.expect("tun");
    j.add_address(
        os,
        &Address {
            iface: tun.clone(),
            addr: "10.8.0.2/24".parse().expect("valid net"),
            peer: None,
        },
    )
    .await
    .expect("vip");
    j.add_route(
        os,
        &Route::gateway_pin("203.0.113.10".parse().expect("ip"), &uplink),
    )
    .await
    .expect("pin");
    j.add_route(os, &into(&tun, "0.0.0.0/0"))
        .await
        .expect("default");
    j.add_route(os, &into(&tun, "::/0"))
        .await
        .expect("blackhole");
    j.set_dns(
        os,
        &DnsConfig {
            iface: tun.clone(),
            servers: vec!["10.8.0.1".parse().expect("ip")],
            scope: DnsScope::Primary,
        },
    )
    .await
    .expect("dns");
    tun
}

#[tokio::test]
async fn journal_recovers_after_crash() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, first) = Journal::open(&path, &os).await.expect("open");
    assert_eq!(first.reverted, 0);
    full_tunnel(&mut j, &os).await;
    assert!(!os.is_clean());
    drop(j); // crash: no stop, nothing reverted in-process

    let (j, cleanup) = Journal::open(&path, &os).await.expect("reopen");
    assert_eq!(cleanup.reverted, 6);
    assert!(cleanup.kept.is_empty());
    assert!(os.is_clean(), "leftovers: {:?}", os.state());
    assert_eq!(j.outstanding().count(), 0);
    assert_eq!(fs::read_to_string(&path).unwrap(), "{\"journal\":1}\n");
}

#[tokio::test]
async fn journal_stop_reverts_all() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    full_tunnel(&mut j, &os).await;
    let cleanup = j.revert_all(&os).await.expect("stop");
    assert_eq!(cleanup.reverted, 6);
    assert!(os.is_clean());
    assert_eq!(fs::read_to_string(&path).unwrap(), "{\"journal\":1}\n");
}

#[tokio::test]
async fn journal_reverts_in_reverse_order() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    full_tunnel(&mut j, &os).await;
    let applied: Vec<Applied> = j.outstanding().cloned().collect();
    assert!(matches!(applied.first(), Some(Applied::Tun { .. })));
    assert!(matches!(applied.last(), Some(Applied::Dns { .. })));

    // Make the oldest-but-one (VIP) fail: it must be the last revert tried,
    // after everything newer is gone, and the tun (oldest) still reverts.
    os.fail_next(Op::RemoveAddress);
    let cleanup = j.revert_all(&os).await.expect("stop");
    assert_eq!(cleanup.reverted, 5);
    assert_eq!(cleanup.kept.len(), 1);
    assert!(matches!(cleanup.kept[0].0, Applied::Address(_)));
    // Newer than the VIP: all gone before it was tried.
    let s = os.state();
    assert!(s.routes.is_empty() && s.dns.is_empty() && s.tuns.is_empty());
}

#[tokio::test]
async fn journal_ignores_torn_tail() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    let (tun, _) = j.create_tun(&os).await.expect("tun");
    drop(j);
    // Crash mid-write of the next intent; its add never ran.
    let mut text = fs::read_to_string(&path).unwrap();
    text.push_str("{\"id\":2,\"apply\":{\"op\":\"rou");
    fs::write(&path, text).unwrap();

    let (mut j, cleanup) = Journal::open(&path, &os).await.expect("reopen");
    assert_eq!(cleanup.skipped_lines, 0);
    assert_eq!(cleanup.reverted, 1);
    assert!(!os.state().tuns.contains(&tun));
    // The file is whole again: new appends parse on the next start.
    j.create_tun(&os).await.expect("tun");
    drop(j);
    let (_, cleanup) = Journal::open(&path, &os).await.expect("reopen");
    assert_eq!((cleanup.reverted, cleanup.skipped_lines), (1, 0));
    assert!(os.is_clean());
}

#[tokio::test]
async fn journal_skips_corrupt_line() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    full_tunnel(&mut j, &os).await;
    drop(j);
    let text = fs::read_to_string(&path).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.insert(2, "garbage");
    fs::write(&path, lines.join("\n") + "\n").unwrap();

    let (_, cleanup) = Journal::open(&path, &os).await.expect("reopen");
    assert_eq!(cleanup.skipped_lines, 1);
    assert_eq!(cleanup.reverted, 6);
    assert!(os.is_clean());
}

#[tokio::test]
async fn journal_keeps_foreign_route() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let uplink = os.uplink().await.unwrap().unwrap();
    // The user's own host route, there before the Daemon.
    let theirs = Route::gateway_pin("203.0.113.10".parse().unwrap(), &uplink);
    os.add_route(&theirs).await.unwrap();

    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    let err = j.add_route(&os, &theirs).await.expect_err("duplicate");
    assert!(matches!(
        err,
        JournalError::Platform(PlatformError::AlreadyExists(_))
    ));
    assert_eq!(j.outstanding().count(), 0);
    drop(j);

    let (_, cleanup) = Journal::open(&path, &os).await.expect("reopen");
    assert_eq!(cleanup.reverted, 0);
    assert!(os.state().routes.contains(&theirs));
}

#[tokio::test]
async fn journal_keeps_failed_revert() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    full_tunnel(&mut j, &os).await;
    drop(j);

    os.fail_next(Op::RemoveRoute);
    let (j, cleanup) = Journal::open(&path, &os).await.expect("start 2");
    assert_eq!(cleanup.kept.len(), 1);
    assert_eq!(j.outstanding().count(), 1);
    // The failed route rode the tun, so the OS dropped it with the tun; the
    // journal still keeps it, and the next start's revert is a no-op.
    assert!(matches!(cleanup.kept[0].0, Applied::Route(_)));
    drop(j);

    let (_, cleanup) = Journal::open(&path, &os).await.expect("start 3");
    assert_eq!((cleanup.reverted, cleanup.kept.len()), (1, 0));
    assert!(os.is_clean());
}

#[tokio::test]
async fn journal_remove_one() {
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    let uplink = os.uplink().await.unwrap().unwrap();
    let gw = "203.0.113.10".parse().unwrap();
    let old_pin = j
        .add_route(&os, &Route::gateway_pin(gw, &uplink))
        .await
        .expect("pin");

    // Network change: the pin moves to the new uplink. Old out first: like
    // the kernel, the fake holds one route per destination.
    let wifi = tunnelkeeper_platform::Uplink {
        iface: "en1".to_owned(),
        gateway: "198.51.100.1".parse().unwrap(),
    };
    os.set_uplink(Some(wifi.clone()));
    let new_pin = Route::gateway_pin(gw, &wifi);
    let err = j
        .add_route(&os, &new_pin)
        .await
        .expect_err("same host twice");
    assert!(matches!(
        err,
        JournalError::Platform(PlatformError::AlreadyExists(_))
    ));
    j.remove(&os, old_pin).await.expect("drop old pin");
    j.add_route(&os, &new_pin).await.expect("new pin");
    j.remove(&os, old_pin)
        .await
        .expect("remove twice is a no-op");

    assert_eq!(
        os.state().routes.into_iter().collect::<Vec<_>>(),
        vec![new_pin]
    );
    assert_eq!(j.outstanding().count(), 1);
    drop(j);
    let (_, cleanup) = Journal::open(&path, &os).await.expect("reopen");
    assert_eq!(cleanup.reverted, 1);
    assert!(os.is_clean());
}

/// The journal holds only header, `Applied` records and done marks: no
/// field where a secret could ride (V5, V6). Also checks file mode 0600.
#[tokio::test]
async fn journal_holds_only_applied_records() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, path) = journal_path();
    let os = FakePlatform::new();
    let (mut j, _) = Journal::open(&path, &os).await.expect("open");
    let tun = full_tunnel(&mut j, &os).await;
    os.fail_next(Op::AddRoute);
    let _ = j.add_route(&os, &into(&tun, "10.0.0.0/8")).await;

    let text = fs::read_to_string(&path).unwrap();
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let obj = v.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        match keys.as_slice() {
            ["journal"] | ["done"] => {}
            ["apply", "id"] => {
                let _: Applied = serde_json::from_value(obj["apply"].clone()).unwrap();
            }
            other => panic!("unexpected journal line keys {other:?}"),
        }
    }
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let dir = path.parent().unwrap();
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
}
