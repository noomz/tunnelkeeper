//! Network change watch (§C.arch T19): a thread with its own runtime reads
//! netlink link/address/route events and bumps the counter only when the
//! uplink or a physical address changes, so the Daemon's own tun routes and
//! addresses never reset backoff.

use std::sync::Weak;
use std::time::Duration;

use futures_util::StreamExt;
use rtnetlink::MulticastGroup;

use super::Shared;

const QUIET: Duration = Duration::from_millis(300);
const REOPEN: Duration = Duration::from_secs(5);
/// Idle wake-up: lets the thread end once the Platform is dropped.
const IDLE: Duration = Duration::from_secs(60);
const GROUPS: [MulticastGroup; 4] = [
    MulticastGroup::Link,
    MulticastGroup::Ipv4Ifaddr,
    MulticastGroup::Ipv6Ifaddr,
    MulticastGroup::Ipv4Route,
];

pub(crate) fn spawn(shared: Weak<Shared>) {
    let _ = std::thread::Builder::new()
        .name("tunnelkeeper-netwatch".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(run(&shared));
        });
}

async fn run(shared: &Weak<Shared>) {
    let Some(first) = shared.upgrade() else {
        return;
    };
    let mut last = first.fingerprint().await;
    drop(first);
    while shared.strong_count() > 0 {
        let Ok((conn, _handle, mut events)) = rtnetlink::new_multicast_connection(&GROUPS) else {
            tokio::time::sleep(REOPEN).await;
            continue;
        };
        let task = tokio::spawn(conn);
        loop {
            match tokio::time::timeout(IDLE, events.next()).await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) if shared.strong_count() > 0 => continue,
                Err(_) => break,
            }
            // Drain until the socket stays quiet, then look once.
            while let Ok(Some(_)) = tokio::time::timeout(QUIET, events.next()).await {}
            let Some(s) = shared.upgrade() else {
                break;
            };
            let now = s.fingerprint().await;
            if now != last {
                last = now;
                s.changes.send_modify(|n| *n += 1);
            }
        }
        task.abort();
    }
}
