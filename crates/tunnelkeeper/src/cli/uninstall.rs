//! `uninstall` (§C.pkg). macOS: disconnect every Tunnel and wait until the
//! Daemon has removed them (routes + DNS reverted), then unregister the
//! LaunchDaemon. The Daemon does no teardown of its own on stop yet (B23,
//! T41), so the order matters. Profiles and saved credentials stay.
//! Linux: the package manager removes the Daemon (`prerm`).

use std::path::Path;
use std::process::ExitCode;
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use tunnelkeeper_api::wire::Command;
#[cfg(target_os = "macos")]
use tunnelkeeper_api::{Client, Update};

#[cfg(target_os = "macos")]
use super::reach;

/// Frozen identifier (§C.pkg, V29).
#[cfg(target_os = "macos")]
const DAEMON_PLIST: &str = "space.noomz.tunnelkeeper.daemon.plist";
#[cfg(target_os = "macos")]
const TEARDOWN_WAIT: Duration = Duration::from_secs(30);

#[cfg(not(target_os = "macos"))]
pub async fn uninstall(_socket: &Path) -> ExitCode {
    eprintln!("On Linux the package manager removes tunnelkeeper:");
    eprintln!("  Debian/Ubuntu: sudo apt remove tunnelkeeper   (purge also deletes Profiles)");
    eprintln!("  Arch:          sudo pacman -R tunnelkeeper-bin");
    ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
pub async fn uninstall(socket: &Path) -> ExitCode {
    match reach::attach(socket).await {
        Ok(mut client) => {
            if !teardown(&mut client).await {
                eprintln!(
                    "Not unregistering: Tunnels are still up. Disconnect them and run uninstall again."
                );
                return ExitCode::FAILURE;
            }
        }
        // Nothing to tear down without a running Daemon.
        Err(_) => eprintln!("Daemon not reachable; unregistering it anyway."),
    }
    use tunnelkeeper_platform::macos_service::{Service, unregister};
    match unregister(Service::Daemon {
        plist: DAEMON_PLIST,
    }) {
        Ok(()) => {
            eprintln!("Daemon unregistered. Profiles and saved credentials were kept.");
            eprintln!("Drag Tunnelkeeper.app to the Trash to finish.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tunnelkeeper: unregister: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Disconnects every Tunnel; true once the Daemon lists none.
#[cfg(target_os = "macos")]
async fn teardown(client: &mut Client) -> bool {
    let ids: Vec<_> = client.mirror().tunnels().map(|t| t.id.clone()).collect();
    for id in ids {
        eprintln!("{id}: disconnecting");
        if let Err(e) = client
            .request(Command::Disconnect { tunnel: id.clone() })
            .await
        {
            eprintln!("tunnelkeeper: disconnect {id}: {e}");
        }
    }
    let wait = async {
        while client.mirror().tunnels().next().is_some() {
            match client.next_update().await {
                Ok(Update::Event(_) | Update::Resynced) => {}
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    };
    tokio::time::timeout(TEARDOWN_WAIT, wait).await.is_ok()
}
