//! What to tell the user when the Daemon socket cannot be reached (I.cli,
//! §C.pkg): missing group → `usermod -aG` (macOS `dseditgroup -o edit -a`); macOS Daemon down → open the app.

use std::io::ErrorKind;

/// Socket group (§C.api).
pub const GROUP: &str = "tunnelkeeper";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Linux,
}

impl Os {
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

/// Where the caller stands with the socket group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Membership {
    /// Active in this login session.
    Active,
    /// Listed in the group database, but this session started before.
    NeedsRelogin,
    /// Not a member; holds the user name for the `usermod` line.
    Missing(String),
    /// Group or user unknown.
    Unknown,
}

/// Looks the caller up in the group database.
pub fn membership() -> Membership {
    use nix::unistd::{Group, User, getuid};
    let Ok(Some(group)) = Group::from_name(GROUP) else {
        return Membership::Unknown;
    };
    let Ok(Some(user)) = User::from_uid(getuid()) else {
        return Membership::Unknown;
    };
    let listed = group.mem.iter().any(|m| m == &user.name);
    if user.gid == group.gid || in_session(group.gid, listed) {
        Membership::Active
    } else if listed {
        Membership::NeedsRelogin
    } else {
        Membership::Missing(user.name)
    }
}

/// Whether this process carries the group (Linux: supplementary groups).
#[cfg(not(target_os = "macos"))]
fn in_session(gid: nix::unistd::Gid, _listed: bool) -> bool {
    nix::unistd::getgroups().is_ok_and(|gs| gs.contains(&gid))
}

/// macOS resolves membership through Directory Services per check, so a
/// listed member needs no new login.
#[cfg(target_os = "macos")]
fn in_session(_gid: nix::unistd::Gid, listed: bool) -> bool {
    listed
}

/// The hint line for a failed attach. `membership` is only asked when the
/// socket refused permission.
pub fn hint(
    os: Os,
    kind: Option<ErrorKind>,
    membership: impl FnOnce() -> Membership,
) -> Option<String> {
    match (os, kind?) {
        (Os::MacOs, ErrorKind::PermissionDenied) => Some(match membership() {
            Membership::Missing(user) => {
                format!(
                    "You are not in the {GROUP} group. An administrator can add you:\n  sudo dseditgroup -o edit -a {user} -t user {GROUP}"
                )
            }
            _ => format!("Permission denied: the socket belongs to group {GROUP}."),
        }),
        (Os::Linux, ErrorKind::PermissionDenied) => Some(match membership() {
            Membership::Missing(user) => format!(
                "You are not in the {GROUP} group. Run:\n  sudo usermod -aG {GROUP} {user}\nthen log out and back in."
            ),
            Membership::NeedsRelogin => {
                format!("You were added to the {GROUP} group; log out and back in to use it.")
            }
            Membership::Active | Membership::Unknown => {
                format!("Permission denied: the socket belongs to group {GROUP}.")
            }
        }),
        (Os::MacOs, ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            Some("The Daemon is not running: open Tunnelkeeper.app.".into())
        }
        (Os::Linux, ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            Some("The Daemon is not running: sudo systemctl start tunnelkeeper".into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_hint_prints_usermod() {
        let h = hint(Os::Linux, Some(ErrorKind::PermissionDenied), || {
            Membership::Missing("alice".into())
        })
        .unwrap();
        assert!(h.contains("sudo usermod -aG tunnelkeeper alice"), "{h}");
        let h = hint(Os::Linux, Some(ErrorKind::PermissionDenied), || {
            Membership::NeedsRelogin
        })
        .unwrap();
        assert!(
            h.contains("log out and back in") && !h.contains("usermod"),
            "{h}"
        );
    }

    #[test]
    fn macos_group_hint_has_no_usermod() {
        let h = hint(Os::MacOs, Some(ErrorKind::PermissionDenied), || {
            Membership::Missing("alice".into())
        })
        .unwrap();
        assert!(
            h.contains("sudo dseditgroup -o edit -a alice -t user tunnelkeeper")
                && !h.contains("usermod"),
            "{h}"
        );
    }

    #[test]
    fn unreachable_hint_per_os() {
        let never = || -> Membership { panic!("membership asked without EACCES") };
        let mac = hint(Os::MacOs, Some(ErrorKind::NotFound), never).unwrap();
        assert!(mac.contains("open Tunnelkeeper.app"));
        let mac = hint(Os::MacOs, Some(ErrorKind::ConnectionRefused), never).unwrap();
        assert!(mac.contains("open Tunnelkeeper.app"));
        let linux = hint(Os::Linux, Some(ErrorKind::NotFound), never).unwrap();
        assert!(linux.contains("systemctl start tunnelkeeper"));
        assert_eq!(hint(Os::Linux, None, never), None);
    }
}
