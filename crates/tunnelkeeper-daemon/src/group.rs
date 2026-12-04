//! macOS: the Daemon creates the socket group when it is missing and adds the console user, once,
//! on creation only (§C.pkg, B29, user 2026-12-04). Linux: the package creates it; nothing here.

use std::path::Path;

/// Absolute path: never PATH (V12 spirit; the Daemon runs as root).
pub const DSEDITGROUP: &str = "/usr/sbin/dseditgroup";

/// The user logged in at the console, as (name, uid). Root = the login window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Console {
    pub name: String,
    pub uid: u32,
}

/// The commands that make `group` exist and hold the console user. Empty when it exists.
pub fn plan(group: &str, exists: bool, console: Option<&Console>) -> Vec<Vec<String>> {
    if exists {
        return Vec::new();
    }
    let argv = |args: &[&str]| args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    let mut cmds = vec![argv(&[
        DSEDITGROUP,
        "-o",
        "create",
        "-r",
        "Tunnelkeeper",
        group,
    ])];
    if let Some(c) = console.filter(|c| c.uid != 0 && !c.name.is_empty() && c.name != "loginwindow")
    {
        cmds.push(argv(&[
            DSEDITGROUP,
            "-o",
            "edit",
            "-a",
            &c.name,
            "-t",
            "user",
            group,
        ]));
    }
    cmds
}

/// Owner of `/dev/console` = the user at the screen (root at the login window).
pub fn console_user(dev: &Path) -> Option<Console> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata(dev).ok()?.uid();
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
    Some(Console {
        name: user.name,
        uid,
    })
}

/// Runs [`plan`]. Creation failing is an error; adding the user only logs (the hint covers it).
#[cfg(target_os = "macos")]
pub fn ensure(group: &str) -> std::io::Result<()> {
    let exists = nix::unistd::Group::from_name(group)?.is_some();
    let console = console_user(Path::new("/dev/console"));
    for (i, argv) in plan(group, exists, console.as_ref()).iter().enumerate() {
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env_clear()
            .output()?;
        // Logged by uid: the account name stays out of the log.
        if i == 0 {
            if !out.status.success() {
                return Err(std::io::Error::other(format!(
                    "{DSEDITGROUP} create {group}: {}",
                    out.status
                )));
            }
            tracing::info!(group, "created socket group");
        } else if out.status.success() {
            tracing::info!(
                group,
                uid = console.as_ref().map(|c| c.uid),
                "added console user to socket group"
            );
        } else {
            tracing::warn!(group, status = %out.status, "could not add console user to socket group");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> Console {
        Console {
            name: "alice".into(),
            uid: 501,
        }
    }

    #[test]
    fn existing_group_is_left_alone() {
        assert!(plan("tunnelkeeper", true, Some(&alice())).is_empty());
    }

    #[test]
    fn creates_then_adds_console_user_by_absolute_path() {
        let p = plan("tunnelkeeper", false, Some(&alice()));
        assert_eq!(
            p,
            vec![
                vec![
                    DSEDITGROUP,
                    "-o",
                    "create",
                    "-r",
                    "Tunnelkeeper",
                    "tunnelkeeper"
                ],
                vec![
                    DSEDITGROUP,
                    "-o",
                    "edit",
                    "-a",
                    "alice",
                    "-t",
                    "user",
                    "tunnelkeeper"
                ],
            ]
        );
        assert!(p.iter().all(|a| a[0].starts_with('/')));
    }

    #[test]
    fn no_member_at_login_window_or_for_root() {
        for c in [
            None,
            Some(Console {
                name: "root".into(),
                uid: 0,
            }),
            Some(Console {
                name: "loginwindow".into(),
                uid: 88,
            }),
        ] {
            assert_eq!(plan("tunnelkeeper", false, c.as_ref()).len(), 1, "{c:?}");
        }
    }

    #[test]
    fn console_user_reads_the_file_owner() {
        let f = std::env::temp_dir().join(format!("tk-console-{}", std::process::id()));
        std::fs::write(&f, b"").unwrap();
        let me = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .unwrap();
        let got = console_user(&f);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(
            got,
            Some(Console {
                name: me.name,
                uid: me.uid.as_raw()
            })
        );
    }
}
