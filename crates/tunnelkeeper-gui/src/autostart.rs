//! "Start at login" (§C.gui): on by default, the user can turn it off.
//! macOS: `SMAppService.mainApp`. Linux: the package's `/etc/xdg/autostart` entry, switched off by a
//! same-named `Hidden=true` file in the user's own autostart dir (XDG Autostart).

#[cfg(target_os = "macos")]
mod os {
    use std::path::Path;

    use tunnelkeeper_platform::macos_service::{self as sm, Service, Status};

    const MARKER: &str = "start-at-login-set";

    pub fn is_on() -> Option<bool> {
        match sm::status(Service::MainApp) {
            Status::Enabled => Some(true),
            Status::NotRegistered | Status::NotFound | Status::RequiresApproval => Some(false),
            Status::Unknown(_) => None,
        }
    }

    pub fn set(on: bool) -> Result<(), String> {
        let r = if on {
            sm::register(Service::MainApp)
        } else {
            sm::unregister(Service::MainApp)
        };
        r.map_err(|e| e.to_string())
    }

    /// Turns it on once; the marker keeps a later "off" off. Only for the installed app (§C.gui).
    pub fn first_run(data_dir: &Path) -> Result<(), String> {
        let marker = data_dir.join(MARKER);
        let installed = std::env::current_exe().is_ok_and(|p| p.starts_with("/Applications"));
        if !installed || marker.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        set(true)?;
        std::fs::write(marker, b"").map_err(|e| e.to_string())
    }
}

#[cfg(not(target_os = "macos"))]
mod os {
    use std::path::Path;

    use super::xdg;

    pub fn is_on() -> Option<bool> {
        xdg::is_on(Path::new(xdg::SYSTEM), &xdg::user_file()?)
    }

    pub fn set(on: bool) -> Result<(), String> {
        let file = xdg::user_file().ok_or("no home directory")?;
        xdg::set(&file, on).map_err(|e| format!("{}: {e}", file.display()))
    }

    /// The packaged entry already starts it.
    pub fn first_run(_data_dir: &Path) -> Result<(), String> {
        Ok(())
    }
}

pub use os::{first_run, is_on, set};

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) mod xdg {
    use std::io;
    use std::path::{Path, PathBuf};

    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub const SYSTEM: &str = "/etc/xdg/autostart/tunnelkeeper-gui.desktop";
    const FILE: &str = "tunnelkeeper-gui.desktop";
    const OFF: &str = "[Desktop Entry]\nType=Application\nName=Tunnelkeeper\nHidden=true\n";

    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub fn user_file() -> Option<PathBuf> {
        let var = |k| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let config = var("XDG_CONFIG_HOME")
            .filter(|p| p.is_absolute())
            .or_else(|| Some(var("HOME")?.join(".config")))?;
        Some(config.join("autostart").join(FILE))
    }

    /// None = no packaged entry, nothing to switch.
    pub fn is_on(system: &Path, user: &Path) -> Option<bool> {
        if !system.exists() {
            return None;
        }
        let hidden = std::fs::read_to_string(user).is_ok_and(|t| {
            t.lines()
                .any(|l| l.trim().eq_ignore_ascii_case("hidden=true"))
        });
        Some(!hidden)
    }

    pub fn set(user: &Path, on: bool) -> io::Result<()> {
        if on {
            return match std::fs::remove_file(user) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        if let Some(dir) = user.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(user, OFF)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn user_file_switches_the_packaged_entry() {
            let dir = tempfile::tempdir().unwrap();
            let (system, user) = (
                dir.path().join("sys.desktop"),
                dir.path().join("a/b.desktop"),
            );
            assert_eq!(is_on(&system, &user), None);
            std::fs::write(&system, "[Desktop Entry]\n").unwrap();
            assert_eq!(is_on(&system, &user), Some(true));
            set(&user, false).unwrap();
            assert_eq!(is_on(&system, &user), Some(false));
            set(&user, true).unwrap();
            assert!(!user.exists());
            set(&user, true).unwrap();
            assert_eq!(is_on(&system, &user), Some(true));
        }
    }
}
