//! The root-owned tree the Daemon runs from (V12): the launcher finds
//! Engines at `<canonical exe dir>/../libexec/tunnelkeeper/` and refuses
//! them unless the file and every ancestor are root-owned and not
//! group/other-writable. `target/` under a home dir never passes.
//!
//! ```text
//! /var/lib/tk-l1/<pid>/stage/bin/tunnelkeeper
//! /var/lib/tk-l1/<pid>/stage/libexec/tunnelkeeper/{openvpn,openconnect,charon}
//! ```
//!
//! On disk, not in /run: a debug build is large and /run is a small tmpfs
//! (VMs). Per-test sandbox dirs stay under [`root`] in /run.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::cmd::is_root;

pub const ENGINES: [&str; 3] = ["openvpn", "openconnect", "charon"];

/// Root of this test process's per-test sandbox dirs (small, tmpfs).
pub fn root() -> PathBuf {
    PathBuf::from(format!("/run/tk-l1/{}", std::process::id()))
}

/// This test process's staged binaries (disk).
fn stage_dir() -> PathBuf {
    PathBuf::from(format!("/var/lib/tk-l1/{}/stage", std::process::id()))
}

fn env_path(name: &str) -> PathBuf {
    let v = std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} unset: run the L1 suite through ci/l1/run.sh"));
    fs::canonicalize(&v).unwrap_or_else(|e| panic!("{name}={v:?}: {e}"))
}

fn install(from: &Path, to: &Path, mode: u32) {
    fs::copy(from, to)
        .unwrap_or_else(|e| panic!("copy {} -> {}: {e}", from.display(), to.display()));
    fs::set_permissions(to, fs::Permissions::from_mode(mode)).unwrap();
}

/// Stages once per test process; returns the stage dir.
pub fn stage() -> &'static Path {
    static STAGE: OnceLock<PathBuf> = OnceLock::new();
    STAGE.get_or_init(|| {
        assert!(is_root(), "L1 needs root (systemd-run, netns, docker)");
        let exe = env_path("TK_L1_EXE");
        let engines = env_path("TK_L1_ENGINES");
        let stage = stage_dir();
        let _ = fs::remove_dir_all(&stage);
        let libexec = stage.join("libexec/tunnelkeeper");
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::create_dir_all(&libexec).unwrap();
        let mut dir = Some(stage.as_path());
        while let Some(d) = dir {
            if d.starts_with("/var/lib/tk-l1") {
                fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
            }
            dir = d.parent();
        }
        fs::set_permissions(&libexec, fs::Permissions::from_mode(0o755)).unwrap();
        install(&exe, &stage.join("bin/tunnelkeeper"), 0o755);
        for e in ENGINES {
            install(&engines.join(e), &libexec.join(e), 0o755);
        }
        stage
    })
}

pub fn exe() -> PathBuf {
    stage().join("bin/tunnelkeeper")
}
