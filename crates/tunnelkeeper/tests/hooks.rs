//! The hook subcommands as openconnect runs them (T25, I.cli): the real
//! binary, through `/bin/sh -c` like openconnect's `--script`.
#![forbid(unsafe_code)]

use std::process::Command;

use tunnelkeeper_daemon::engine_hook;

const EXE: &str = env!("CARGO_BIN_EXE_tunnelkeeper");

/// V2 + V6: the hook reports allowlisted vars on a root pipe at fd 3 and
/// nothing else; a cookie or anything outside the allowlist stays out. As
/// root (L1) the hook runs as nobody, as openconnect runs it after `-U`.
#[test]
fn engine_hook_reports_allowlisted_env_on_fd() {
    use std::os::unix::process::CommandExt;
    let (mut read, write) = std::io::pipe().unwrap();
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(format!("'{EXE}' engine-hook"))
        .env_clear()
        .env("TUNNELKEEPER_HOOK_FD", "3")
        .env("reason", "connect")
        .env("TUNDEV", "utun9")
        .env("INTERNAL_IP4_ADDRESS", "10.9.0.2")
        .env("CISCO_SPLIT_INC", "1")
        .env("CISCO_SPLIT_INC_0_ADDR", "10.1.0.0")
        .env("COOKIE", "authcookie=secret")
        .env("PATH", "/usr/bin:/bin");
    if nix_is_root() {
        let (uid, gid) = nobody();
        cmd.uid(uid).gid(gid);
    }
    tunnelkeeper_platform::child::map_fds(&mut cmd, vec![(write.into(), 3)]).unwrap();
    let out = cmd.output().unwrap();
    drop(cmd);
    assert!(out.status.success(), "{out:?}");
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut line = String::new();
    std::io::Read::read_to_string(&mut read, &mut line).unwrap();
    assert!(!line.contains("secret"));
    let report = engine_hook::decode(&line).unwrap();
    assert_eq!(report["reason"], "connect");
    assert_eq!(report["TUNDEV"], "utun9");
    assert_eq!(report["CISCO_SPLIT_INC_0_ADDR"], "10.1.0.0");
    assert_eq!(report.len(), 5, "{report:?}");
}

fn nix_is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| o.stdout == b"0\n")
}

/// nobody's uid and primary gid, from `id`.
fn nobody() -> (u32, u32) {
    let id = |flag: &str| -> u32 {
        let out = Command::new("id").args([flag, "nobody"]).output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    (id("-u"), id("-g"))
}

/// A broken pipe or missing fd never fails openconnect's `connect`.
#[test]
fn engine_hook_exits_zero_without_fd() {
    let out = Command::new(EXE)
        .arg("engine-hook")
        .env_clear()
        .env("reason", "connect")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("TUNNELKEEPER_HOOK_FD"));
}

/// openconnect execs `--csd-wrapper` (us) with HIP argv only; the cookie
/// comes in env (patch 0001), the report goes to stdout.
#[test]
fn hip_argv_dispatches_to_hip_report() {
    let out = Command::new(EXE)
        .args([
            "--client-ip",
            "10.9.0.2",
            "--md5",
            "abcd",
            "--client-os",
            "Linux",
        ])
        .env_clear()
        .env(
            "COOKIE",
            "authcookie=s3cret&user=alice&domain=corp&computer=box",
        )
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let xml = String::from_utf8(out.stdout).unwrap();
    assert!(xml.starts_with("<?xml"));
    assert!(xml.contains("<md5-sum>abcd</md5-sum>"));
    assert!(xml.contains("<user-name>alice</user-name>"));
    assert!(!xml.contains("s3cret"));
}

/// Unpatched argv (`--cookie` first) or no cookie in env → HIP fails.
#[test]
fn hip_refuses_cookie_in_argv_or_missing_cookie() {
    let argv_cookie = Command::new(EXE)
        .args([
            "--cookie",
            "user=a",
            "--client-ip",
            "10.9.0.2",
            "--md5",
            "m",
        ])
        .env_clear()
        .output()
        .unwrap();
    assert!(!argv_cookie.status.success());
    let no_env = Command::new(EXE)
        .args(["--client-ip", "10.9.0.2", "--md5", "m"])
        .env_clear()
        .output()
        .unwrap();
    assert!(!no_env.status.success());
}
