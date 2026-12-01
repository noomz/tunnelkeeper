//! `profile edit <name>`, visudo-style: the Profile goes to a private
//! temp file, the user's editor opens it, and only a copy that validates is
//! sent back, with the `rev` it was read at (`profile_conflict` if someone
//! else saved meanwhile). A Profile holds no secret (V15), so the temp file
//! holds none either.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use tunnelkeeper_api::wire::Command;
use tunnelkeeper_api::{ClientError, ErrorCode};

use super::profile::check;
use super::reach;

pub async fn edit(socket: &Path, name: String) -> ExitCode {
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let (orig, rev) = match client
        .request(Command::ProfileGet { name: name.clone() })
        .await
    {
        Ok(r) => (r.toml.unwrap_or_default(), r.rev),
        Err(e) => {
            eprintln!("tunnelkeeper: {name}: {e}");
            return ExitCode::FAILURE;
        }
    };
    // 0600, removed on drop unless kept.
    let tmp = match tempfile::Builder::new()
        .prefix(&format!("tunnelkeeper-{name}-"))
        .suffix(".toml")
        .tempfile()
    {
        Ok(t) => t,
        Err(e) => {
            eprintln!("tunnelkeeper: temp file: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = std::fs::write(tmp.path(), &orig) {
        eprintln!("tunnelkeeper: {}: {e}", tmp.path().display());
        return ExitCode::FAILURE;
    }
    loop {
        if let Err(e) = run_editor(tmp.path()) {
            eprintln!("tunnelkeeper: editor: {e}; nothing saved");
            return ExitCode::FAILURE;
        }
        let new = match std::fs::read_to_string(tmp.path()) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("tunnelkeeper: {}: {e}", tmp.path().display());
                return ExitCode::FAILURE;
            }
        };
        if new == orig {
            eprintln!("{name}: no changes");
            return ExitCode::SUCCESS;
        }
        let errs = match check(None, &new) {
            Ok(()) => match client
                .request(Command::ProfilePut {
                    name: name.clone(),
                    toml: new,
                    base_rev: rev.clone(),
                })
                .await
            {
                Ok(_) => {
                    eprintln!("{name}: saved");
                    return ExitCode::SUCCESS;
                }
                Err(ClientError::Api(e)) if e.code == ErrorCode::ProfileInvalid => e.errors,
                Err(e) => {
                    let conflict =
                        matches!(&e, ClientError::Api(a) if a.code == ErrorCode::ProfileConflict);
                    if conflict {
                        eprintln!(
                            "{name}: changed by someone else since you opened it; not saved."
                        );
                    } else {
                        eprintln!("tunnelkeeper: {name}: {e}; not saved.");
                    }
                    match tmp.keep() {
                        Ok((_, path)) => eprintln!("Your copy: {}", path.display()),
                        Err(e) => eprintln!("tunnelkeeper: keeping your copy failed: {e}"),
                    }
                    return ExitCode::FAILURE;
                }
            },
            Err(errs) => errs,
        };
        eprintln!("{name}: not valid:");
        for e in &errs {
            eprintln!("  {e}");
        }
        if !again() {
            eprintln!("{name}: nothing saved");
            return ExitCode::FAILURE;
        }
    }
}

/// `$VISUAL`, else `$EDITOR`, else `vi`; run through `sh` so the
/// variable may carry arguments.
fn run_editor(path: &Path) -> std::io::Result<()> {
    let editor = ["VISUAL", "EDITOR"]
        .iter()
        .filter_map(std::env::var_os)
        .find(|v| !v.is_empty())
        .unwrap_or_else(|| "vi".into());
    let mut script = editor;
    script.push(" \"$1\"");
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(path)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("exited with {status}")))
    }
}

/// "What now?" like visudo: (e)dit again or (q)uit.
fn again() -> bool {
    let stdin = std::io::stdin();
    loop {
        eprint!("What now? (e)dit again, (q)uit without saving: ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        match line.trim() {
            "e" | "E" => return true,
            "q" | "Q" | "x" => return false,
            _ => {}
        }
    }
}
