//! `profile list|show|add|delete|validate|import` (I.cli, §C.profile).
//! Everything is validated here first (`tunnelkeeper-profile`), so a bad
//! Profile is refused without the Daemon; the Daemon validates again.

use std::path::Path;
use std::process::ExitCode;

use tunnelkeeper_api::wire::Command;
use tunnelkeeper_api::{ClientError, ErrorCode};

use super::reach;
use super::status::wire;

pub async fn list(socket: &Path) -> ExitCode {
    let client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let profiles = client.mirror().profiles();
    let width = profiles
        .iter()
        .map(|p| p.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    println!("{:width$}  {:13}  VALID", "NAME", "PROTOCOL");
    for p in profiles {
        let protocol = p.protocol.as_ref().map(wire).unwrap_or_else(|| "-".into());
        let valid = if p.valid { "yes" } else { "no" };
        println!("{:width$}  {protocol:13}  {valid}", p.name);
    }
    ExitCode::SUCCESS
}

pub async fn show(socket: &Path, name: String) -> ExitCode {
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    match client
        .request(Command::ProfileGet { name: name.clone() })
        .await
    {
        Ok(r) => {
            let toml = r.toml.unwrap_or_default();
            print!("{toml}");
            if !toml.ends_with('\n') {
                println!();
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&name, &e),
    }
}

pub async fn delete(socket: &Path, name: String) -> ExitCode {
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    match client
        .request(Command::ProfileDelete {
            name: name.clone(),
            base_rev: None,
        })
        .await
    {
        Ok(_) => {
            eprintln!("deleted {name}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&name, &e),
    }
}

fn fail(name: &str, e: &ClientError) -> ExitCode {
    eprintln!("tunnelkeeper: {name}: {e}");
    ExitCode::FAILURE
}

/// Local check; prints every error.
pub fn check(name: Option<&str>, toml: &str) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    if let Some(n) = name
        && let Err(e) = tunnelkeeper_profile::validate_name(n)
    {
        errs.push(format!("name: {e}"));
    }
    if let Err(es) = tunnelkeeper_profile::validate(toml) {
        errs.extend(es.iter().map(ToString::to_string));
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

pub fn validate_file(file: &Path) -> ExitCode {
    let toml = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("tunnelkeeper: {}: {e}", file.display());
            return ExitCode::FAILURE;
        }
    };
    match check(None, &toml) {
        Ok(()) => {
            eprintln!("{}: ok", file.display());
            ExitCode::SUCCESS
        }
        Err(errs) => {
            for e in errs {
                eprintln!("{}: {e}", file.display());
            }
            ExitCode::FAILURE
        }
    }
}

/// TOML basic string.
fn toml_str(s: &str) -> String {
    let mut out = String::from('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// GlobalProtect Profile for `profile add --protocol globalprotect`.
pub fn gp_toml(portal: &str, gateway: Option<&str>, hip: bool) -> String {
    let mut t = format!(
        "version = 1\nprotocol = \"globalprotect\"\n\n[globalprotect]\nportal = {}\n",
        toml_str(portal)
    );
    if let Some(g) = gateway {
        t.push_str(&format!("gateway = {}\n", toml_str(g)));
    }
    if hip {
        t.push_str("hip = true\n");
    }
    t
}

/// Create-only put: an existing Profile is never replaced.
async fn put_new(client: &mut tunnelkeeper_api::Client, name: &str, toml: String) -> bool {
    match client
        .request(Command::ProfilePut {
            name: name.to_owned(),
            toml,
            base_rev: None,
        })
        .await
    {
        Ok(_) => {
            eprintln!("added {name}");
            true
        }
        Err(ClientError::Api(e)) if e.code == ErrorCode::ProfileConflict => {
            eprintln!(
                "tunnelkeeper: {name}: a Profile with this name exists; use `tunnelkeeper profile edit {name}`"
            );
            false
        }
        Err(e) => {
            eprintln!("tunnelkeeper: {name}: {e}");
            false
        }
    }
}

pub async fn add(socket: &Path, name: String, toml: String) -> ExitCode {
    if let Err(errs) = check(Some(&name), &toml) {
        for e in errs {
            eprintln!("{name}: {e}");
        }
        return ExitCode::FAILURE;
    }
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    if put_new(&mut client, &name, toml).await {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub async fn import(socket: &Path, file: &Path, name: Option<String>, print: bool) -> ExitCode {
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("tunnelkeeper: {}: {e}", file.display());
            return ExitCode::FAILURE;
        }
    };
    let stem = file
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "imported".into());
    let format = tunnelkeeper_import::detect(&bytes);
    let results = match tunnelkeeper_import::import(&bytes, format, &stem) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tunnelkeeper: {}: {e}", file.display());
            return ExitCode::FAILURE;
        }
    };
    let mut ok = Vec::new();
    let mut rejected = false;
    for r in results {
        match r {
            Ok(i) => ok.push(i),
            Err(rej) => {
                rejected = true;
                eprintln!("{}: not imported:", rej.name);
                for e in &rej.errors {
                    eprintln!("  {e}");
                }
            }
        }
    }
    if name.is_some() && ok.len() != 1 {
        eprintln!(
            "tunnelkeeper: --name needs exactly one connection; {} holds {}",
            file.display(),
            ok.len()
        );
        return ExitCode::FAILURE;
    }
    for i in &mut ok {
        if let Some(n) = &name {
            i.name.clone_from(n);
        }
        for note in &i.notes {
            eprintln!("{}: {note}", i.name);
        }
        if !i.offers.is_empty() {
            let fields: Vec<String> = i
                .offers
                .iter()
                .map(|o| format!("{:?}", o.field).to_lowercase())
                .collect();
            eprintln!(
                "{}: the file holds {}; not saved, enter them when `connect` asks",
                i.name,
                fields.join(", ")
            );
        }
    }
    if print {
        let many = ok.len() > 1;
        for i in &ok {
            if many {
                println!("# --- {} ---", i.name);
            }
            print!("{}", i.toml);
        }
        return if rejected {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    if let Some(n) = &name
        && let Err(e) = tunnelkeeper_profile::validate_name(n)
    {
        eprintln!("tunnelkeeper: --name: {e}");
        return ExitCode::FAILURE;
    }
    if ok.is_empty() {
        return ExitCode::FAILURE;
    }
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let mut all = !rejected;
    for i in ok {
        all &= put_new(&mut client, &i.name, i.toml).await;
    }
    if all {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gp_add_builds_valid_profile() {
        let t = gp_toml(
            "https://portal.example.com/global-protect",
            Some("gw1.example.com"),
            true,
        );
        tunnelkeeper_profile::validate(&t).expect("valid");
        assert!(t.contains("hip = true") && t.contains("gateway = \"gw1.example.com\""));
        let t = gp_toml("portal.example.com", None, false);
        tunnelkeeper_profile::validate(&t).expect("valid");
        // Quotes cannot break out of the string.
        let t = gp_toml("x\"\nprotocol = \"ipsec", None, false);
        assert!(tunnelkeeper_profile::validate(&t).is_err());
        assert_eq!(
            t.lines().filter(|l| l.starts_with("protocol")).count(),
            1,
            "{t}"
        );
    }
}
