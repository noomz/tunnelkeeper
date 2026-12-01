//! `profile list|show|add|delete|validate|import` (I.cli, §C.profile).
//! Everything is validated here first (`tunnelkeeper-profile`), so a bad
//! Profile is refused without the Daemon; the Daemon validates again.

use std::path::Path;
use std::process::ExitCode;

use tunnelkeeper_api::wire::Command;
use tunnelkeeper_api::{ClientError, ErrorCode};
use tunnelkeeper_import::{Field, Imported, Offer, Pkcs12Error};
use zeroize::Zeroizing;

use super::status::wire;
use super::{connect, keychain, reach, term};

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

pub async fn import(
    socket: &Path,
    file: &Path,
    name: Option<String>,
    print: bool,
    connect_now: Option<bool>,
) -> ExitCode {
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
            eprintln!("{}: the file holds {}", i.name, fields.join(", "));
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
    if connect_now == Some(true) && ok.len() != 1 {
        eprintln!(
            "tunnelkeeper: --connect needs exactly one connection; {} holds {}",
            file.display(),
            ok.len()
        );
        return ExitCode::FAILURE;
    }
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let mut all = !rejected;
    let mut added = Vec::new();
    for mut i in ok {
        let toml = std::mem::take(&mut i.toml);
        if put_new(&mut client, &i.name, toml).await {
            added.push(i);
        } else {
            all = false;
        }
    }
    drop(client);
    let code = if all {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    match added.as_mut_slice() {
        [one] => match then_connect(socket, one, connect_now).await {
            Some(c) if all => c,
            _ => code,
        },
        many => {
            for i in many.iter().filter(|i| !i.offers.is_empty()) {
                not_saved(&i.name);
            }
            code
        }
    }
}

fn not_saved(name: &str) {
    eprintln!(
        "{name}: the imported credentials are not saved; `tunnelkeeper connect {name}` asks for them"
    );
}

/// After a one-Profile import: connect when asked to (`--connect`, or yes
/// on a tty when the file held credentials), so the offers answer its
/// prompts and are saved once it is up (V33). Returns connect's exit code.
async fn then_connect(
    socket: &Path,
    i: &mut Imported,
    connect_now: Option<bool>,
) -> Option<ExitCode> {
    let has_offers = !i.offers.is_empty();
    let go = match connect_now {
        Some(go) => go,
        None if has_offers && term::stdin_is_tty() => ask_connect(),
        None => false,
    };
    if !go {
        if has_offers {
            not_saved(&i.name);
        }
        return None;
    }
    let offers = offers(&i.name, std::mem::take(&mut i.offers));
    let opts = connect::Options {
        save: has_offers.then_some(true),
        offers,
    };
    Some(connect::connect(socket, i.name.clone(), opts).await)
}

fn ask_connect() -> bool {
    loop {
        term::ask("Connect now to save the imported credentials? [Y/n]");
        match term::read_now(false) {
            Ok(l) => match keychain::yes_no(&l) {
                Some(b) => return b,
                None => eprintln!("(answer y or n)"),
            },
            Err(_) => return false,
        }
    }
}

/// Offers by keychain field name. A PKCS#12 bundle is opened here (its
/// password asked, no echo) into `cert` + `key`.
fn offers(name: &str, list: Vec<Offer>) -> Vec<(String, Zeroizing<String>)> {
    let mut out = Vec::new();
    for o in list {
        let field = match o.field {
            Field::Username => "username",
            Field::Password => "password",
            Field::Cert => "cert",
            Field::Key => "key",
            Field::Pkcs12 => {
                out.extend(open_pkcs12(name, &o.value));
                continue;
            }
        };
        out.push((field.to_owned(), o.value));
    }
    out
}

const P12_TRIES: u32 = 3;

fn open_pkcs12(name: &str, b64: &str) -> Vec<(String, Zeroizing<String>)> {
    let Some(der) = tunnelkeeper_import::pkcs12_from_base64(b64) else {
        eprintln!("{name}: the <pkcs12> block is not base64; the certificate prompt will ask");
        return Vec::new();
    };
    for _ in 0..P12_TRIES {
        term::ask("Password for the imported PKCS#12 certificate");
        let Ok(pw) = term::read_now(true) else {
            break;
        };
        match tunnelkeeper_import::pkcs12_to_pem(&der, &pw) {
            Ok(c) => return vec![("cert".into(), c.cert), ("key".into(), c.key)],
            Err(Pkcs12Error::WrongPassword) => eprintln!("Wrong password."),
            Err(e) => {
                eprintln!("{name}: {e}");
                break;
            }
        }
    }
    eprintln!("{name}: certificate not opened; the certificate prompt will ask");
    Vec::new()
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
