//! Foreign Profile format parsers for Clients: `.ovpn`, FortiClient's
//! macOS `vpn.plist` and its XML export (§C.profile, I.import). The
//! Daemon never links this crate (V14).
//!
//! Every [`Imported`] Profile already passed [`tunnelkeeper_profile::validate`]
//! (V15). Secrets and the username a source holds come back as [`Offer`]s
//! for the importing user's keychain, never in the TOML. Nothing here reads
//! files or touches a keychain: callers pass bytes in and save offers only
//! after the Gateway accepts them (V33).
#![forbid(unsafe_code)]

mod forti;
mod ovpn;
mod pkcs12;
mod plist_src;
mod toml_out;
mod xml_src;

use std::fmt;
use std::net::Ipv4Addr;

pub use pkcs12::{ClientCert, Pkcs12Error, pkcs12_from_base64, pkcs12_to_pem};

use tunnelkeeper_profile::Invalid;
use zeroize::Zeroizing;

/// A source format [`import`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Ovpn,
    FortiPlist,
    FortiXml,
}

/// Guesses the format from content: a plist (binary or XML), another XML
/// document (FortiClient export), else `.ovpn` text.
pub fn detect(bytes: &[u8]) -> Format {
    if bytes.starts_with(b"bplist00") {
        return Format::FortiPlist;
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]);
    let head = head.trim_start_matches('\u{feff}').trim_start();
    if !head.starts_with("<?xml") && !head.starts_with("<!") && !head.starts_with("<plist") {
        Format::Ovpn
    } else if head.contains("<plist") {
        Format::FortiPlist
    } else {
        Format::FortiXml
    }
}

/// Which keychain field an [`Offer`] fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Username,
    Password,
    /// PEM client certificate.
    Cert,
    /// PEM private key.
    Key,
    /// Base64 PKCS#12 bundle.
    Pkcs12,
}

/// A value the source held that belongs in the user's keychain. Zeroed on
/// drop; `Debug` never shows it.
pub struct Offer {
    pub field: Field,
    pub value: Zeroizing<String>,
}

impl fmt::Debug for Offer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Offer({:?}, <redacted>)", self.field)
    }
}

/// One Profile read from the source.
#[derive(Debug)]
pub struct Imported {
    /// Suggested Profile name: a valid slug, unique within this import.
    pub name: String,
    /// Profile TOML; passed `validate`.
    pub toml: String,
    pub offers: Vec<Offer>,
    /// What was converted, dropped or should be checked; never a secret.
    pub notes: Vec<String>,
}

/// One connection the source holds that cannot become a Profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub name: String,
    /// Every problem: the importer's own, then the validator's.
    pub errors: Vec<Invalid>,
}

/// The source as a whole could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable(pub String);

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreadable {}

/// Imports every connection in `bytes`. A `.ovpn` holds one, named after
/// `stem` (the file name without extension); FortiClient sources hold
/// several, named after themselves. One bad connection never hides the
/// others.
pub fn import(
    bytes: &[u8],
    format: Format,
    stem: &str,
) -> Result<Vec<Result<Imported, Rejected>>, Unreadable> {
    let drafts = match format {
        Format::Ovpn => vec![ovpn::import(&String::from_utf8_lossy(bytes), stem)],
        Format::FortiPlist => plist_src::read(bytes)?
            .into_iter()
            .map(forti::draft)
            .collect(),
        Format::FortiXml => xml_src::read(bytes)?
            .into_iter()
            .map(forti::draft)
            .collect(),
    };
    let mut taken = Vec::new();
    Ok(drafts.into_iter().map(|d| d.finish(&mut taken)).collect())
}

/// An import before validation.
pub(crate) struct Draft {
    /// Source name, not yet a slug.
    pub name: String,
    /// None: the importer could not build a Profile; `errors` say why.
    pub toml: Option<String>,
    pub offers: Vec<Offer>,
    pub notes: Vec<String>,
    pub errors: Vec<Invalid>,
    /// `.ovpn` only: source line number of each emitted config line, so
    /// validator errors name the line the user wrote.
    pub config_lines: Vec<usize>,
}

impl Draft {
    pub fn new(name: impl Into<String>) -> Self {
        Draft {
            name: name.into(),
            toml: None,
            offers: Vec::new(),
            notes: Vec::new(),
            errors: Vec::new(),
            config_lines: Vec::new(),
        }
    }

    pub fn error(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.errors.push(Invalid {
            path: path.into(),
            msg: msg.into(),
        });
    }

    pub fn offer(&mut self, field: Field, value: impl Into<String>) {
        let value = Zeroizing::new(value.into());
        if !value.trim().is_empty() {
            self.offers.push(Offer { field, value });
        }
    }

    fn finish(self, taken: &mut Vec<String>) -> Result<Imported, Rejected> {
        let name = unique(slug(&self.name), taken);
        let mut errors = self.errors;
        match self.toml {
            Some(toml) => {
                if let Err(found) = tunnelkeeper_profile::validate(&toml) {
                    let lines = &self.config_lines;
                    errors.extend(found.into_iter().map(|e| source_line(e, lines)));
                }
                if errors.is_empty() {
                    return Ok(Imported {
                        name,
                        toml,
                        offers: self.offers,
                        notes: self.notes,
                    });
                }
            }
            None if errors.is_empty() => {
                errors.push(Invalid {
                    path: "import".into(),
                    msg: "nothing to import".into(),
                });
            }
            None => {}
        }
        Err(Rejected { name, errors })
    }
}

/// `openvpn.config:N` of the emitted config → the source line it came from.
fn source_line(mut e: Invalid, lines: &[usize]) -> Invalid {
    let src = e
        .path
        .strip_prefix("openvpn.config:")
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|n| lines.get(n.checked_sub(1)?));
    if let Some(src) = src {
        e.path = format!("openvpn.config:{src}");
    }
    e
}

/// A Profile name from any source name: `[a-z0-9-]`, 1 to 64 characters.
fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(64);
    let out = out.trim_end_matches('-');
    if out.is_empty() {
        "imported".into()
    } else {
        out.into()
    }
}

fn unique(base: String, taken: &mut Vec<String>) -> String {
    let mut name = base.clone();
    let mut n = 2;
    while taken.contains(&name) {
        let suffix = format!("-{n}");
        let keep = base.len().min(64 - suffix.len());
        name = format!("{}{suffix}", base[..keep].trim_end_matches('-'));
        n += 1;
    }
    taken.push(name.clone());
    name
}

/// Prefix length of a contiguous IPv4 netmask.
pub(crate) fn mask_prefix(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    (bits.leading_ones() + bits.trailing_zeros() == 32).then(|| bits.leading_ones() as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slug("REFGW"), "refgw");
        assert_eq!(slug("Branch VPN"), "branch-vpn");
        assert_eq!(slug("--a__b--"), "a-b");
        assert_eq!(slug("ภาษา"), "imported");
        assert_eq!(slug(&"x".repeat(80)).len(), 64);
        let mut taken = Vec::new();
        assert_eq!(unique("a".into(), &mut taken), "a");
        assert_eq!(unique("a".into(), &mut taken), "a-2");
        assert_eq!(unique("a".into(), &mut taken), "a-3");
        let long = "y".repeat(64);
        assert_eq!(unique(long.clone(), &mut taken), long);
        assert_eq!(unique(long, &mut taken).len(), 64);
    }

    #[test]
    fn masks() {
        let m = |s: &str| mask_prefix(s.parse().unwrap());
        assert_eq!(m("255.255.255.255"), Some(32));
        assert_eq!(m("255.0.0.0"), Some(8));
        assert_eq!(m("0.0.0.0"), Some(0));
        assert_eq!(m("255.0.255.0"), None);
    }
}
