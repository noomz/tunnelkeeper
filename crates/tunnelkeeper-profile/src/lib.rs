//! Profile TOML schema and validation, shared by the Daemon and Clients.
//!
//! [`validate`] turns Profile TOML (§C.profile) into a typed [`Profile`], or
//! lists every problem it finds, not only the first. Nothing here touches
//! files: the Daemon's store and the CLI pass text in.
#![forbid(unsafe_code)]

mod host;
mod ipsec;
mod openvpn;

/// The `.ovpn` line reader the validator uses, shared with the importer.
pub mod ovpn {
    pub use crate::openvpn::{Entry, Item, USER_MARKERS, entries};
}
mod profile;
mod walk;

pub use profile::{
    FortiSsl, Fragmentation, Globalprotect, Ike, IkeMode, Ipsec, Ipv6Leak, Openvpn, Profile,
    Protocol, Remote, Settings,
};
pub use walk::Invalid;

/// The only `version` this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// Parses and checks one Profile. On failure returns every error found.
pub fn validate(toml: &str) -> Result<Profile, Vec<Invalid>> {
    profile::validate(toml)
}

/// Checks a Profile name: it is also the file name, so a slug `[a-z0-9-]`
/// of 1 to 64 characters that does not start or end with `-`.
pub fn validate_name(name: &str) -> Result<(), Invalid> {
    let msg = if name.is_empty() || name.len() > 64 {
        "must be 1 to 64 characters"
    } else if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        "only a-z, 0-9 and - are allowed"
    } else if name.starts_with('-') || name.ends_with('-') {
        "must not start or end with -"
    } else {
        return Ok(());
    };
    Err(Invalid::new("name", msg))
}
