//! PKCS#12 (`.p12`/`.pfx`, the `.ovpn` `<pkcs12>` block) → PEM client
//! certificate + private key, the form the certificate prompt answers with
//! (§C.api, T27). Client side only: the Daemon never parses it (V14).
//!
//! Legacy bundles (RC2-40 / 3DES, as OpenSSL 1.x and most VPN portals
//! export) and PBES2/AES ones are read. The PEM comes back in zeroizing
//! buffers; the parser's own copy of the key DER is not wiped, so it is
//! dropped as soon as the PEM is built.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
use zeroize::Zeroizing;

/// PEM client certificate (entity first, then its chain) and PKCS#8 key.
pub struct ClientCert {
    pub cert: Zeroizing<String>,
    pub key: Zeroizing<String>,
}

impl fmt::Debug for ClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientCert(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pkcs12Error {
    /// The integrity check failed: almost always a wrong password.
    WrongPassword,
    /// No private key with a certificate in the bundle.
    NoKey,
    /// Not PKCS#12, or a scheme the parser lacks.
    Unreadable(String),
}

impl fmt::Display for Pkcs12Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("wrong PKCS#12 password"),
            Self::NoKey => f.write_str("the PKCS#12 file holds no private key with a certificate"),
            Self::Unreadable(d) => write!(f, "cannot read the PKCS#12 file: {d}"),
        }
    }
}

impl std::error::Error for Pkcs12Error {}

/// Decrypts a PKCS#12 bundle.
pub fn pkcs12_to_pem(der: &[u8], password: &str) -> Result<ClientCert, Pkcs12Error> {
    let store =
        KeyStore::from_pkcs12(der, password, Pkcs12ImportPolicy::Strict).map_err(|e| match e {
            p12_keystore::error::Error::MacError(_) => Pkcs12Error::WrongPassword,
            e => Pkcs12Error::Unreadable(e.to_string()),
        })?;
    let (_, chain) = store.private_key_chain().ok_or(Pkcs12Error::NoKey)?;
    if chain.certs().is_empty() {
        return Err(Pkcs12Error::NoKey);
    }
    let blocks: Vec<Zeroizing<String>> = chain
        .certs()
        .iter()
        .map(|c| pem("CERTIFICATE", c.as_der()))
        .collect();
    let mut cert = Zeroizing::new(String::with_capacity(blocks.iter().map(|b| b.len()).sum()));
    for b in &blocks {
        cert.push_str(b);
    }
    let key = pem("PRIVATE KEY", chain.key().as_der());
    drop(store);
    Ok(ClientCert { cert, key })
}

/// The base64 text of an inline `<pkcs12>` block (any whitespace) → DER.
pub fn pkcs12_from_base64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let compact: Zeroizing<String> =
        Zeroizing::new(text.chars().filter(|c| !c.is_ascii_whitespace()).collect());
    let mut out = Zeroizing::new(Vec::with_capacity(compact.len() / 4 * 3 + 3));
    STANDARD.decode_vec(compact.as_bytes(), &mut out).ok()?;
    Some(out)
}

/// One PEM block, 64-column lines, built in place (no reallocation leaves
/// a copy behind).
fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let mut b64 = Zeroizing::new(String::with_capacity(der.len().div_ceil(3) * 4));
    STANDARD.encode_string(der, &mut *b64);
    let lines = b64.len().div_ceil(64);
    let mut out = Zeroizing::new(String::with_capacity(
        b64.len() + lines + 2 * (label.len() + 17),
    ));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        // base64 output is ASCII.
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}
