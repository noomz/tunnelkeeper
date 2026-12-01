//! PKCS#12 → PEM for the certificate prompt (§C.api, T27). Fixtures made
//! with OpenSSL 1.1.1 from `fixtures/p12/{cert,key}.pem` (throwaway EC key,
//! self-signed CN=tk-fixture), password `tunnelkeeper`:
//! `legacy-rc2.p12` (1.1 default: RC2-40 certs, 3DES key), `legacy-3des.p12`,
//! `aes.p12` (PBES2 AES-256, HMAC-SHA256), `nokey.p12` (certificate only).
#![forbid(unsafe_code)]

use tunnelkeeper_import::{Pkcs12Error, pkcs12_from_base64, pkcs12_to_pem};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/p12/");

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}{name}")).unwrap()
}

fn text(name: &str) -> String {
    String::from_utf8(read(name)).unwrap()
}

#[test]
fn pkcs12_legacy_and_aes_to_pem() {
    for f in ["legacy-rc2.p12", "legacy-3des.p12", "aes.p12"] {
        let c = pkcs12_to_pem(&read(f), "tunnelkeeper").unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(c.cert.as_str(), text("cert.pem"), "{f} cert");
        assert_eq!(c.key.as_str(), text("key.pem"), "{f} key");
    }
}

#[test]
fn pkcs12_errors() {
    assert_eq!(
        pkcs12_to_pem(&read("legacy-rc2.p12"), "wrong").unwrap_err(),
        Pkcs12Error::WrongPassword
    );
    assert_eq!(
        pkcs12_to_pem(&read("aes.p12"), "wrong").unwrap_err(),
        Pkcs12Error::WrongPassword
    );
    assert_eq!(
        pkcs12_to_pem(&read("nokey.p12"), "tunnelkeeper").unwrap_err(),
        Pkcs12Error::NoKey
    );
    assert!(matches!(
        pkcs12_to_pem(b"not a p12", "x").unwrap_err(),
        Pkcs12Error::Unreadable(_)
    ));
}

#[test]
fn pkcs12_inline_base64_block() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(read("legacy-3des.p12"));
    // As an .ovpn <pkcs12> block: wrapped lines.
    let block: String = b64
        .as_bytes()
        .chunks(64)
        .map(|c| format!("{}\n", std::str::from_utf8(c).unwrap()))
        .collect();
    let der = pkcs12_from_base64(&block).unwrap();
    let c = pkcs12_to_pem(&der, "tunnelkeeper").unwrap();
    assert_eq!(c.key.as_str(), text("key.pem"));
    assert!(pkcs12_from_base64("not*base64").is_none());
    assert_eq!(format!("{c:?}"), "ClientCert(<redacted>)");
}
