//! Real keychain round trip (macOS login keychain / Secret Service).
//! Manual: `cargo test -p tunnelkeeper-keychain --test keychain_smoke -- --ignored`.
//! Writes items under a throwaway Profile and forgets them at the end.
#![forbid(unsafe_code)]

use tunnelkeeper_keychain::Store;

fn round_trip(s: &dyn Store) {
    let p = format!("tk-smoke-{}", std::process::id());
    let _ = s.forget(&p);
    assert!(s.get(&p, "password").unwrap().is_none());
    s.put(&p, "username", "alice").unwrap();
    s.put(&p, "password", "pw-1").unwrap();
    let got = s.get(&p, "password").unwrap().unwrap();
    assert_eq!((got.value.as_str(), got.stale), ("pw-1", false));
    s.mark_stale(&p, "password").unwrap();
    s.mark_stale(&p, "psk").unwrap(); // absent: no-op
    let got = s.get(&p, "password").unwrap().unwrap();
    assert_eq!(
        (got.value.as_str(), got.stale),
        ("pw-1", true),
        "stale kept, not deleted"
    );
    s.put(&p, "password", "pw-2").unwrap();
    let got = s.get(&p, "password").unwrap().unwrap();
    assert_eq!(
        (got.value.as_str(), got.stale),
        ("pw-2", false),
        "replace clears stale"
    );
    let multi = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    s.put(&p, "cert", multi).unwrap();
    assert_eq!(s.get(&p, "cert").unwrap().unwrap().value.as_str(), multi);
    assert_eq!(s.forget(&p).unwrap(), 3);
    assert!(s.get(&p, "username").unwrap().is_none());
    assert_eq!(s.forget(&p).unwrap(), 0);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "touches the user's login keychain"]
fn keychain_smoke_macos() {
    round_trip(&tunnelkeeper_keychain::Keychain::new());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "touches the user's Secret Service collection"]
fn keychain_smoke_linux() {
    round_trip(&tunnelkeeper_keychain::SecretStore::new());
}
