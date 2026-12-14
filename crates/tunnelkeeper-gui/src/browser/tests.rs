//! L0 for browser-first SAML (T46, V46): pinned HTTPS against a real local TLS server.

use std::sync::atomic::AtomicUsize;

use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

use super::*;

struct Server {
    port: u16,
    pin: String,
    /// Request bytes that reached the server's HTTP layer (after the handshake).
    got: Arc<AtomicUsize>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A TLS server with a fresh self-signed key; answers any request with `Set-Cookie` + "ok".
async fn server() -> Server {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["gw.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pin = hex(&Sha256::digest(
        rcgen::PublicKeyData::subject_public_key_info(&key),
    ));
    assert_eq!(
        spki_sha256(cert.der()).map(|h| hex(&h)),
        Some(pin.clone()),
        "SPKI hash = hash of the key's SubjectPublicKeyInfo"
    );
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let got = Arc::new(AtomicUsize::new(0));
    let g = got.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let (acceptor, g) = (acceptor.clone(), g.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    g.fetch_add(n, Ordering::SeqCst);
                    head.extend_from_slice(&buf[..n]);
                }
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=s3; path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Server { port, pin, got }
}

fn url(s: &Server) -> Url {
    Url::parse(&format!(
        "https://127.0.0.1:{}/remote/saml/auth_id?id=x",
        s.port
    ))
    .unwrap()
}

/// V36 / V46: the GUI's own request goes only to the pinned key; a wrong key gets no byte.
#[tokio::test]
async fn gui_https_pin_spki() {
    let s = server().await;

    let ok = Https::new(Some(&s.pin), None).unwrap();
    let r = ok.send(ok.get(url(&s))).await.unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, b"ok".as_slice()));
    assert_eq!(r.set_cookie[0].as_str(), "SVPNCOOKIE=s3; path=/");
    // Upper-case hex is the same pin (Profile validation allows both).
    let upper = Https::new(Some(&s.pin.to_uppercase()), None).unwrap();
    assert!(upper.send(upper.get(url(&s))).await.is_ok());
    let before = s.got.load(Ordering::SeqCst);
    assert!(before > 0);

    let mut wrong = s.pin.clone().into_bytes();
    wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
    let bad = Https::new(Some(std::str::from_utf8(&wrong).unwrap()), None).unwrap();
    assert!(matches!(
        bad.send(bad.get(url(&s))).await,
        Err(HttpsError::KeyMismatch)
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        s.got.load(Ordering::SeqCst),
        before,
        "request bytes reached a wrong key"
    );

    // No pin: OS trust, which never knows this self-signed key → refused, not a pin mismatch.
    let os = Https::new(None, None).unwrap();
    assert!(matches!(
        os.send(os.get(url(&s))).await,
        Err(HttpsError::Other(_))
    ));
    assert_eq!(s.got.load(Ordering::SeqCst), before);

    assert!(Https::new(Some("abc"), None).is_err());
}

/// Errors never carry the URL: a Forti `auth_id` URL holds the login id.
#[tokio::test]
async fn https_errors_hold_no_url() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let h = Https::new(None, None).unwrap();
    let u = Url::parse(&format!(
        "https://127.0.0.1:{port}/remote/saml/auth_id?id=SECRETID"
    ))
    .unwrap();
    let Err(HttpsError::Other(e)) = h.send(h.get(u)).await else {
        panic!("connect to a closed port succeeded")
    };
    assert!(!e.contains("SECRETID"), "{e}");
}

#[test]
fn done_page_is_self_contained() {
    for ok in [true, false] {
        let p = page(ok);
        assert!(p.starts_with("<!doctype html>"));
        assert!(
            !p.contains("http://") && !p.contains("https://"),
            "outside resource"
        );
        assert!(p.contains("data:image/png;base64,"));
    }
    assert!(page(true).contains("Signed in"));
    assert!(page(false).contains("Try again"));
}
