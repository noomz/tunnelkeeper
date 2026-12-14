//! Browser-first SAML (§C.gui T46, V46): the default browser does the IdP login.
//!
//! GP: the GUI's own prelogin (`default-browser=4`) to the prompt's `saml_server`; a reply with
//! `saml-default-browser=yes` gives the IdP URL for the browser, whose final page hands
//! `globalprotectcallback:` to this app (the agent binds it, V46). Forti (`saml_browser` Profiles):
//! a listener on `127.0.0.1:8020` takes the Gateway's `/?id=` redirect; the id buys `SVPNCOOKIE`
//! at `/remote/saml/auth_id`. Anything this cannot do → the built-in window (T32).
//!
//! The GUI's own Gateway requests use rustls with the Profile's SPKI pin and nothing else (V36):
//! the check runs inside the handshake, so a wrong key gets no request byte. No pin → OS trust.
//! Values (cookies, ids, usernames) are never logged; only their length.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tunnelkeeper_api::wire::{AnswerValues, PromptId};
use tunnelkeeper_profile::Settings;
use url::Url;
use zeroize::Zeroizing;

use crate::agent::Cmd;
use crate::saml::{self, Prelogin, Target};

/// Where FortiGate's `redirect=1` login ends (FortiClient's fixed port).
pub const FORTI_PORT: u16 = 8020;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const REPLY_MAX: usize = 1 << 20;
const LOCAL_HEAD_MAX: usize = 8 << 10;
const LOCAL_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// openconnect's GP user agent: some portals answer other agents differently.
const GP_USER_AGENT: &str = "PAN GlobalProtect";

// ---- pinned HTTPS ----

/// ring: rustls ≥ 0.23.48 marks it deprecated for lacking post-quantum key exchange. The only other
/// provider, aws-lc, carries the OpenSSL licence (not in `deny.toml`, §C.lic); these are short
/// login exchanges with the Gateway, whose session key never travels here.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SHA-256 of a certificate's DER SubjectPublicKeyInfo (the `server_cert_sha256` pin, B17).
pub fn spki_sha256(der: &[u8]) -> Option<[u8; 32]> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(Sha256::digest(cert.tbs_certificate.subject_pki.raw).into())
}

fn parse_pin(hex: &str) -> Option<[u8; 32]> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// V36: the leaf's key hash equals the pin, and the handshake is signed by that key. No CA
/// check, no name check (as openconnect `--servercert`).
#[derive(Debug)]
struct Pinned {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
    mismatch: Arc<AtomicBool>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if spki_sha256(end_entity) == Some(self.pin) {
            Ok(ServerCertVerified::assertion())
        } else {
            self.mismatch.store(true, Ordering::SeqCst);
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
pub enum HttpsError {
    /// The Gateway's key is not the Profile's pin: nothing was sent.
    KeyMismatch,
    /// Anything else (no reply, OS trust refused, oversize body). Text holds no URL.
    Other(String),
}

/// One client per login: its own TLS trust, no proxy, no redirects, no cookies kept.
pub struct Https {
    client: reqwest::Client,
    mismatch: Arc<AtomicBool>,
}

impl Https {
    /// `pin` = the Profile's `server_cert_sha256` (64 hex); None → OS trust.
    pub fn new(pin: Option<&str>, user_agent: Option<&str>) -> Result<Self, String> {
        let provider = provider();
        let mismatch = Arc::new(AtomicBool::new(false));
        let verifier: Arc<dyn ServerCertVerifier> = match pin {
            Some(hex) => Arc::new(Pinned {
                pin: parse_pin(hex).ok_or("the Profile's server key pin is not 64 hex")?,
                provider: provider.clone(),
                mismatch: mismatch.clone(),
            }),
            None => Arc::new(
                rustls_platform_verifier::Verifier::new(provider.clone())
                    .map_err(|e| format!("OS trust: {e}"))?,
            ),
        };
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let mut b = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        if let Some(ua) = user_agent {
            b = b.user_agent(ua);
        }
        let client = b.build().map_err(|e| e.without_url().to_string())?;
        Ok(Self { client, mismatch })
    }

    fn error(&self, e: reqwest::Error) -> HttpsError {
        if self.mismatch.load(Ordering::SeqCst) {
            HttpsError::KeyMismatch
        } else {
            HttpsError::Other(e.without_url().to_string())
        }
    }

    /// Sends `req`; status + `Set-Cookie` values + body (≤ 1 MiB).
    pub async fn send(&self, req: reqwest::RequestBuilder) -> Result<Reply, HttpsError> {
        let mut r = req.send().await.map_err(|e| self.error(e))?;
        let status = r.status().as_u16();
        let set_cookie = r
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| Zeroizing::new(s.to_owned())))
            .collect();
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = r.chunk().await.map_err(|e| self.error(e))? {
            if body.len() + chunk.len() > REPLY_MAX {
                return Err(HttpsError::Other("reply too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status,
            set_cookie,
            body,
        })
    }

    pub fn post_form(&self, url: Url, body: &'static str) -> reqwest::RequestBuilder {
        self.client
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
    }

    pub fn get(&self, url: Url) -> reqwest::RequestBuilder {
        self.client.get(url)
    }
}

pub struct Reply {
    pub status: u16,
    pub set_cookie: Vec<Zeroizing<String>>,
    pub body: Zeroizing<Vec<u8>>,
}

// ---- the login task ----

/// What the task tells the agent (`Cmd::Browser`).
#[derive(Debug)]
pub enum Step {
    /// Open this URL in the default browser; the login now waits there.
    Open(Url),
    /// No browser flow here: the built-in window instead.
    Window,
    /// The Gateway's key is not the Profile's pin (V36): stop, no fallback.
    KeyMismatch,
    /// The browser login ended without a result.
    Failed,
    /// Forti: `SVPNCOOKIE` from `auth_id`.
    Answer(AnswerValues),
}

/// One browser login for one prompt.
pub struct Job {
    pub prompt: PromptId,
    pub profile: String,
    pub target: Target,
    pub tx: mpsc::UnboundedSender<Cmd>,
}

/// The running task; dropping it stops it (and closes the 8020 listener).
#[derive(Default)]
pub struct Running(Option<tokio::task::AbortHandle>);

impl Running {
    pub fn spawn(job: Job) -> Self {
        Self(Some(tokio::spawn(run(job)).abort_handle()))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

/// The Profile's pin and Forti `saml_browser` flag, read through the agent (`profile_get`).
async fn profile_trust(job: &Job) -> Option<(Option<String>, bool)> {
    let (tx, rx) = oneshot::channel();
    job.tx.send(Cmd::ProfileGet(job.profile.clone(), tx)).ok()?;
    let (toml, _) = rx.await.ok()?.ok()?;
    let p = tunnelkeeper_profile::validate(&toml).ok()?;
    match p.settings {
        Settings::Globalprotect(s) => Some((s.server_cert_sha256, false)),
        Settings::FortiSsl(s) => Some((s.server_cert_sha256, s.saml && s.saml_browser)),
        _ => None,
    }
}

async fn run(job: Job) {
    let step = match profile_trust(&job).await {
        None => Step::Window,
        Some((pin, _)) if job.target.gp => gp(&job, pin.as_deref()).await,
        Some((pin, true)) => return forti(&job, pin.as_deref()).await,
        Some((_, false)) => Step::Window,
    };
    let _ = job.tx.send(Cmd::Browser(job.prompt.clone(), step));
}

async fn gp(job: &Job, pin: Option<&str>) -> Step {
    let Some(url) = job
        .target
        .stage
        .and_then(|s| saml::gp_prelogin_url(&job.target.server, s))
    else {
        return Step::Window;
    };
    let https = match Https::new(pin, Some(GP_USER_AGENT)) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("browser: no client: {e}");
            return Step::Window;
        }
    };
    match https
        .send(https.post_form(url, saml::GP_PRELOGIN_BODY))
        .await
    {
        Ok(r) if r.status == 200 => {
            let xml = String::from_utf8_lossy(&r.body);
            match saml::gp_prelogin(&xml) {
                Prelogin::Browser(u) => Step::Open(u),
                Prelogin::NotOffered => {
                    eprintln!("browser: GP prelogin offers no browser flow");
                    Step::Window
                }
            }
        }
        Ok(r) => {
            eprintln!("browser: GP prelogin status {}", r.status);
            Step::Window
        }
        Err(HttpsError::KeyMismatch) => Step::KeyMismatch,
        Err(HttpsError::Other(e)) => {
            eprintln!("browser: GP prelogin: {e}");
            Step::Window
        }
    }
}

/// Forti: listen, send the browser, trade the first `id` for `SVPNCOOKIE`, then close (V46).
async fn forti(job: &Job, pin: Option<&str>) {
    let send = |s| {
        let _ = job.tx.send(Cmd::Browser(job.prompt.clone(), s));
    };
    let listener = match TcpListener::bind(("127.0.0.1", FORTI_PORT)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("browser: 127.0.0.1:{FORTI_PORT} not free ({e}): built-in window");
            return send(Step::Window);
        }
    };
    let https = match Https::new(pin, None) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("browser: no client: {e}");
            return send(Step::Window);
        }
    };
    send(Step::Open(saml::forti_browser_url(&job.target.login_url)));
    loop {
        let Ok((mut conn, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Some(id) = read_local_id(&mut conn).await else {
            // A favicon or a stray request: say so, keep waiting for the redirect.
            reply(&mut conn, 404, &page(false)).await;
            continue;
        };
        drop(listener);
        eprintln!("browser: Forti redirect, id len={}", id.len());
        let step = match saml::forti_auth_id_url(&job.target.server, &id) {
            None => Step::Failed,
            Some(url) => match https.send(https.get(url)).await {
                Ok(r) => saml::forti_from_set_cookie(
                    &job.target.server,
                    r.set_cookie.iter().map(|c| c.as_str()),
                )
                .map_or(Step::Failed, Step::Answer),
                Err(HttpsError::KeyMismatch) => Step::KeyMismatch,
                Err(HttpsError::Other(e)) => {
                    eprintln!("browser: Forti auth_id: {e}");
                    Step::Failed
                }
            },
        };
        let ok = matches!(step, Step::Answer(_));
        reply(&mut conn, if ok { 200 } else { 400 }, &page(ok)).await;
        return send(step);
    }
}

/// The request head (≤ 8 KiB, ≤ 10 s) → its `id`, if it is the Gateway's redirect.
async fn read_local_id(conn: &mut TcpStream) -> Option<Zeroizing<String>> {
    let mut head = Zeroizing::new(Vec::with_capacity(1024));
    let read = async {
        let mut buf = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < LOCAL_HEAD_MAX {
            let n = conn.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
        }
        Some(())
    };
    tokio::time::timeout(LOCAL_READ_TIMEOUT, read)
        .await
        .ok()??;
    saml::forti_local_id(std::str::from_utf8(&head).ok()?)
}

async fn reply(conn: &mut TcpStream, status: u16, html: &str) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Bad Request",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; img-src data:; style-src 'unsafe-inline'\r\n\
         Connection: close\r\n\r\n",
        html.len()
    );
    let _ = conn.write_all(head.as_bytes()).await;
    let _ = conn.write_all(html.as_bytes()).await;
    let _ = conn.shutdown().await;
}

/// The browser tab after the Forti redirect (mockup `.planning/t46/ui/forti-*.html`): no Profile
/// name, no outside resources.
pub fn page(ok: bool) -> String {
    let icon =
        base64::engine::general_purpose::STANDARD.encode(include_bytes!("../ui/app-icon.png"));
    let (title, mark, text) = if ok {
        (
            "Signed in",
            "✓ Tunnelkeeper got your sign-in",
            "You can close this tab. Tunnelkeeper finishes connecting by itself.",
        )
    } else {
        (
            "Sign-in not finished",
            "This page did not get a sign-in from the Gateway.",
            "Go back to Tunnelkeeper and choose Try again.",
        )
    };
    let tone = if ok { "var(--ok)" } else { "var(--err)" };
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="light dark"><title>Tunnelkeeper</title><style>
:root{{color-scheme:light dark;--bg:#F5F5F7;--card:#FFF;--fg:rgba(0,0,0,.86);--fg2:rgba(0,0,0,.54);--ok:#1F9D55;--err:#C4271B}}
@media (prefers-color-scheme:dark){{:root{{--bg:#1C1C1E;--card:#2C2C2E;--fg:rgba(255,255,255,.88);--fg2:rgba(255,255,255,.55);--ok:#32D74B;--err:#FF6961}}}}
html,body{{margin:0;height:100%;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,system-ui,"Cantarell","Ubuntu",sans-serif}}
main{{min-height:100%;display:grid;place-items:center;padding:24px;box-sizing:border-box}}
.card{{background:var(--card);border-radius:16px;padding:32px 36px;max-width:380px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.08),0 8px 24px rgba(0,0,0,.06)}}
img{{width:72px;height:72px}}h1{{font-size:20px;margin:14px 0 6px}}.mark{{font-weight:600;color:{tone}}}p{{margin:6px 0 0;color:var(--fg2)}}
</style></head><body><main><div class="card"><img src="data:image/png;base64,{icon}" alt=""><h1>{title}</h1><p class="mark">{mark}</p><p>{text}</p></div></main></body></html>"#
    )
}

// ---- the window ----

/// Where a browser login stands (the window's state).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Starting,
    Waiting,
    Failed,
    KeyMismatch,
    NoOpener,
}

/// What `browser.html` draws.
#[derive(Debug, Clone, Serialize)]
pub struct View {
    pub title: String,
    pub host: String,
    pub state: State,
    /// Only with `no_opener`: the address to copy.
    pub url: Option<String>,
    pub expires_in_s: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Open browser again / Try again: a fresh login.
    Again,
    /// Sign in here instead: the built-in window.
    Window,
    /// Not now: stop this login; the prompt stays open (menu).
    NotNow,
}

#[cfg(test)]
mod tests;
