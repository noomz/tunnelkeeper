//! T5 spike: `globalprotectcallback:` URLs the OS hands to the GUI (§C.gui, GP browser-first SAML).
//! T46 turns a callback into a cookie submit; until then the GUI only records that one arrived.
//! A real callback payload carries the GP prelogin cookie, so only probe nonces are recorded verbatim.

use std::io::Write;

use tauri::{AppHandle, Manager, Runtime};

pub const GP_CALLBACK_SCHEME: &str = "globalprotectcallback";
const PROBE_PREFIX: &str = "tk-probe-";
const LOG_FILE: &str = "deeplink.log";

#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// `globalprotectcallback:tk-probe-<nonce>`, sent by `ci/*_deeplink_probe.sh`.
    Probe(String),
    /// Anything else on the GP scheme: a real callback. Only its size is kept.
    GpCallback { payload_len: usize },
    /// Another scheme (not configured, so the OS should never send one).
    Other,
}

pub fn classify(url: &str) -> Received {
    let Some((scheme, rest)) = url.split_once(':') else {
        return Received::Other;
    };
    if !scheme.eq_ignore_ascii_case(GP_CALLBACK_SCHEME) {
        return Received::Other;
    }
    let payload = rest.trim_start_matches('/');
    if let Some(nonce) = payload.strip_prefix(PROBE_PREFIX)
        && !nonce.is_empty()
        && nonce.len() <= 64
        && nonce.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Received::Probe(nonce.to_owned());
    }
    Received::GpCallback {
        payload_len: payload.len(),
    }
}

impl Received {
    pub fn log_line(&self) -> String {
        match self {
            Received::Probe(nonce) => format!("probe {nonce}"),
            Received::GpCallback { payload_len } => format!("gp_callback len={payload_len}"),
            Received::Other => "other_scheme".to_owned(),
        }
    }
}

/// Appends one line per URL to `<app log dir>/deeplink.log`.
pub fn record<R: Runtime>(app: &AppHandle<R>, url: &str) {
    let line = classify(url).log_line();
    let written = app.path().app_log_dir().and_then(|dir| {
        std::fs::create_dir_all(&dir)?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(LOG_FILE))?;
        writeln!(f, "{line}")?;
        Ok(())
    });
    if let Err(e) = written {
        eprintln!("deeplink: cannot record ({e}): {line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deeplink_never_logs_payload() {
        let cookie =
            "globalprotectcallback:PHByZWxvZ2luLWNvb2tpZT5zZWNyZXQ8L3ByZWxvZ2luLWNvb2tpZT4=";
        let got = classify(cookie);
        assert_eq!(
            got,
            Received::GpCallback {
                payload_len: cookie.len() - "globalprotectcallback:".len()
            }
        );
        assert!(!got.log_line().contains("PHByZWxv"));

        assert_eq!(
            classify("globalprotectcallback:tk-probe-abc123"),
            Received::Probe("abc123".into())
        );
        assert_eq!(
            classify("globalprotectcallback://tk-probe-abc123"),
            Received::Probe("abc123".into())
        );
        // A nonce that is not plain alphanumerics is treated as a real callback, not echoed.
        let tricky = classify("globalprotectcallback:tk-probe-abc/secret");
        assert!(matches!(tricky, Received::GpCallback { .. }));
        assert!(!tricky.log_line().contains("secret"));
        assert_eq!(classify("https://example.com/x"), Received::Other);
        assert_eq!(classify("no-scheme"), Received::Other);
    }

    /// Without %u the launcher need not pass the URL (B2); the autostart entry must not carry one.
    #[test]
    fn linux_desktop_entries() {
        let main = include_str!("../../../packaging/linux/tunnelkeeper-gui.desktop");
        let exec = main.lines().find_map(|l| l.strip_prefix("Exec=")).unwrap();
        assert!(exec.ends_with(" %u"), "Exec must end in ' %u': {exec}");
        let mime = main
            .lines()
            .find_map(|l| l.strip_prefix("MimeType="))
            .unwrap();
        assert!(
            mime.split(';')
                .any(|m| m == "x-scheme-handler/globalprotectcallback")
        );

        let auto = include_str!("../../../packaging/linux/tunnelkeeper-gui-autostart.desktop");
        assert!(!auto.contains("%u") && !auto.contains("%U"));
        assert!(auto.lines().any(|l| l.starts_with("Exec=")));
        // A conffile: it outlives 'apt remove tunnelkeeper-gui'; TryExec stops a login running a missing binary.
        assert!(
            auto.lines().any(|l| l == "TryExec=tunnelkeeper-gui"),
            "autostart entry lacks TryExec=tunnelkeeper-gui"
        );
        // Installed as the path the GUI's start-at-login switch looks for.
        assert_eq!(
            crate::autostart::xdg::SYSTEM,
            "/etc/xdg/autostart/tunnelkeeper-gui.desktop"
        );
    }

    #[test]
    fn gp_callback_scheme_configured() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let schemes = &conf["plugins"]["deep-link"]["desktop"]["schemes"];
        assert!(
            schemes
                .as_array()
                .is_some_and(|s| s.iter().any(|v| v == GP_CALLBACK_SCHEME)),
            "tauri.conf.json plugins.deep-link.desktop.schemes lacks {GP_CALLBACK_SCHEME}: {schemes}"
        );
    }
}
