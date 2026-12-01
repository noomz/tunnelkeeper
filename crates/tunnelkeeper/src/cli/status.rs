//! `status` and `disconnect` (I.cli).

use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;
use tunnelkeeper_api::Mirror;
use tunnelkeeper_api::wire::{Command, PromptKind, TunnelId, TunnelInfo, TunnelState};

use super::reach;

/// Wire name of a serde enum value.
pub fn wire<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub async fn status(socket: &Path, json: bool) -> ExitCode {
    let client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let m = client.mirror();
    let tunnels: Vec<TunnelInfo> = m.tunnels().cloned().collect();
    if json {
        match serde_json::to_string_pretty(&tunnels) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("tunnelkeeper: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", table(m));
    }
    ExitCode::SUCCESS
}

/// `ID PROFILE STATE DETAIL`, one row per Tunnel.
pub fn table(m: &Mirror) -> String {
    let rows: Vec<[String; 4]> = m
        .tunnels()
        .map(|t| {
            let kind = t.prompt.as_ref().and_then(|p| m.prompt(p)).map(|p| p.kind);
            [
                t.id.to_string(),
                t.profile.clone(),
                wire(&t.state),
                detail(t, kind),
            ]
        })
        .collect();
    let head = ["ID", "PROFILE", "STATE", "DETAIL"].map(String::from);
    let mut width = [0; 3];
    for r in std::iter::once(&head).chain(&rows) {
        for (w, c) in width.iter_mut().zip(r) {
            *w = (*w).max(c.chars().count());
        }
    }
    let mut out = String::new();
    for r in std::iter::once(&head).chain(&rows) {
        let line = format!(
            "{:w0$}  {:w1$}  {:w2$}  {}",
            r[0],
            r[1],
            r[2],
            r[3],
            w0 = width[0],
            w1 = width[1],
            w2 = width[2]
        );
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Reason, retry/attempt, prompt kind, warnings.
pub fn detail(t: &TunnelInfo, prompt: Option<PromptKind>) -> String {
    let mut parts = Vec::new();
    if let Some(r) = &t.reason {
        parts.push(wire(r));
    }
    if let Some(a) = t.attempt {
        parts.push(format!("attempt {a}"));
    }
    if let Some(s) = t.retry_in_s {
        parts.push(format!("retry in {s}s"));
    }
    if let Some(k) = prompt
        && matches!(t.state, TunnelState::NeedsInput | TunnelState::Reauth)
    {
        parts.push(format!("needs {}", wire(&k)));
    }
    for w in &t.warnings {
        parts.push(wire(w));
    }
    if t.profile_outdated {
        parts.push("profile_outdated".into());
    }
    parts.join(", ")
}

pub async fn disconnect(socket: &Path, tunnel: String) -> ExitCode {
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    match client
        .request(Command::Disconnect {
            tunnel: TunnelId(tunnel.clone()),
        })
        .await
    {
        Ok(_) => {
            eprintln!("{tunnel}: disconnecting");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tunnelkeeper: disconnect {tunnel}: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnelkeeper_api::wire::{Engine, FailReason, Warning};

    fn t(state: TunnelState) -> TunnelInfo {
        TunnelInfo {
            id: TunnelId::new(1, 1),
            profile: "office".into(),
            state,
            engine: Engine::Openvpn2,
            gateway: None,
            prompt: None,
            reason: None,
            attempt: None,
            retry_in_s: None,
            profile_outdated: false,
            warnings: vec![],
        }
    }

    #[test]
    fn detail_lists_reason_retry_prompt_warnings() {
        let mut f = t(TunnelState::Failed);
        f.reason = Some(FailReason::AuthFailed);
        assert_eq!(detail(&f, None), "auth_failed");
        let mut r = t(TunnelState::Reconnecting);
        r.attempt = Some(2);
        r.retry_in_s = Some(8);
        assert_eq!(detail(&r, None), "attempt 2, retry in 8s");
        let n = t(TunnelState::NeedsInput);
        assert_eq!(detail(&n, Some(PromptKind::Otp)), "needs otp");
        let mut u = t(TunnelState::Up);
        u.warnings = vec![Warning::DnsUnused];
        u.profile_outdated = true;
        assert_eq!(detail(&u, None), "dns_unused, profile_outdated");
    }
}
