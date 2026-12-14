//! One Tunnel's secret store (§C.secret), sans IO. The driver in
//! [`crate::tunnels`] keeps one per Tunnel, outside the prompt broker.
//!
//! - Keeps reusable answers only: a `one_time` field is never stored (V7).
//! - Each value sits in its own locked, zeroizing [`LockedBytes`]. A value
//!   that cannot be locked is not kept; the next reconnect prompts again.
//! - [`Secrets::reuse`] answers an Engine prompt when every field is stored.
//!   The same fields asked again before the Tunnel is confirmed means the
//!   Gateway rejected them: the Tunnel fails `auth_failed`, no prompt.
//!   Only within one Engine session: a restart clears the marker.
//! - Wiped when the Tunnel fails, and zeroed on drop (removal, exit).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use tunnelkeeper_api::wire::{AnswerValues, PromptField, PromptKind};
use tunnelkeeper_platform::LockedBytes;

use crate::engine::PromptRequest;

#[derive(Debug, Default)]
pub struct Secrets {
    values: HashMap<(PromptKind, String), LockedBytes>,
    /// Field set answered from the store, not yet confirmed by
    /// `configured`/`resumed`.
    unconfirmed: Option<Asked>,
}

/// A prompt's kind and field names, sorted.
type Asked = (PromptKind, Vec<String>);

/// What to do with an Engine prompt.
#[derive(Debug)]
pub enum Reuse {
    /// Every field is stored: hand these to the Engine, open no prompt.
    Answer(AnswerValues),
    /// The stored answer to these same fields was just rejected.
    Rejected,
    /// Broadcast the prompt as usual.
    Ask,
}

impl Secrets {
    /// Keeps the reusable fields of an accepted answer, replacing older values.
    pub fn remember(&mut self, kind: PromptKind, fields: &[PromptField], values: &AnswerValues) {
        for f in fields.iter().filter(|f| !f.one_time) {
            let Some(value) = values.0.get(&f.name) else {
                continue;
            };
            let key = (kind, f.name.clone());
            match LockedBytes::new(value.as_bytes()) {
                Ok(locked) => {
                    self.values.insert(key, locked);
                }
                Err(e) => {
                    self.values.remove(&key);
                    tracing::warn!(?kind, field = %f.name, error = %e, "secret not kept: cannot lock memory");
                }
            }
        }
    }

    /// Answer `req` from the store when every field is stored and reusable.
    pub fn reuse(&mut self, req: &PromptRequest) -> Reuse {
        let asked = asked(req);
        if self.unconfirmed.as_ref() == Some(&asked) {
            return Reuse::Rejected;
        }
        let Some(values) = self.fill(req) else {
            return Reuse::Ask;
        };
        self.unconfirmed = Some(asked);
        Reuse::Answer(values)
    }

    /// The Tunnel got past authentication (stored answers worked), or a new
    /// Engine session starts: a re-ask only counts as a rejection within one
    /// session, so a transport failure is not taken for a rejection.
    pub fn confirmed(&mut self) {
        self.unconfirmed = None;
    }

    pub fn wipe(&mut self) {
        self.values.clear();
        self.unconfirmed = None;
    }

    /// Stored fields, names only (V6).
    pub fn fields(&self) -> Vec<(PromptKind, String)> {
        let mut out: Vec<_> = self.values.keys().cloned().collect();
        out.sort_by(|a, b| (a.0 as u8, &a.1).cmp(&(b.0 as u8, &b.1)));
        out
    }

    /// `line` with every stored value replaced by `<redacted>`: for Engine
    /// output before it is logged (§C.arch, V6).
    pub fn redact<'a>(&self, line: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(line);
        for locked in self.values.values() {
            let Ok(value) = std::str::from_utf8(locked.expose()) else {
                continue;
            };
            if !value.is_empty() && out.contains(value) {
                out = Cow::Owned(out.replace(value, "<redacted>"));
            }
        }
        out
    }

    fn fill(&self, req: &PromptRequest) -> Option<AnswerValues> {
        if req.fields.is_empty() {
            return None;
        }
        let mut values = BTreeMap::new();
        for f in &req.fields {
            if f.one_time {
                return None;
            }
            let locked = self.values.get(&(req.kind, f.name.clone()))?;
            let value = String::from_utf8(locked.expose().to_vec()).ok()?;
            values.insert(f.name.clone(), value);
        }
        Some(AnswerValues(values))
    }
}

fn asked(req: &PromptRequest) -> Asked {
    let mut names: Vec<String> = req.fields.iter().map(|f| f.name.clone()).collect();
    names.sort();
    (req.kind, names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, one_time: bool) -> PromptField {
        PromptField {
            name: name.into(),
            label: None,
            secret: true,
            one_time,
            blob: false,
        }
    }

    fn req(kind: PromptKind, fields: Vec<PromptField>) -> PromptRequest {
        PromptRequest {
            kind,
            fields,
            login_url: None,
            saml_server: None,
            gp_stage: None,
        }
    }

    fn values(pairs: &[(&str, &str)]) -> AnswerValues {
        AnswerValues(
            pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
        )
    }

    #[test]
    fn one_time_never_kept() {
        let mut s = Secrets::default();
        let fields = vec![field("password", false), field("otp", true)];
        s.remember(
            PromptKind::Password,
            &fields,
            &values(&[("password", "pw-1"), ("otp", "123456")]),
        );
        assert_eq!(s.fields(), vec![(PromptKind::Password, "password".into())]);
        // Mixed with a one_time field: the full prompt is broadcast.
        assert!(matches!(
            s.reuse(&req(PromptKind::Password, fields)),
            Reuse::Ask
        ));
    }

    #[test]
    fn keyed_by_kind_and_field() {
        let mut s = Secrets::default();
        s.remember(
            PromptKind::Xauth,
            &[field("password", false)],
            &values(&[("password", "pw-1")]),
        );
        let other = req(PromptKind::Password, vec![field("password", false)]);
        assert!(matches!(s.reuse(&other), Reuse::Ask));
    }

    #[test]
    fn reuse_then_reask_is_rejected_until_confirmed() {
        let mut s = Secrets::default();
        let fields = vec![field("username", false), field("password", false)];
        s.remember(
            PromptKind::Xauth,
            &fields,
            &values(&[("username", "u"), ("password", "pw-1")]),
        );
        let r = req(PromptKind::Xauth, fields);
        match s.reuse(&r) {
            Reuse::Answer(v) => assert_eq!(v, values(&[("username", "u"), ("password", "pw-1")])),
            other => panic!("{other:?}"),
        }
        assert!(matches!(s.reuse(&r), Reuse::Rejected));
        s.confirmed();
        assert!(matches!(s.reuse(&r), Reuse::Answer(_)));
    }

    #[test]
    fn redact_replaces_stored_values() {
        let mut s = Secrets::default();
        s.remember(
            PromptKind::Psk,
            &[field("psk", false)],
            &values(&[("psk", "s3cr3t-psk")]),
        );
        assert_eq!(
            s.redact("auth with s3cr3t-psk ok"),
            "auth with <redacted> ok"
        );
        assert!(matches!(s.redact("nothing here"), Cow::Borrowed(_)));
        s.wipe();
        assert!(s.fields().is_empty());
        assert_eq!(
            s.redact("auth with s3cr3t-psk ok"),
            "auth with s3cr3t-psk ok"
        );
    }
}
