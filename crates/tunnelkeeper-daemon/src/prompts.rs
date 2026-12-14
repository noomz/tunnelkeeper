//! Prompt broker (§C.api Prompts), sans IO. The driver in [`crate::tunnels`]
//! keeps it under the same lock as the Tunnels, so the first valid answer
//! wins atomically (V25) and a Tunnel that fails closes its prompt in the
//! same step.
//!
//! - ≤1 open prompt per Tunnel; each XAuth round gets a new id.
//! - Ids are sequential: issued and not open → `prompt_closed`; never
//!   issued → `no_such_prompt`. No memory of closed prompts is needed.
//! - The broker keeps no answer values; the driver hands them to the Engine
//!   by move (V31).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::time::Instant;
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{AnswerValues, PromptId, PromptInfo, PromptKind, TunnelId};

use crate::engine::PromptRequest;

/// Deadline per prompt kind; one table (§C.api).
pub const fn deadline(kind: PromptKind) -> Duration {
    Duration::from_secs(match kind {
        PromptKind::Password
        | PromptKind::Xauth
        | PromptKind::Psk
        | PromptKind::Passphrase
        | PromptKind::Certificate
        | PromptKind::Otp => 120,
        PromptKind::Saml => 300,
        PromptKind::Notice => 60,
    })
}

/// `false` = no Client can answer it: the Tunnel fails `unsupported_input`.
pub fn representable(req: &PromptRequest) -> bool {
    let mut names = BTreeSet::new();
    if !req.fields.iter().all(|f| names.insert(f.name.as_str())) {
        return false;
    }
    match req.kind {
        PromptKind::Notice => true,
        PromptKind::Saml => {
            req.login_url.as_deref().is_some_and(|u| !u.is_empty()) && !req.fields.is_empty()
        }
        _ => !req.fields.is_empty(),
    }
}

pub struct Broker {
    epoch: u64,
    /// Last issued `n`.
    next: u64,
    open: BTreeMap<PromptId, Open>,
}

pub struct Open {
    pub info: PromptInfo,
    pub deadline: Instant,
}

impl Broker {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            next: 0,
            open: BTreeMap::new(),
        }
    }

    /// Mints a prompt for `tunnel`. The caller closed any earlier one.
    pub fn open(
        &mut self,
        tunnel: &TunnelId,
        req: PromptRequest,
        requested_by: Option<u64>,
        now: Instant,
    ) -> &Open {
        debug_assert!(
            self.of_tunnel(tunnel).is_none(),
            "≤1 open prompt per Tunnel"
        );
        self.next += 1;
        let id = PromptId::new(self.epoch, self.next);
        let ttl = deadline(req.kind);
        let info = PromptInfo {
            id: id.clone(),
            tunnel: tunnel.clone(),
            kind: req.kind,
            fields: req.fields,
            login_url: req.login_url,
            saml_server: req.saml_server,
            gp_stage: req.gp_stage,
            expires_in_s: ttl.as_secs() as u32,
            requested_by,
        };
        self.open.entry(id).or_insert(Open {
            info,
            deadline: now + ttl,
        })
    }

    /// The open prompt of `tunnel`, if any.
    pub fn of_tunnel(&self, tunnel: &TunnelId) -> Option<&PromptId> {
        self.open
            .values()
            .find(|o| o.info.tunnel == *tunnel)
            .map(|o| &o.info.id)
    }

    pub fn get(&self, id: &PromptId) -> Option<&Open> {
        self.open.get(id)
    }

    /// Checks an answer without closing anything: open prompt, every field
    /// present, none unknown, none empty. Errors name fields only (V6).
    pub fn check(&self, id: &PromptId, values: &AnswerValues) -> Result<(), ApiError> {
        let Some(open) = self.open.get(id) else {
            return Err(ApiError::new(if self.issued(id) {
                ErrorCode::PromptClosed
            } else {
                ErrorCode::NoSuchPrompt
            }));
        };
        let fields = &open.info.fields;
        let mut errors: Vec<String> = fields
            .iter()
            .filter_map(|f| match values.0.get(&f.name) {
                None => Some(format!("missing field: {}", f.name)),
                Some(v) if v.is_empty() => Some(format!("empty field: {}", f.name)),
                Some(_) => None,
            })
            .collect();
        errors.extend(
            values
                .0
                .keys()
                .filter(|k| !fields.iter().any(|f| f.name == **k))
                .map(|k| format!("unknown field: {k}")),
        );
        if errors.is_empty() {
            return Ok(());
        }
        let mut e = ApiError::new(ErrorCode::AnswerInvalid);
        e.errors = errors;
        Err(e)
    }

    pub fn close(&mut self, id: &PromptId) -> Option<Open> {
        self.open.remove(id)
    }

    fn issued(&self, id: &PromptId) -> bool {
        let n =
            id.0.strip_prefix(&format!("p{}.", self.epoch))
                .and_then(|n| n.parse::<u64>().ok());
        n.is_some_and(|n| (1..=self.next).contains(&n) && PromptId::new(self.epoch, n) == *id)
    }
}
