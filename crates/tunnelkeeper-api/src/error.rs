//! Typed API errors (§C.api Errors).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Error object in a reply: `{code, detail?, errors?}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ErrorCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Filled for `profile_invalid` and `answer_invalid`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

impl ApiError {
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            detail: None,
            errors: Vec::new(),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        for e in &self.errors {
            write!(f, "\n  {e}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UnsupportedVersion,
    ProfileBusy,
    FullTunnelActive,
    RouteOverlap,
    PromptClosed,
    NoSuchTunnel,
    ProfileInvalid,
    ProfileConflict,
    BadFrame,
    BadRequest,
    HelloRequired,
    StaleEpoch,
    NoSuchProfile,
    NoSuchPrompt,
    AnswerInvalid,
    TooManyClients,
    /// The Profile store's disk failed (full, read-only); `detail` = I/O kind.
    StoreFailed,
    /// An IPsec Tunnel cannot share charon's one credential set with the
    /// live ones: every IPsec Tunnel needs its own `remote_id` (§C.arch T23).
    EngineBusy,
    /// The Daemon is stopping: it tears every Tunnel down and takes no new one.
    DaemonStopping,
}

impl ErrorCode {
    pub const ALL: [Self; 19] = [
        Self::UnsupportedVersion,
        Self::ProfileBusy,
        Self::FullTunnelActive,
        Self::RouteOverlap,
        Self::PromptClosed,
        Self::NoSuchTunnel,
        Self::ProfileInvalid,
        Self::ProfileConflict,
        Self::BadFrame,
        Self::BadRequest,
        Self::HelloRequired,
        Self::StaleEpoch,
        Self::NoSuchProfile,
        Self::NoSuchPrompt,
        Self::AnswerInvalid,
        Self::TooManyClients,
        Self::StoreFailed,
        Self::EngineBusy,
        Self::DaemonStopping,
    ];

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported_version",
            Self::ProfileBusy => "profile_busy",
            Self::FullTunnelActive => "full_tunnel_active",
            Self::RouteOverlap => "route_overlap",
            Self::PromptClosed => "prompt_closed",
            Self::NoSuchTunnel => "no_such_tunnel",
            Self::ProfileInvalid => "profile_invalid",
            Self::ProfileConflict => "profile_conflict",
            Self::BadFrame => "bad_frame",
            Self::BadRequest => "bad_request",
            Self::HelloRequired => "hello_required",
            Self::StaleEpoch => "stale_epoch",
            Self::NoSuchProfile => "no_such_profile",
            Self::NoSuchPrompt => "no_such_prompt",
            Self::AnswerInvalid => "answer_invalid",
            Self::TooManyClients => "too_many_clients",
            Self::StoreFailed => "store_failed",
            Self::EngineBusy => "engine_busy",
            Self::DaemonStopping => "daemon_stopping",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
