//! Wire messages (§C.api). One JSON object per line, tagged by `type`.
//!
//! Client -> Daemon: [`ClientMsg`] (`hello`, or a [`Request`] carrying a
//! Client-chosen `id` and a [`Command`]). Daemon -> Client: [`DaemonMsg`]
//! (`snapshot`, `reply`, or an [`EventFrame`] carrying `seq`).
//!
//! Decoding ignores unknown keys; strict schema checks are the Daemon's job.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ApiError;

/// Only API version. `hello.v` and `snapshot.api` carry it.
pub const API_VERSION: u32 = 1;

/// Tunnel id `t<epoch>.<n>`. Opaque to Clients; the Daemon reads the epoch
/// to refuse ids from an earlier start (`stale_epoch`, V26).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TunnelId(pub String);

/// Prompt id `p<epoch>.<n>`. Opaque to Clients.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PromptId(pub String);

fn make_id(prefix: char, epoch: u64, n: u64) -> String {
    format!("{prefix}{epoch}.{n}")
}

fn id_epoch(id: &str, prefix: char) -> Option<u64> {
    let (epoch, n) = id.strip_prefix(prefix)?.split_once('.')?;
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !all_digits(epoch) || !all_digits(n) {
        return None;
    }
    epoch.parse().ok()
}

impl TunnelId {
    pub fn new(epoch: u64, n: u64) -> Self {
        Self(make_id('t', epoch, n))
    }

    /// Epoch the id was issued in; `None` if malformed. Daemon use only.
    pub fn epoch(&self) -> Option<u64> {
        id_epoch(&self.0, 't')
    }
}

impl PromptId {
    pub fn new(epoch: u64, n: u64) -> Self {
        Self(make_id('p', epoch, n))
    }

    /// Epoch the id was issued in; `None` if malformed. Daemon use only.
    pub fn epoch(&self) -> Option<u64> {
        id_epoch(&self.0, 'p')
    }
}

impl fmt::Display for TunnelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for PromptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// ---- Client -> Daemon ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub v: u32,
    /// What the Client can host (e.g. `"saml"`). Grants nothing (V27).
    #[serde(default)]
    pub caps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Command {
    Connect {
        profile: String,
    },
    Disconnect {
        tunnel: TunnelId,
    },
    Answer {
        prompt: PromptId,
        values: AnswerValues,
    },
    ProfileList,
    ProfileGet {
        name: String,
    },
    ProfilePut {
        name: String,
        toml: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_rev: Option<String>,
    },
    ProfileDelete {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_rev: Option<String>,
    },
    ProfileValidate {
        toml: String,
    },
}

/// Prompt answer, field name -> value. `Debug` prints names only, so a
/// logged command never shows a secret (V6); values are zeroed on drop (V7).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AnswerValues(pub BTreeMap<String, String>);

impl Drop for AnswerValues {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            zeroize::Zeroize::zeroize(v);
        }
    }
}

impl fmt::Debug for AnswerValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|k| (k, "<redacted>")))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMsg {
    Hello(Hello),
    Request(Request),
}

// ---- Daemon -> Client ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub api: u32,
    pub epoch: u64,
    /// Seq of the last event folded in; the first event after is `seq + 1`.
    pub seq: u64,
    /// This connection's id; `requested_by` names it.
    pub conn: u64,
    pub uid: u32,
    pub tunnels: Vec<TunnelInfo>,
    pub prompts: Vec<PromptInfo>,
    pub profiles: Vec<ProfileMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub name: String,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Ipsec,
    Openvpn,
    Globalprotect,
    FortiSsl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Openvpn2,
    Openconnect,
    Charon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Connecting,
    NeedsInput,
    Configuring,
    Up,
    Reauth,
    Reconnecting,
    Disconnecting,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailReason {
    AuthFailed,
    AuthNeeded,
    EngineCrashed,
    UnsupportedInput,
    RouteOverlap,
    RoutesOutsidePolicy,
    ReconnectExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Warning {
    DnsUnused,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelInfo {
    pub id: TunnelId,
    pub profile: String,
    pub state: TunnelState,
    pub engine: Engine,
    /// Gateway in use, incl. GP's chosen one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<PromptId>,
    /// Set when `state` is `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<FailReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_in_s: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub profile_outdated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptKind {
    Password,
    Xauth,
    Psk,
    Passphrase,
    /// Client certificate + key (secret blobs, PEM).
    Certificate,
    Otp,
    Saml,
    Notice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptField {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub secret: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub one_time: bool,
    /// Cert/key: a typed secret blob.
    #[serde(default, skip_serializing_if = "is_false")]
    pub blob: bool,
}

/// GP login stage of a SAML prompt (T46).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpStage {
    Portal,
    Gateway,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptInfo {
    pub id: PromptId,
    pub tunnel: TunnelId,
    pub kind: PromptKind,
    pub fields: Vec<PromptField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    /// SAML: https origin (`https://host[:port]`) whose cookie is wanted; set by
    /// the Daemon, never from Gateway HTML. GP `login_url` is the IdP (§C.api T32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml_server: Option<String>,
    /// GP SAML: the openconnect stage that asked (T46): the GUI's own prelogin goes to
    /// `global-protect/` (portal) or `ssl-vpn/` (gateway) on `saml_server`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gp_stage: Option<GpStage>,
    /// Seconds left; the Daemon owns the deadline.
    pub expires_in_s: u32,
    /// `conn` of the Client whose `connect` raised it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptOutcome {
    Answered,
    Timeout,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Started,
    Stopped,
    Crashed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Tunnel(TunnelInfo),
    TunnelRemoved {
        id: TunnelId,
        reason: String,
    },
    Prompt(PromptInfo),
    PromptClosed {
        id: PromptId,
        outcome: PromptOutcome,
        /// `conn` that answered.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<u64>,
    },
    Engine {
        engine: Engine,
        state: EngineState,
        tunnels: Vec<TunnelId>,
    },
    ProfilesChanged {
        names: Vec<String>,
    },
}

/// An event with its `seq`, strictly rising within one epoch (V26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFrame {
    pub seq: u64,
    #[serde(flatten)]
    pub event: Event,
}

/// `{type:"reply", re, ok, error?}` plus the typed result field of the
/// command it answers. `re: null` only for `bad_frame`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Reply {
    pub re: Option<u64>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
    /// `connect`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelId>,
    /// `profile_get`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toml: Option<String>,
    /// `profile_get`, `profile_put`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    /// `profile_list`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<Vec<ProfileMeta>>,
    /// `profile_validate`; empty = valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
}

impl Reply {
    pub fn ok(re: u64) -> Self {
        Self {
            re: Some(re),
            ok: true,
            ..Self::default()
        }
    }

    pub fn err(re: Option<u64>, error: ApiError) -> Self {
        Self {
            re,
            ok: false,
            error: Some(error),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonMsg {
    Snapshot(Snapshot),
    Reply(Reply),
    Event(EventFrame),
}

// ---- tagging for the messages that are not one tagged enum ----

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Tagged<'a> {
    Hello(&'a Hello),
    Snapshot(&'a Snapshot),
    Reply(&'a Reply),
}

fn type_of(v: &serde_json::Value) -> Option<&str> {
    v.get("type").and_then(serde_json::Value::as_str)
}

impl Serialize for ClientMsg {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Hello(h) => Tagged::Hello(h).serialize(s),
            Self::Request(r) => r.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for ClientMsg {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        let msg = if type_of(&v) == Some("hello") {
            Hello::deserialize(v).map(Self::Hello)
        } else {
            Request::deserialize(v).map(Self::Request)
        };
        msg.map_err(D::Error::custom)
    }
}

impl Serialize for DaemonMsg {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Snapshot(m) => Tagged::Snapshot(m).serialize(s),
            Self::Reply(m) => Tagged::Reply(m).serialize(s),
            Self::Event(m) => m.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for DaemonMsg {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        let msg = match type_of(&v) {
            Some("snapshot") => Snapshot::deserialize(v).map(Self::Snapshot),
            Some("reply") => Reply::deserialize(v).map(Self::Reply),
            _ => EventFrame::deserialize(v).map(Self::Event),
        };
        msg.map_err(D::Error::custom)
    }
}
