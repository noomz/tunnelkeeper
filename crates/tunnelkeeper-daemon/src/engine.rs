//! What an Engine adapter reports to the Tunnel state machine, and the
//! trait the driver starts and stops Engine sessions through (§C.arch).
//! Real adapters land in T22–T25; tests use a scripted fake.

use std::future::Future;
use std::net::IpAddr;

use ipnet::IpNet;
use tunnelkeeper_api::wire::{AnswerValues, Engine, PromptField, PromptKind, TunnelId};

use crate::tunnel::ConnectSpec;

/// How an adapter classifies a failure. Only `Transport` reconnects (V3, V4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// Gateway rejected credentials → `failed auth_failed`.
    Auth,
    /// Unreachable Gateway, DPD timeout, network change → `reconnecting`.
    Transport,
    /// Gateway asked for input no Client can give → `failed unsupported_input`.
    UnsupportedInput,
    /// Anything else → `failed engine_crashed`, no retry.
    Unclassified,
}

/// Configuration the Gateway pushed. The Daemon applies it (V2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pushed {
    /// Gateway in use, incl. GP's chosen one. Shown to Clients.
    pub gateway: Option<String>,
    /// Address the Engine connected to; the Daemon pins a host route to it
    /// through the uplink (§C.arch T18). Adapters fill it (T23–T25).
    pub gateway_addr: Option<IpAddr>,
    /// VIPs for the Tunnel interface.
    pub addresses: Vec<IpNet>,
    pub routes: Vec<IpNet>,
    pub dns_servers: Vec<IpAddr>,
    /// Split-DNS domains.
    pub dns_domains: Vec<String>,
}

/// What an Engine asks a person for. The broker mints the prompt (§C.api).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptRequest {
    pub kind: PromptKind,
    pub fields: Vec<PromptField>,
    /// SAML only.
    pub login_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    /// Needs input; replaces any prompt still open for the Tunnel. An
    /// XAuth round is one prompt.
    Prompt(PromptRequest),
    /// Tunnel negotiated; the Daemon checks and applies `Pushed`.
    Configured(Pushed),
    /// Up Tunnel re-authenticating.
    Reauth,
    /// Re-auth done; back to `up` with what is applied.
    Resumed,
    Failed(FailureClass),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    Tunnel {
        id: TunnelId,
        event: EngineEvent,
    },
    /// An Engine process died. One report per process, listing every Tunnel
    /// it carried (one charon serves all IPsec Tunnels, V34).
    Crashed {
        engine: Engine,
        tunnels: Vec<TunnelId>,
    },
}

/// Starts and stops Engine sessions. Results come back as [`Report`]s on
/// the channel the driver reads.
pub trait Engines: Send + Sync + 'static {
    /// Start (or, on reconnect, restart) the session for `id` on `tun`.
    fn start(
        &self,
        id: &TunnelId,
        spec: &ConnectSpec,
        tun: &str,
    ) -> impl Future<Output = ()> + Send;

    /// Stop the session for `id`. A no-op when none runs.
    fn stop(&self, id: &TunnelId) -> impl Future<Output = ()> + Send;

    /// The answer to the Tunnel's open prompt, by move. The Daemon keeps
    /// only reusable fields, locked, in the Tunnel's secret store (V7). A
    /// `notice` gets empty values, also when it times out.
    fn answer(&self, id: &TunnelId, values: AnswerValues) -> impl Future<Output = ()> + Send;
}
