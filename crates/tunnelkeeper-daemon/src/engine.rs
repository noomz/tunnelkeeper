//! What an Engine adapter reports to the Tunnel state machine, and the
//! trait the driver starts and stops Engine sessions through (§C.arch).
//! [`EngineSet`] routes to the adapters (charon: T23, openvpn2: T24,
//! openconnect: T25); tests use a scripted fake.

use std::future::Future;
use std::net::IpAddr;

use ipnet::IpNet;
use tunnelkeeper_api::wire::{AnswerValues, Engine, GpStage, PromptField, PromptKind, TunnelId};

use crate::charon::Charon;
use crate::openconnect::Openconnect;
use crate::openvpn::Openvpn2;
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
    /// IPsec: negotiated remote traffic selectors, union over CHILD_SAs.
    /// Every effective route must lie inside (V20). None: nothing to check.
    pub selectors: Option<Vec<IpNet>>,
}

/// What an Engine asks a person for. The broker mints the prompt (§C.api).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptRequest {
    pub kind: PromptKind,
    pub fields: Vec<PromptField>,
    /// SAML only.
    pub login_url: Option<String>,
    /// SAML only: https origin whose cookie is wanted (§C.api T32).
    pub saml_server: Option<String>,
    /// GP SAML only: the stage that asked (T46).
    pub gp_stage: Option<GpStage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    /// Needs input; replaces any prompt still open for the Tunnel. An
    /// XAuth round is one prompt.
    Prompt(PromptRequest),
    /// The Engine's tun is new (respawned Engine owns a fresh utun): nothing
    /// applied survives, the next Configured applies in full (B16, B20).
    TunReset,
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

/// Kernel IPsec: no Engine opens the tun, the Daemon holds it so the VIP,
/// routes and DNS have an interface (§C.arch T23).
pub fn daemon_holds_tun(engine: Engine) -> bool {
    engine == Engine::Charon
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

    /// Transport failure: keep the session paused for the next `start`, or
    /// stop it when the Engine cannot keep one (§C.arch T24, B14).
    fn hold(&self, id: &TunnelId) -> impl Future<Output = ()> + Send;

    /// The answer to the Tunnel's open prompt, by move. The Daemon keeps
    /// only reusable fields, locked, in the Tunnel's secret store (V7). A
    /// `notice` gets empty values, also when it times out.
    fn answer(&self, id: &TunnelId, values: AnswerValues) -> impl Future<Output = ()> + Send;

    /// Daemon stop (V38): stop every Engine process still running and
    /// resolve once none is left. Processes already stopping keep their
    /// grace. `false`: an adapter could not answer, its processes unknown.
    fn drain(&self) -> impl Future<Output = bool> + Send;
}

/// The Daemon's Engines: each call goes to its Engine's adapter. Adapters
/// only enqueue (the driver holds the Tunnels lock, §C.arch T23).
pub struct EngineSet {
    charon: Charon,
    openvpn: Openvpn2,
    openconnect: Openconnect,
    /// Which Engine carries each started Tunnel: answers go to that
    /// adapter only.
    carriers: std::sync::Mutex<std::collections::BTreeMap<TunnelId, Engine>>,
}

impl EngineSet {
    pub fn new(charon: Charon, openvpn: Openvpn2, openconnect: Openconnect) -> Self {
        Self {
            charon,
            openvpn,
            openconnect,
            carriers: Default::default(),
        }
    }

    fn carriers(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<TunnelId, Engine>> {
        self.carriers.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Engines for EngineSet {
    async fn start(&self, id: &TunnelId, spec: &ConnectSpec, tun: &str) {
        self.carriers().insert(id.clone(), spec.engine);
        match spec.engine {
            Engine::Charon => self.charon.start(id, spec),
            Engine::Openvpn2 => self.openvpn.start(id, spec, tun),
            Engine::Openconnect => self.openconnect.start(id, spec, tun),
        }
    }

    /// Each adapter ignores Tunnels it does not carry.
    async fn stop(&self, id: &TunnelId) {
        self.carriers().remove(id);
        self.charon.stop(id);
        self.openvpn.stop(id);
        self.openconnect.stop(id);
    }

    /// charon keeps no session across a transport failure: hold = stop.
    /// openvpn stays held with its tun (B14); openconnect keeps its tunnel
    /// process (in-process reconnect, B16).
    async fn hold(&self, id: &TunnelId) {
        self.charon.stop(id);
        self.openvpn.hold(id);
        self.openconnect.hold(id);
    }

    /// Only the adapter carrying `id` gets the values (moved, V7).
    async fn answer(&self, id: &TunnelId, values: AnswerValues) {
        let carrier = self.carriers().get(id).copied();
        match carrier {
            Some(Engine::Openvpn2) => self.openvpn.answer(id, values),
            Some(Engine::Openconnect) => self.openconnect.answer(id, values),
            _ => self.charon.answer(id, values),
        }
    }

    async fn drain(&self) -> bool {
        let (charon, openvpn, openconnect) = tokio::join!(
            self.charon.drain(),
            self.openvpn.drain(),
            self.openconnect.drain()
        );
        charon && openvpn && openconnect
    }
}
