//! One Tunnel's state machine (§C.api states, §C.arch failure rules), sans
//! IO: [`Tunnel::step`] takes an input and the time and returns the actions
//! the driver runs, in order.
//!
//! - Only a transport failure reconnects, with backoff (V3, V4). Before the
//!   first `up` too: same backoff, same budget.
//! - `up` only after the driver reports routes + DNS applied (V19).
//! - Entering `reconnecting` never reverts; `failed` and `disconnect` do (V23).
//! - A prompt past its deadline fails `auth_needed`, no retry (V31); an
//!   answered one returns to the state it interrupted.
//! - An Engine crash fails `engine_crashed` and reverts at once (V34).
//! - Every way into `failed` wipes the Tunnel's stored secrets (V7).

use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;
use ipnet::Ipv6Net;
use tokio::time::Instant;
use tunnelkeeper_api::wire::{Engine, FailReason, TunnelId, TunnelInfo, TunnelState};
use tunnelkeeper_profile::{Ipsec, Ipv6Leak};

use crate::admission::{Shape, is_default, subtract};
use crate::backoff::Backoff;
use crate::engine::{FailureClass, Pushed};

/// The Profile settings a Tunnel connects with (connect-time copy, §C.profile).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectSpec {
    pub profile: String,
    /// The Profile's `rev` at connect; a later edit marks the Tunnel
    /// `profile_outdated`.
    pub rev: String,
    pub engine: Engine,
    /// Profile `routes`: replace pushed routes when set.
    pub routes: Option<Vec<IpNet>>,
    pub exclude: Vec<IpNet>,
    /// Profile `dns_servers`: replace pushed servers when set.
    pub dns_servers: Option<Vec<IpAddr>>,
    /// Profile `dns_domains`, joined with pushed split-DNS domains.
    pub dns_domains: Vec<String>,
    pub ipv6_leak: Ipv6Leak,
    /// `[ipsec]`: what the charon adapter connects with. None for other Engines.
    pub ipsec: Option<Ipsec>,
    /// `[openvpn]`: what the openvpn2 adapter connects with. None for other Engines.
    pub openvpn: Option<tunnelkeeper_profile::Openvpn>,
    /// `[globalprotect]`: what the openconnect adapter connects with. None for other Profiles.
    pub globalprotect: Option<tunnelkeeper_profile::Globalprotect>,
    /// `[forti_ssl]`: what the openconnect adapter connects with. None for other Profiles.
    pub forti_ssl: Option<tunnelkeeper_profile::FortiSsl>,
}

impl ConnectSpec {
    /// Shape known before the Engine runs: only when Profile `routes` is set.
    pub fn shape(&self) -> Option<Shape> {
        self.routes
            .as_ref()
            .map(|routes| Shape::new(routes, &self.exclude, &self.dns_domains))
    }
}

/// What the Daemon applies for a Tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub shape: Shape,
    pub addresses: Vec<IpNet>,
    pub dns_servers: Vec<IpAddr>,
    pub gateway: Option<String>,
    /// Host pin target (§C.arch T18).
    pub gateway_addr: Option<IpAddr>,
    /// IPv6 prefixes routed into the tun so IPv6 cannot leak past an
    /// IPv4-only Full tunnel (V21).
    pub blackhole: Vec<IpNet>,
}

impl Plan {
    pub fn new(spec: &ConnectSpec, pushed: Pushed) -> Self {
        let routes = spec.routes.as_deref().unwrap_or(&pushed.routes);
        let mut domains = pushed.dns_domains;
        domains.extend(spec.dns_domains.iter().cloned());
        let shape = Shape::new(routes, &spec.exclude, &domains);
        let blackhole = ipv6_blackhole(spec, &shape, routes, pushed.gateway_addr);
        Self {
            shape,
            addresses: pushed.addresses,
            dns_servers: spec.dns_servers.clone().unwrap_or(pushed.dns_servers),
            gateway: pushed.gateway,
            gateway_addr: pushed.gateway_addr,
            blackhole,
        }
    }
}

/// V20: effective routes not inside the union of the negotiated traffic
/// selectors. A route two selectors cover together is inside.
pub fn outside_policy(routes: &[IpNet], selectors: &[IpNet]) -> Vec<IpNet> {
    routes
        .iter()
        .filter(|r| !subtract(&[**r], selectors).is_empty())
        .copied()
        .collect()
}

/// V21, §C.route T20: an IPv4-only Full tunnel (no `::/0` among its routes)
/// routes `::/0` minus `exclude` into its tun, unless `ipv6_leak = "allow"`.
/// Its own IPv6 routes are cut out too, so no prefix is added twice. An IPv6
/// Gateway gets none: no host pin would keep the Engine's transport out.
fn ipv6_blackhole(
    spec: &ConnectSpec,
    shape: &Shape,
    routes: &[IpNet],
    gateway: Option<IpAddr>,
) -> Vec<IpNet> {
    let v6_default = routes
        .iter()
        .any(|n| is_default(n) && matches!(n, IpNet::V6(_)));
    if !shape.full || v6_default || spec.ipv6_leak == Ipv6Leak::Allow {
        return Vec::new();
    }
    if let Some(gateway @ IpAddr::V6(_)) = gateway {
        tracing::warn!(%gateway, "IPv6 Gateway: no IPv6 blackhole, IPv6 may leak");
        return Vec::new();
    }
    let mut holes = spec.exclude.clone();
    holes.extend(shape.routes.iter().filter(|n| matches!(n, IpNet::V6(_))));
    subtract(&[IpNet::V6(Ipv6Net::default())], &holes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// The broker opened a prompt.
    NeedsInput,
    /// The open prompt was answered (or a notice dismissed).
    Answered,
    /// Pushed config passed admission.
    Configured(Plan),
    /// Pushed config refused by admission.
    Refused,
    /// An effective route lies outside the IPsec policy (V20).
    OutsidePolicy,
    /// Driver applied the plan.
    Applied,
    /// Driver could not apply the plan (already rolled back).
    ApplyFailed,
    Reauth,
    Resumed,
    Failed(FailureClass),
    Crashed,
    PromptExpired,
    RetryDue {
        generation: u64,
    },
    Network {
        up: bool,
    },
    Disconnect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Publish the Tunnel's current `tunnel` event.
    Publish,
    StartEngine,
    StopEngine,
    /// Transport failure: pause the Engine until the retry. An adapter that
    /// cannot keep its session stops it (§C.arch T24).
    HoldEngine,
    /// Apply `plan` in place of what is applied, then answer `Applied` or `ApplyFailed`.
    Apply(Plan),
    /// Revert everything applied for the Tunnel, its tun included.
    Revert,
    /// Answer `RetryDue { generation }` after `after`.
    ScheduleRetry {
        after: Duration,
        generation: u64,
    },
    /// Drop the Tunnel and publish `tunnel_removed`.
    Remove,
    /// Wipe the Tunnel's stored secrets (V7).
    Wipe,
}

/// Time, network and jitter for one step.
#[derive(Debug, Clone, Copy)]
pub struct Ctx {
    pub now: Instant,
    pub network_up: bool,
    /// In [-1, 1].
    pub jitter: f64,
}

#[derive(Debug, Clone)]
pub struct Tunnel {
    pub id: TunnelId,
    pub spec: ConnectSpec,
    state: TunnelState,
    reason: Option<FailReason>,
    gateway: Option<String>,
    shape: Option<Shape>,
    /// A plan is applied (routes, DNS, addresses).
    applied: bool,
    backoff: Backoff,
    /// Bumped whenever a scheduled retry stops counting.
    generation: u64,
    retry_in_s: Option<u32>,
    /// State to return to once the open prompt is answered.
    resume: TunnelState,
    /// The Profile changed or went away since connect.
    outdated: bool,
}

impl Tunnel {
    pub fn new(id: TunnelId, spec: ConnectSpec) -> Self {
        let shape = spec.shape();
        Self {
            id,
            spec,
            state: TunnelState::Connecting,
            reason: None,
            gateway: None,
            shape,
            applied: false,
            backoff: Backoff::default(),
            generation: 0,
            retry_in_s: None,
            resume: TunnelState::Connecting,
            outdated: false,
        }
    }

    pub fn state(&self) -> TunnelState {
        self.state
    }

    pub fn reason(&self) -> Option<FailReason> {
        self.reason
    }

    /// Not failed, not on its way out: holds its Profile and its admission shape.
    pub fn is_live(&self) -> bool {
        !matches!(self.state, TunnelState::Failed | TunnelState::Disconnecting)
    }

    /// Stored answers may answer an Engine prompt: only on reconnect or
    /// re-auth, never during the first connect (§C.secret).
    pub fn reuse_allowed(&self) -> bool {
        let state = if self.state == TunnelState::NeedsInput {
            self.resume
        } else {
            self.state
        };
        matches!(state, TunnelState::Reconnecting | TunnelState::Reauth)
    }

    /// Sets `profile_outdated`. `true` = it changed.
    pub fn set_outdated(&mut self, outdated: bool) -> bool {
        std::mem::replace(&mut self.outdated, outdated) != outdated
    }

    /// Shape for admission, once known.
    pub fn shape(&self) -> Option<&Shape> {
        self.shape.as_ref()
    }

    pub fn info(&self) -> TunnelInfo {
        let attempt = self.backoff.attempt();
        TunnelInfo {
            id: self.id.clone(),
            profile: self.spec.profile.clone(),
            state: self.state,
            engine: self.spec.engine,
            gateway: self.gateway.clone(),
            prompt: None,
            reason: self.reason,
            attempt: (self.state == TunnelState::Reconnecting && attempt > 0).then_some(attempt),
            retry_in_s: self.retry_in_s,
            profile_outdated: self.outdated,
            warnings: Vec::new(),
        }
    }

    pub fn step(&mut self, input: Input, ctx: Ctx) -> Vec<Action> {
        use TunnelState as S;
        if !self.is_live() {
            return match (self.state, input) {
                (S::Failed, Input::Disconnect) => vec![Action::Remove],
                _ => Vec::new(),
            };
        }
        match input {
            Input::NeedsInput => {
                if self.state != S::NeedsInput {
                    self.resume = self.state;
                }
                self.goto(S::NeedsInput)
            }
            Input::Answered if self.state == S::NeedsInput => self.goto(self.resume),
            Input::Answered => Vec::new(),
            Input::Configured(plan) => {
                self.gateway.clone_from(&plan.gateway);
                self.shape = Some(plan.shape.clone());
                self.state = S::Configuring;
                vec![Action::Publish, Action::Apply(plan)]
            }
            Input::Refused => self.fail(FailReason::RouteOverlap),
            Input::OutsidePolicy => self.fail(FailReason::RoutesOutsidePolicy),
            Input::Applied if self.state == S::Configuring => {
                self.applied = true;
                self.backoff.succeed();
                self.retry_in_s = None;
                self.goto(S::Up)
            }
            Input::Applied => Vec::new(),
            Input::ApplyFailed => self.fail(FailReason::EngineCrashed),
            Input::Reauth if self.state == S::Up => self.goto(S::Reauth),
            Input::Resumed if self.applied && matches!(self.state, S::Reauth | S::NeedsInput) => {
                self.goto(S::Up)
            }
            Input::Reauth | Input::Resumed => Vec::new(),
            Input::Failed(FailureClass::Transport) => self.transport_failure(ctx),
            Input::Failed(FailureClass::Auth) => self.fail(FailReason::AuthFailed),
            Input::Failed(FailureClass::UnsupportedInput) => {
                self.fail(FailReason::UnsupportedInput)
            }
            Input::Failed(FailureClass::Unclassified) | Input::Crashed => {
                self.fail(FailReason::EngineCrashed)
            }
            Input::PromptExpired => self.fail(FailReason::AuthNeeded),
            Input::RetryDue { generation }
                if self.state == S::Reconnecting && generation == self.generation =>
            {
                self.retry_in_s = None;
                vec![Action::Publish, Action::StartEngine]
            }
            Input::RetryDue { .. } => Vec::new(),
            Input::Network { up } => {
                self.backoff.network_changed(ctx.now, up);
                if self.state != S::Reconnecting {
                    return Vec::new();
                }
                self.generation += 1;
                self.retry_in_s = None;
                if up {
                    vec![Action::Publish, Action::StartEngine]
                } else {
                    vec![Action::Publish]
                }
            }
            Input::Disconnect => {
                self.state = S::Disconnecting;
                self.generation += 1;
                vec![
                    Action::Publish,
                    Action::StopEngine,
                    Action::Revert,
                    Action::Remove,
                ]
            }
        }
    }

    fn goto(&mut self, state: TunnelState) -> Vec<Action> {
        self.state = state;
        vec![Action::Publish]
    }

    /// V4, V23: hold the Engine, keep routes + DNS, retry after backoff.
    fn transport_failure(&mut self, ctx: Ctx) -> Vec<Action> {
        let Some(after) = self.backoff.fail(ctx.now, ctx.network_up, ctx.jitter) else {
            return self.fail(FailReason::ReconnectExhausted);
        };
        self.state = TunnelState::Reconnecting;
        self.generation += 1;
        if !ctx.network_up {
            // No network: the next network change retries at once.
            self.retry_in_s = None;
            return vec![Action::HoldEngine, Action::Publish];
        }
        self.retry_in_s = Some(after.as_secs_f64().ceil() as u32);
        vec![
            Action::HoldEngine,
            Action::Publish,
            Action::ScheduleRetry {
                after,
                generation: self.generation,
            },
        ]
    }

    /// V3, V34: no retry; revert at once.
    fn fail(&mut self, reason: FailReason) -> Vec<Action> {
        self.state = TunnelState::Failed;
        self.reason = Some(reason);
        self.applied = false;
        self.generation += 1;
        self.retry_in_s = None;
        vec![
            Action::StopEngine,
            Action::Wipe,
            Action::Revert,
            Action::Publish,
        ]
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn tunnel() -> Tunnel {
        Tunnel::new(
            TunnelId::new(1, 1),
            ConnectSpec {
                profile: "a".into(),
                rev: "r1".into(),
                engine: Engine::Openvpn2,
                routes: None,
                exclude: Vec::new(),
                dns_servers: None,
                dns_domains: Vec::new(),
                ipv6_leak: Ipv6Leak::Block,
                ipsec: None,
                openvpn: None,
                globalprotect: None,
                forti_ssl: None,
            },
        )
    }

    fn ctx(now: Instant) -> Ctx {
        Ctx {
            now,
            network_up: true,
            jitter: 0.0,
        }
    }

    /// Steps `inputs` in order; returns the actions of the last step.
    fn run(t: &mut Tunnel, inputs: Vec<Input>) -> Vec<Action> {
        let now = Instant::now();
        inputs
            .into_iter()
            .fold(Vec::new(), |_, i| t.step(i, ctx(now)))
    }

    /// B14: a transport failure holds the Engine (openvpn keeps its utun);
    /// giving up, failing or disconnecting stops it.
    #[tokio::test(start_paused = true)]
    async fn transport_failure_holds_engine() {
        let mut t = tunnel();
        let actions = run(&mut t, vec![Input::Failed(FailureClass::Transport)]);
        assert!(actions.contains(&Action::HoldEngine), "{actions:?}");
        assert!(!actions.contains(&Action::StopEngine), "{actions:?}");
        let actions = run(&mut t, vec![Input::Disconnect]);
        assert!(actions.contains(&Action::StopEngine), "{actions:?}");
        let mut t = tunnel();
        let actions = run(
            &mut t,
            vec![Input::Failed(FailureClass::Transport), Input::Crashed],
        );
        assert!(actions.contains(&Action::StopEngine), "{actions:?}");
    }

    /// V7: every way into `failed` wipes the Tunnel's stored secrets.
    #[tokio::test(start_paused = true)]
    async fn every_failure_wipes_secrets() {
        let cases: Vec<(FailReason, Vec<Input>)> = vec![
            (
                FailReason::AuthFailed,
                vec![Input::Failed(FailureClass::Auth)],
            ),
            (
                FailReason::UnsupportedInput,
                vec![Input::Failed(FailureClass::UnsupportedInput)],
            ),
            (
                FailReason::EngineCrashed,
                vec![Input::Failed(FailureClass::Unclassified)],
            ),
            (FailReason::EngineCrashed, vec![Input::Crashed]),
            (FailReason::EngineCrashed, vec![Input::ApplyFailed]),
            (FailReason::RouteOverlap, vec![Input::Refused]),
            (FailReason::RoutesOutsidePolicy, vec![Input::OutsidePolicy]),
            (
                FailReason::AuthNeeded,
                vec![Input::NeedsInput, Input::PromptExpired],
            ),
        ];
        for (reason, inputs) in cases {
            let mut t = tunnel();
            let actions = run(&mut t, inputs);
            assert_eq!(t.reason(), Some(reason));
            assert!(actions.contains(&Action::Wipe), "{reason:?}: {actions:?}");
        }

        // Backoff budget spent while the network is up: reconnect_exhausted.
        let mut t = tunnel();
        let mut now = Instant::now();
        let mut actions = Vec::new();
        for _ in 0..100 {
            actions = t.step(Input::Failed(FailureClass::Transport), ctx(now));
            if t.state() == TunnelState::Failed {
                break;
            }
            assert!(
                !actions.contains(&Action::Wipe),
                "reconnecting keeps secrets"
            );
            now += Duration::from_secs(61);
        }
        assert_eq!(t.reason(), Some(FailReason::ReconnectExhausted));
        assert!(actions.contains(&Action::Wipe), "{actions:?}");
    }
}
