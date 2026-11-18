//! Tunnel driver: runs each [`Tunnel`]'s actions against the Platform (via
//! the state journal), the Engines and the event hub. Admission (V18) lives
//! here because it needs every Tunnel: at `connect` when Profile `routes`
//! fix the shape, and again when pushed config arrives at `configuring`.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{EngineState, Event, TunnelId, TunnelInfo};
use tunnelkeeper_platform::{
    Address, DnsConfig, DnsScope, Platform, PlatformError, Route, RouteVia,
};

use crate::admission::{self, Refusal, Shape};
use crate::engine::{EngineEvent, Engines, Report};
use crate::hub::Hub;
use crate::journal::{Entry, Journal, JournalError};
use crate::tunnel::{Action, ConnectSpec, Ctx, Input, Plan, Tunnel};

type JitterFn = Box<dyn FnMut() -> f64 + Send>;

pub struct Tunnels<P: Platform, E: Engines> {
    platform: P,
    engines: E,
    hub: Arc<Hub>,
    state: Mutex<State>,
    /// Due retries: timers send here, [`Tunnels::run`] feeds them back in.
    retry_tx: mpsc::UnboundedSender<(TunnelId, u64)>,
    retry_rx: std::sync::Mutex<Option<mpsc::UnboundedReceiver<(TunnelId, u64)>>>,
}

struct State {
    journal: Journal,
    slots: BTreeMap<TunnelId, Slot>,
    next: u64,
    network_up: bool,
    jitter: JitterFn,
}

struct Slot {
    tunnel: Tunnel,
    tun: Option<(String, Entry)>,
    /// Journal entries of the applied plan, oldest first.
    entries: Vec<Entry>,
    plan: Option<Plan>,
}

impl<P: Platform, E: Engines> Tunnels<P, E> {
    /// `jitter` yields values in [-1, 1] for backoff (see [`crate::backoff::Jitter::sample`]).
    pub async fn new(
        platform: P,
        engines: E,
        hub: Arc<Hub>,
        journal: Journal,
        jitter: impl FnMut() -> f64 + Send + 'static,
    ) -> Arc<Self> {
        let network_up = matches!(platform.uplink().await, Ok(Some(_)));
        let (retry_tx, retry_rx) = mpsc::unbounded_channel();
        Arc::new(Self {
            platform,
            engines,
            hub,
            state: Mutex::new(State {
                journal,
                slots: BTreeMap::new(),
                next: 0,
                network_up,
                jitter: Box::new(jitter),
            }),
            retry_tx,
            retry_rx: std::sync::Mutex::new(Some(retry_rx)),
        })
    }

    /// Reads Engine reports, due retries and network changes until `reports`
    /// closes. Call once: retries only fire while it runs.
    pub async fn run(self: Arc<Self>, mut reports: mpsc::UnboundedReceiver<Report>) {
        let mut retries = self
            .retry_rx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .expect("Tunnels::run called once");
        let mut changes = self.platform.network_changes();
        loop {
            tokio::select! {
                Some((id, generation)) = retries.recv() => {
                    self.input(&id, Input::RetryDue { generation }).await;
                }
                report = reports.recv() => match report {
                    Some(report) => self.report(report).await,
                    None => return,
                },
                Ok(()) = changes.changed() => self.network_changed().await,
            }
        }
    }

    pub async fn info(&self, id: &TunnelId) -> Option<TunnelInfo> {
        let st = self.state.lock().await;
        st.slots.get(id).map(|slot| slot.tunnel.info())
    }

    /// `connect`: ≤1 Tunnel per Profile (a failed one is replaced), then
    /// admission when Profile `routes` fix the shape. Returns the new id.
    pub async fn connect(&self, spec: ConnectSpec) -> Result<TunnelId, ApiError> {
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        let same = st
            .slots
            .values()
            .find(|slot| slot.tunnel.spec.profile == spec.profile)
            .map(|slot| (slot.tunnel.id.clone(), slot.tunnel.is_live()));
        if let Some((old, live)) = same {
            if live {
                return Err(ApiError::new(ErrorCode::ProfileBusy));
            }
            st.slots.remove(&old);
            self.hub.publish(Event::TunnelRemoved {
                id: old,
                reason: "replaced".into(),
            });
        }
        if let Some(shape) = spec.shape() {
            admission::admit(&shape, live_shapes(st, None)).map_err(refused)?;
        }
        st.next += 1;
        let id = TunnelId::new(self.hub.epoch(), st.next);
        let tun = st.journal.create_tun(&self.platform).await;
        let mut slot = Slot {
            tunnel: Tunnel::new(id.clone(), spec),
            tun: None,
            entries: Vec::new(),
            plan: None,
        };
        match tun {
            Ok((name, entry)) => {
                slot.tun = Some((name.clone(), entry));
                self.hub.publish(Event::Tunnel(slot.tunnel.info()));
                let spec = slot.tunnel.spec.clone();
                st.slots.insert(id.clone(), slot);
                self.engines.start(&id, &spec, &name).await;
            }
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "tun create failed");
                st.slots.insert(id.clone(), slot);
                self.drive(st, &id, Input::ApplyFailed).await;
            }
        }
        Ok(id)
    }

    /// `disconnect`: also cancels a connecting Tunnel; removes a failed one.
    pub async fn disconnect(&self, id: &TunnelId) -> Result<(), ApiError> {
        let mut guard = self.state.lock().await;
        if !guard.slots.contains_key(id) {
            return Err(ApiError::new(ErrorCode::NoSuchTunnel));
        }
        self.drive(&mut guard, id, Input::Disconnect).await;
        Ok(())
    }

    /// A mid-life prompt passed its deadline unanswered (V31).
    pub async fn prompt_expired(&self, id: &TunnelId) {
        self.input(id, Input::PromptExpired).await;
    }

    pub async fn report(&self, report: Report) {
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        match report {
            Report::Tunnel { id, event } => {
                let Some(slot) = st.slots.get(&id) else {
                    return;
                };
                let input = match event {
                    EngineEvent::NeedsInput => Input::NeedsInput,
                    EngineEvent::Reauth => Input::Reauth,
                    EngineEvent::Resumed => Input::Resumed,
                    EngineEvent::Failed(class) => Input::Failed(class),
                    EngineEvent::Configured(pushed) => {
                        let plan = Plan::new(&slot.tunnel.spec, pushed);
                        match admission::admit(&plan.shape, live_shapes(st, Some(&id))) {
                            Ok(()) => Input::Configured(plan),
                            Err(refusal) => {
                                tracing::warn!(tunnel = %id.0, ?refusal, "pushed routes refused");
                                Input::Refused
                            }
                        }
                    }
                };
                self.drive(st, &id, input).await;
            }
            Report::Crashed { engine, tunnels } => {
                // One event per Engine process, listing all its Tunnels (V34).
                self.hub.publish(Event::Engine {
                    engine,
                    state: EngineState::Crashed,
                    tunnels: tunnels.clone(),
                });
                for id in &tunnels {
                    self.drive(st, id, Input::Crashed).await;
                }
            }
        }
    }

    /// Network changed: reset backoff, retry reconnecting Tunnels at once.
    pub async fn network_changed(&self) {
        let up = matches!(self.platform.uplink().await, Ok(Some(_)));
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        st.network_up = up;
        let ids: Vec<TunnelId> = st.slots.keys().cloned().collect();
        for id in &ids {
            self.drive(st, id, Input::Network { up }).await;
        }
    }

    async fn input(&self, id: &TunnelId, input: Input) {
        let mut guard = self.state.lock().await;
        self.drive(&mut guard, id, input).await;
    }

    async fn drive(&self, st: &mut State, id: &TunnelId, input: Input) {
        let mut queue = VecDeque::from([input]);
        while let Some(input) = queue.pop_front() {
            let ctx = Ctx {
                now: Instant::now(),
                network_up: st.network_up,
                jitter: (st.jitter)(),
            };
            let Some(slot) = st.slots.get_mut(id) else {
                return;
            };
            for action in slot.tunnel.step(input, ctx) {
                if let Some(next) = self.act(st, id, action).await {
                    queue.push_back(next);
                }
            }
        }
    }

    async fn act(&self, st: &mut State, id: &TunnelId, action: Action) -> Option<Input> {
        match action {
            Action::Publish => {
                let info = st.slots.get(id)?.tunnel.info();
                self.hub.publish(Event::Tunnel(info));
            }
            Action::StartEngine => {
                let slot = st.slots.get(id)?;
                let (tun, _) = slot.tun.as_ref()?;
                self.engines.start(id, &slot.tunnel.spec, tun).await;
            }
            Action::StopEngine => self.engines.stop(id).await,
            Action::Apply(plan) => {
                return Some(match self.apply(st, id, plan).await {
                    Ok(()) => Input::Applied,
                    Err(e) => {
                        tracing::warn!(tunnel = %id.0, error = %e, "apply failed; rolled back");
                        Input::ApplyFailed
                    }
                });
            }
            Action::Revert => self.revert(st, id, true).await,
            Action::ScheduleRetry { after, generation } => {
                let tx = self.retry_tx.clone();
                let id = id.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let _ = tx.send((id, generation));
                });
            }
            Action::Remove => {
                st.slots.remove(id);
                self.hub.publish(Event::TunnelRemoved {
                    id: id.clone(),
                    reason: "disconnected".into(),
                });
            }
        }
        None
    }

    /// Apply `plan` in place of what the Tunnel has applied. Unchanged plan
    /// (reconnect with the same push) = nothing to do; routes stayed (V23).
    async fn apply(&self, st: &mut State, id: &TunnelId, plan: Plan) -> Result<(), JournalError> {
        let slot = st.slots.get(id).expect("driven Tunnel exists");
        if slot.plan.as_ref() == Some(&plan) {
            return Ok(());
        }
        let Some((tun, _)) = slot.tun.clone() else {
            return Err(JournalError::Platform(PlatformError::NoSuchInterface(
                "tun".into(),
            )));
        };
        self.revert(st, id, false).await;
        let mut entries = Vec::new();
        let added = add_all(&mut st.journal, &self.platform, &tun, &plan, &mut entries).await;
        if let Err(e) = added {
            for entry in entries.into_iter().rev() {
                if let Err(e) = st.journal.remove(&self.platform, entry).await {
                    tracing::warn!(tunnel = %id.0, error = %e, "rollback failed; kept in journal");
                }
            }
            return Err(e);
        }
        let slot = st.slots.get_mut(id).expect("driven Tunnel exists");
        slot.entries = entries;
        slot.plan = Some(plan);
        Ok(())
    }

    /// Revert the applied plan, newest first, and with `tun` the tun too.
    async fn revert(&self, st: &mut State, id: &TunnelId, tun: bool) {
        let Some(slot) = st.slots.get_mut(id) else {
            return;
        };
        let entries = std::mem::take(&mut slot.entries);
        slot.plan = None;
        let tun = if tun {
            slot.tun.take().map(|(_, entry)| entry)
        } else {
            None
        };
        for entry in entries.into_iter().rev().chain(tun) {
            if let Err(e) = st.journal.remove(&self.platform, entry).await {
                tracing::warn!(tunnel = %id.0, error = %e, "revert failed; kept in journal");
            }
        }
    }
}

async fn add_all<P: Platform>(
    journal: &mut Journal,
    platform: &P,
    tun: &str,
    plan: &Plan,
    entries: &mut Vec<Entry>,
) -> Result<(), JournalError> {
    for addr in &plan.addresses {
        let address = Address {
            iface: tun.to_owned(),
            addr: *addr,
            peer: None,
        };
        entries.push(journal.add_address(platform, &address).await?);
    }
    for dest in &plan.shape.routes {
        let route = Route {
            dest: *dest,
            via: RouteVia::Interface {
                iface: tun.to_owned(),
            },
        };
        entries.push(journal.add_route(platform, &route).await?);
    }
    if let Some(dns) = dns_config(tun, plan) {
        entries.push(journal.set_dns(platform, &dns).await?);
    }
    Ok(())
}

/// Full → primary resolver; Split → its match-domains; Split with none →
/// no DNS (T20 adds the `dns_unused` warning).
fn dns_config(tun: &str, plan: &Plan) -> Option<DnsConfig> {
    if plan.dns_servers.is_empty() {
        return None;
    }
    let scope = if plan.shape.full {
        DnsScope::Primary
    } else if plan.shape.domains.is_empty() {
        return None;
    } else {
        DnsScope::Match {
            domains: plan.shape.domains.clone(),
        }
    };
    Some(DnsConfig {
        iface: tun.to_owned(),
        servers: plan.dns_servers.clone(),
        scope,
    })
}

fn live_shapes<'a>(st: &'a State, except: Option<&'a TunnelId>) -> impl Iterator<Item = &'a Shape> {
    st.slots
        .values()
        .filter(move |slot| slot.tunnel.is_live() && Some(&slot.tunnel.id) != except)
        .filter_map(|slot| slot.tunnel.shape())
}

fn refused(refusal: Refusal) -> ApiError {
    ApiError::new(match refusal {
        Refusal::FullTunnelActive => ErrorCode::FullTunnelActive,
        Refusal::RouteOverlap => ErrorCode::RouteOverlap,
    })
}
