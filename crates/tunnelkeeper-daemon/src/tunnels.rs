//! Tunnel driver: runs each [`Tunnel`]'s actions against the Platform (via
//! the state journal), the Engines and the event hub. Admission (V18) lives
//! here because it needs every Tunnel: at `connect` when Profile `routes`
//! fix the shape, and again when pushed config arrives at `configuring`.
//! The prompt broker lives under the same lock (V25): an open prompt is
//! closed (`prompt_closed` published) before its Tunnel's next event.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use std::net::IpAddr;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::Instant;
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{
    AnswerValues, EngineState, Event, PromptId, PromptKind, PromptOutcome, TunnelId, TunnelInfo,
    Warning,
};

use tunnelkeeper_platform::{
    Address, DnsConfig, DnsScope, Platform, PlatformError, Route, RouteVia, Uplink,
};

use crate::admission::{self, Refusal, Shape};
use crate::engine::{self, EngineEvent, Engines, FailureClass, PromptRequest, Report};
use crate::hub::Hub;
use crate::journal::{Cleanup, Entry, Journal, JournalError};
use crate::prompts::{self, Broker};
use crate::secrets::{Reuse, Secrets};
use crate::tunnel::{Action, ConnectSpec, Ctx, Input, Plan, Tunnel, outside_policy};

type JitterFn = Box<dyn FnMut() -> f64 + Send>;

pub struct Tunnels<P: Platform, E: Engines> {
    platform: P,
    engines: E,
    hub: Arc<Hub>,
    state: Mutex<State>,
    /// Due timers send here, [`Tunnels::run`] feeds them back in.
    due_tx: mpsc::UnboundedSender<Due>,
    /// Due timers and network changes for [`Tunnels::run`]. Subscribed in
    /// `new`, so a change before `run` first polls is not lost.
    inbox: std::sync::Mutex<Option<(mpsc::UnboundedReceiver<Due>, watch::Receiver<u64>)>>,
}

enum Due {
    Retry(TunnelId, u64),
    /// Prompt deadline; ignored when the prompt already closed.
    Prompt(PromptId),
}

/// Outcome of [`Tunnels::shutdown`].
#[derive(Debug)]
pub struct Shutdown {
    /// Tunnels whose teardown had not finished at the deadline.
    pub left: Vec<TunnelId>,
    /// Every Engine process exited before the deadline, as every adapter
    /// confirmed.
    pub drained: bool,
    /// The final `revert_all`; `Err`: the journal could not be rewritten.
    pub cleanup: io::Result<Cleanup>,
}

struct State {
    journal: Journal,
    /// Daemon stop began: `connect` is refused; reports, timers and network
    /// changes are ignored, so nothing is applied again.
    stopping: bool,
    slots: BTreeMap<TunnelId, Slot>,
    next: u64,
    network_up: bool,
    jitter: JitterFn,
    broker: Broker,
    /// Gateway host pins by Gateway address, shared by every Tunnel on that
    /// Gateway (§C.arch T20).
    pins: BTreeMap<IpAddr, Pin>,
}

/// Host route to a Gateway through the uplink, so Tunnel traffic to the
/// Gateway itself never enters a Tunnel. Applied before the plan's routes,
/// moved on network change (§C.arch T18); the last user's revert removes it.
struct Pin {
    route: Route,
    entry: Entry,
    users: BTreeSet<TunnelId>,
}

struct Slot {
    tunnel: Tunnel,
    tun: Option<(String, Entry)>,
    /// Journal entries of the applied plan, oldest first.
    entries: Vec<Entry>,
    /// Key of the [`Pin`] this Tunnel uses.
    pin: Option<IpAddr>,
    plan: Option<Plan>,
    /// Warnings of the applied plan (`dns_unused`); go with it.
    warnings: Vec<Warning>,
    /// `conn` whose `connect` made the Tunnel; on every prompt of it.
    requested_by: Option<u64>,
    /// Reusable answers; zeroed on drop (removal, replacement, exit).
    secrets: Secrets,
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
        let changes = platform.network_changes();
        let network_up = matches!(platform.uplink().await, Ok(Some(_)));
        let (due_tx, due_rx) = mpsc::unbounded_channel();
        let broker = Broker::new(hub.epoch());
        Arc::new(Self {
            platform,
            engines,
            hub,
            state: Mutex::new(State {
                journal,
                stopping: false,
                slots: BTreeMap::new(),
                next: 0,
                network_up,
                jitter: Box::new(jitter),
                broker,
                pins: BTreeMap::new(),
            }),
            due_tx,
            inbox: std::sync::Mutex::new(Some((due_rx, changes))),
        })
    }

    /// Reads Engine reports, due timers and network changes until `reports`
    /// closes. Call once: retries and prompt deadlines only fire while it runs.
    pub async fn run(self: Arc<Self>, mut reports: mpsc::UnboundedReceiver<Report>) {
        let (mut due, mut changes) = self
            .inbox
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .expect("Tunnels::run called once");
        loop {
            tokio::select! {
                Some(due) = due.recv() => match due {
                    Due::Retry(id, generation) => {
                        self.input(&id, Input::RetryDue { generation }).await;
                    }
                    Due::Prompt(id) => self.prompt_due(&id).await,
                },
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
        info(&st, id)
    }

    /// The Tunnel's stored secret fields, names only (V6).
    pub async fn stored_fields(&self, id: &TunnelId) -> Vec<(PromptKind, String)> {
        let st = self.state.lock().await;
        st.slots
            .get(id)
            .map(|slot| slot.secrets.fields())
            .unwrap_or_default()
    }

    /// `line` with the Tunnel's stored secrets redacted: Engine output goes
    /// through here before it is logged (§C.arch, V6).
    pub async fn redact(&self, id: &TunnelId, line: &str) -> String {
        let st = self.state.lock().await;
        match st.slots.get(id) {
            Some(slot) => slot.secrets.redact(line).into_owned(),
            None => line.to_owned(),
        }
    }

    /// `connect`: ≤1 Tunnel per Profile (a failed one is replaced), then
    /// admission when Profile `routes` fix the shape. Returns the new id.
    /// `conn` is the Client asking; its prompts name it in `requested_by`.
    pub async fn connect(&self, spec: ConnectSpec, conn: u64) -> Result<TunnelId, ApiError> {
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        if st.stopping {
            let mut e = ApiError::new(ErrorCode::DaemonStopping);
            e.detail = Some("the Daemon is stopping".into());
            return Err(e);
        }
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
        if engine_busy(st, &spec) {
            return Err(ApiError::new(ErrorCode::EngineBusy));
        }
        if let Some(shape) = spec.shape() {
            admission::admit(&shape, live_shapes(st, None)).map_err(refused)?;
        }
        st.next += 1;
        let id = TunnelId::new(self.hub.epoch(), st.next);
        let made = st.journal.create_tun(&self.platform).await;
        let mut slot = Slot {
            tunnel: Tunnel::new(id.clone(), spec),
            tun: None,
            entries: Vec::new(),
            pin: None,
            plan: None,
            warnings: Vec::new(),
            requested_by: Some(conn),
            secrets: Secrets::default(),
        };
        let tun = match made {
            Ok((name, entry)) => {
                slot.tun = Some((name.clone(), entry));
                if engine::daemon_holds_tun(slot.tunnel.spec.engine) {
                    let held = self.platform.hold_tun(&name).await;
                    held.map(|()| name).map_err(|e| e.to_string())
                } else {
                    Ok(name)
                }
            }
            Err(e) => Err(e.to_string()),
        };
        match tun {
            Ok(name) => {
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

    /// A live Tunnel holds Profile `name`: deleting it is `profile_busy`.
    pub async fn has_live(&self, name: &str) -> bool {
        let st = self.state.lock().await;
        st.slots
            .values()
            .any(|slot| slot.tunnel.spec.profile == name && slot.tunnel.is_live())
    }

    /// Profile `name` now has `rev` (`None`: gone). Tunnels that connected
    /// with another rev are `profile_outdated`; each that flips gets a
    /// `tunnel` event.
    pub async fn profile_changed(&self, name: &str, rev: Option<&str>) {
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        let mut flipped = Vec::new();
        for slot in st.slots.values_mut() {
            let tunnel = &mut slot.tunnel;
            if tunnel.spec.profile == name
                && tunnel.set_outdated(rev != Some(tunnel.spec.rev.as_str()))
            {
                flipped.push(tunnel.id.clone());
            }
        }
        for id in flipped {
            if let Some(info) = info(st, &id) {
                self.hub.publish(Event::Tunnel(info));
            }
        }
    }

    /// `disconnect`: also cancels a connecting Tunnel; removes a failed one.
    pub async fn disconnect(&self, id: &TunnelId) -> Result<(), ApiError> {
        let mut guard = self.state.lock().await;
        if !guard.slots.contains_key(id) {
            return Err(ApiError::new(ErrorCode::NoSuchTunnel));
        }
        self.cancel_prompt(&mut guard, id);
        self.drive(&mut guard, id, Input::Disconnect).await;
        Ok(())
    }

    /// Daemon stop (V38): refuse `connect`, disconnect every Tunnel as
    /// `disconnect` does (Engine stopped, plan and tun reverted,
    /// `tunnel_removed`), then wait for every Engine process to exit, both
    /// within `deadline`. After that, unbounded on purpose because it must
    /// always be tried: take the lock and revert whatever the journal still
    /// holds, also when the deadline passed first.
    pub async fn shutdown(&self, deadline: Duration) -> Shutdown {
        let teardown = async {
            {
                let mut guard = self.state.lock().await;
                let st = &mut *guard;
                st.stopping = true;
                let ids: Vec<TunnelId> = st.slots.keys().cloned().collect();
                for id in &ids {
                    self.cancel_prompt(st, id);
                    self.drive(st, id, Input::Disconnect).await;
                }
            }
            // Lock released: Engine exits may take the whole grace.
            self.engines.drain().await
        };
        let drained = match tokio::time::timeout(deadline, teardown).await {
            Ok(true) => true,
            Ok(false) => {
                tracing::warn!("an Engine adapter is gone; its processes are unknown");
                false
            }
            Err(_) => {
                tracing::warn!(
                    ?deadline,
                    "teardown passed its deadline; reverting from the journal"
                );
                false
            }
        };
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        // Again: the deadline may have passed before the first lock.
        st.stopping = true;
        let left = st.slots.keys().cloned().collect();
        let cleanup = st.journal.revert_all(&self.platform).await;
        Shutdown {
            left,
            drained,
            cleanup,
        }
    }

    /// `answer` from `conn`: the first valid answer wins, closes the prompt
    /// for every Client and goes to the Engine; later ones get
    /// `prompt_closed` (V25). An invalid one leaves the prompt open. Its
    /// reusable fields are kept in the Tunnel's secret store (§C.secret).
    pub async fn answer(
        &self,
        conn: u64,
        prompt: &PromptId,
        values: AnswerValues,
    ) -> Result<(), ApiError> {
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        st.broker.check(prompt, &values)?;
        let open = st.broker.close(prompt).expect("checked open");
        self.hub.publish(Event::PromptClosed {
            id: prompt.clone(),
            outcome: PromptOutcome::Answered,
            by: Some(conn),
        });
        let tunnel = open.info.tunnel;
        if let Some(slot) = st.slots.get_mut(&tunnel) {
            slot.secrets
                .remember(open.info.kind, &open.info.fields, &values);
        }
        self.engines.answer(&tunnel, values).await;
        self.drive(st, &tunnel, Input::Answered).await;
        Ok(())
    }

    /// Deadline passed. A notice is dismissed and the Tunnel goes on; any
    /// other prompt fails the Tunnel `auth_needed`, no retry (V31).
    async fn prompt_due(&self, id: &PromptId) {
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        if st.stopping {
            return;
        }
        let Some(open) = st.broker.close(id) else {
            return;
        };
        self.hub.publish(Event::PromptClosed {
            id: id.clone(),
            outcome: PromptOutcome::Timeout,
            by: None,
        });
        let tunnel = open.info.tunnel;
        if open.info.kind == PromptKind::Notice {
            self.engines.answer(&tunnel, AnswerValues::default()).await;
            self.drive(st, &tunnel, Input::Answered).await;
        } else {
            self.drive(st, &tunnel, Input::PromptExpired).await;
        }
    }

    /// An Engine prompt. On reconnect or re-auth, stored answers go to the
    /// Engine with no prompt opened; the same fields asked again right
    /// after mean the Gateway rejected them: `failed auth_failed` (§C.secret).
    async fn prompt(&self, st: &mut State, id: &TunnelId, req: PromptRequest) -> Input {
        let slot = st.slots.get_mut(id).expect("reported Tunnel exists");
        if !slot.tunnel.reuse_allowed() {
            return self.open_prompt(st, id, req);
        }
        match slot.secrets.reuse(&req) {
            Reuse::Ask => self.open_prompt(st, id, req),
            Reuse::Answer(values) => {
                self.cancel_prompt(st, id);
                tracing::debug!(tunnel = %id.0, kind = ?req.kind, "prompt answered from stored secrets");
                self.engines.answer(id, values).await;
                Input::Answered
            }
            Reuse::Rejected => {
                self.cancel_prompt(st, id);
                tracing::warn!(tunnel = %id.0, kind = ?req.kind, "stored secret rejected");
                Input::Failed(FailureClass::Auth)
            }
        }
    }

    /// Opens a prompt for `id` (closing any earlier one), or fails the
    /// Tunnel `unsupported_input` when no Client could answer it.
    fn open_prompt(&self, st: &mut State, id: &TunnelId, req: PromptRequest) -> Input {
        self.cancel_prompt(st, id);
        if !prompts::representable(&req) {
            tracing::warn!(tunnel = %id.0, kind = ?req.kind, "prompt no Client can answer");
            return Input::Failed(FailureClass::UnsupportedInput);
        }
        let requested_by = st.slots.get(id).and_then(|slot| slot.requested_by);
        let open = st.broker.open(id, req, requested_by, Instant::now());
        let (prompt, after) = (open.info.id.clone(), open.deadline - Instant::now());
        self.hub.publish(Event::Prompt(open.info.clone()));
        let tx = self.due_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let _ = tx.send(Due::Prompt(prompt));
        });
        Input::NeedsInput
    }

    /// Closes the Tunnel's open prompt, if any, as `cancelled`.
    fn cancel_prompt(&self, st: &mut State, id: &TunnelId) {
        let Some(prompt) = st.broker.of_tunnel(id).cloned() else {
            return;
        };
        st.broker.close(&prompt);
        self.hub.publish(Event::PromptClosed {
            id: prompt,
            outcome: PromptOutcome::Cancelled,
            by: None,
        });
    }

    pub async fn report(&self, report: Report) {
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        if st.stopping {
            return;
        }
        match report {
            Report::Tunnel { id, event } => {
                if !st.slots.contains_key(&id) {
                    return;
                }
                // The Engine moved on: its open prompt no longer applies.
                if !matches!(event, EngineEvent::Prompt(_)) {
                    self.cancel_prompt(st, &id);
                }
                // Past authentication, or a fresh Engine session (TunReset,
                // B46 respawn): a re-ask is not a rejection.
                if matches!(
                    event,
                    EngineEvent::Configured(_) | EngineEvent::Resumed | EngineEvent::TunReset
                ) && let Some(slot) = st.slots.get_mut(&id)
                {
                    slot.secrets.confirmed();
                }
                let input = match event {
                    EngineEvent::TunReset => {
                        // B16/B20: what was applied died with the old tun;
                        // the next Configured must apply in full.
                        if let Some(slot) = st.slots.get_mut(&id) {
                            slot.plan = None;
                        }
                        return;
                    }
                    EngineEvent::Prompt(req) => self.prompt(st, &id, req).await,
                    EngineEvent::Reauth => Input::Reauth,
                    EngineEvent::Resumed => Input::Resumed,
                    EngineEvent::Failed(class) => Input::Failed(class),
                    EngineEvent::Configured(pushed) => {
                        let selectors = pushed.selectors.clone();
                        let plan = Plan::new(&st.slots[&id].tunnel.spec, pushed);
                        let outside = selectors
                            .as_deref()
                            .map(|s| outside_policy(&plan.shape.routes, s))
                            .unwrap_or_default();
                        if !outside.is_empty() {
                            // V20, §C.route: named in the log, the event carries the reason.
                            tracing::warn!(
                                tunnel = %id.0,
                                ?outside,
                                selectors = ?selectors.unwrap_or_default(),
                                "effective routes outside negotiated traffic selectors"
                            );
                            Input::OutsidePolicy
                        } else {
                            match admission::admit(&plan.shape, live_shapes(st, Some(&id))) {
                                Ok(()) => Input::Configured(plan),
                                Err(refusal) => {
                                    tracing::warn!(tunnel = %id.0, ?refusal, "pushed routes refused");
                                    Input::Refused
                                }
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
                    self.cancel_prompt(st, id);
                    self.drive(st, id, Input::Crashed).await;
                }
            }
        }
    }

    /// Network changed: move Gateway pins to the new uplink, reset backoff,
    /// retry reconnecting Tunnels at once.
    pub async fn network_changed(&self) {
        let uplink = self.platform.uplink().await.ok().flatten();
        let up = uplink.is_some();
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        if st.stopping {
            return;
        }
        st.network_up = up;
        if let Some(uplink) = &uplink {
            self.move_pins(st, uplink).await;
        }
        let ids: Vec<TunnelId> = st.slots.keys().cloned().collect();
        for id in &ids {
            self.drive(st, id, Input::Network { up }).await;
        }
    }

    /// Old pin out first: the kernel holds one unscoped route per host, and
    /// the old uplink is no use anymore. No uplink → pins stay (caller). A
    /// shared pin moves once.
    async fn move_pins(&self, st: &mut State, uplink: &Uplink) {
        let moving: Vec<(IpAddr, Route)> = st
            .pins
            .iter()
            .filter_map(|(gateway, pin)| {
                let new = Route::gateway_pin(*gateway, uplink);
                (new != pin.route).then_some((*gateway, new))
            })
            .collect();
        for (gateway, new) in moving {
            let Some(old) = st.pins.remove(&gateway) else {
                continue;
            };
            if let Err(e) = st.journal.remove(&self.platform, old.entry).await {
                tracing::warn!(%gateway, error = %e, "old Gateway pin kept in journal");
            }
            match st.journal.add_route(&self.platform, &new).await {
                Ok(entry) => {
                    let pin = Pin {
                        route: new,
                        entry,
                        users: old.users,
                    };
                    st.pins.insert(gateway, pin);
                }
                Err(e) => {
                    if !matches!(e, JournalError::Platform(PlatformError::AlreadyExists(_))) {
                        tracing::warn!(%gateway, error = %e, "Gateway pin move failed");
                    }
                    for id in &old.users {
                        if let Some(slot) = st.slots.get_mut(id) {
                            slot.pin = None;
                        }
                    }
                }
            }
        }
    }

    async fn input(&self, id: &TunnelId, input: Input) {
        let mut guard = self.state.lock().await;
        if guard.stopping {
            return;
        }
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
                self.hub.publish(Event::Tunnel(info(st, id)?));
            }
            Action::StartEngine => {
                let slot = st.slots.get_mut(id)?;
                slot.secrets.confirmed();
                let (tun, _) = slot.tun.as_ref()?;
                self.engines.start(id, &slot.tunnel.spec, tun).await;
            }
            Action::StopEngine => self.engines.stop(id).await,
            Action::HoldEngine => self.engines.hold(id).await,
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
                let tx = self.due_tx.clone();
                let id = id.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let _ = tx.send(Due::Retry(id, generation));
                });
            }
            Action::Wipe => {
                if let Some(slot) = st.slots.get_mut(id) {
                    slot.secrets.wipe();
                }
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
        let pin = add_pin(st, &self.platform, id, plan.gateway_addr).await?;
        let mut entries = Vec::new();
        let added = add_all(&mut st.journal, &self.platform, &tun, &plan, &mut entries).await;
        let dns_installed = match added {
            Ok(installed) => installed,
            Err(e) => {
                for entry in entries.into_iter().rev() {
                    if let Err(e) = st.journal.remove(&self.platform, entry).await {
                        tracing::warn!(tunnel = %id.0, error = %e, "rollback failed; kept in journal");
                    }
                }
                if let Some(gateway) = pin {
                    release_pin(st, &self.platform, id, gateway).await;
                }
                return Err(e);
            }
        };
        // V22: a Split Tunnel whose DNS servers went unused says so.
        let dns_unused = !plan.shape.full && !plan.dns_servers.is_empty() && !dns_installed;
        let slot = st.slots.get_mut(id).expect("driven Tunnel exists");
        slot.entries = entries;
        slot.pin = pin;
        slot.warnings = if dns_unused {
            vec![Warning::DnsUnused]
        } else {
            Vec::new()
        };
        slot.plan = Some(plan);
        Ok(())
    }

    /// Revert the applied plan, newest first, and with `tun` the tun too.
    async fn revert(&self, st: &mut State, id: &TunnelId, tun: bool) {
        let Some(slot) = st.slots.get_mut(id) else {
            return;
        };
        let entries = std::mem::take(&mut slot.entries);
        let pin = slot.pin.take();
        slot.plan = None;
        slot.warnings.clear();
        let tun = if tun {
            slot.tun.take().map(|(_, entry)| entry)
        } else {
            None
        };
        for entry in entries.into_iter().rev() {
            if let Err(e) = st.journal.remove(&self.platform, entry).await {
                tracing::warn!(tunnel = %id.0, error = %e, "revert failed; kept in journal");
            }
        }
        if let Some(gateway) = pin {
            release_pin(st, &self.platform, id, gateway).await;
        }
        if let Some(entry) = tun
            && let Err(e) = st.journal.remove(&self.platform, entry).await
        {
            tracing::warn!(tunnel = %id.0, error = %e, "tun revert failed; kept in journal");
        }
    }
}

/// Host pin to an IPv4 Gateway through the uplink; a Tunnel on a Gateway
/// already pinned joins that pin. A route someone else installed for that
/// host stays theirs: no pin, nothing journalled. Returns the pin's key.
async fn add_pin<P: Platform>(
    st: &mut State,
    platform: &P,
    id: &TunnelId,
    gateway: Option<IpAddr>,
) -> Result<Option<IpAddr>, JournalError> {
    let gateway = match gateway {
        Some(IpAddr::V4(v4)) => IpAddr::V4(v4),
        Some(IpAddr::V6(_)) => {
            tracing::warn!(tunnel = %id.0, "IPv6 Gateway: no host pin (IPv4 uplinks only)");
            return Ok(None);
        }
        None => {
            tracing::warn!(tunnel = %id.0, "Engine reported no Gateway address: no host pin");
            return Ok(None);
        }
    };
    if let Some(pin) = st.pins.get_mut(&gateway) {
        pin.users.insert(id.clone());
        return Ok(Some(gateway));
    }
    let Ok(Some(uplink)) = platform.uplink().await else {
        return Ok(None);
    };
    let route = Route::gateway_pin(gateway, &uplink);
    match st.journal.add_route(platform, &route).await {
        Ok(entry) => {
            let users = BTreeSet::from([id.clone()]);
            st.pins.insert(
                gateway,
                Pin {
                    route,
                    entry,
                    users,
                },
            );
            Ok(Some(gateway))
        }
        Err(JournalError::Platform(PlatformError::AlreadyExists(_))) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `id` stops using the pin to `gateway`; the last user's release removes it.
async fn release_pin<P: Platform>(st: &mut State, platform: &P, id: &TunnelId, gateway: IpAddr) {
    let Some(pin) = st.pins.get_mut(&gateway) else {
        return;
    };
    pin.users.remove(id);
    if !pin.users.is_empty() {
        return;
    }
    let pin = st.pins.remove(&gateway).expect("present");
    if let Err(e) = st.journal.remove(platform, pin.entry).await {
        tracing::warn!(tunnel = %id.0, error = %e, "Gateway pin revert failed; kept in journal");
    }
}

async fn add_all<P: Platform>(
    journal: &mut Journal,
    platform: &P,
    tun: &str,
    plan: &Plan,
    entries: &mut Vec<Entry>,
) -> Result<bool, JournalError> {
    for addr in &plan.addresses {
        let address = Address {
            iface: tun.to_owned(),
            addr: *addr,
            peer: None,
        };
        entries.push(journal.add_address(platform, &address).await?);
    }
    for dest in plan.shape.routes.iter().chain(&plan.blackhole) {
        let route = Route {
            dest: *dest,
            via: RouteVia::Interface {
                iface: tun.to_owned(),
            },
        };
        entries.push(journal.add_route(platform, &route).await?);
    }
    let Some(dns) = dns_config(tun, plan) else {
        return Ok(false);
    };
    match journal.set_dns(platform, &dns).await {
        Ok(entry) => {
            entries.push(entry);
            Ok(true)
        }
        // Split DNS without systemd-resolved (§C.arch T19): no DNS, Tunnel goes on.
        Err(JournalError::Platform(PlatformError::Unsupported(why))) => {
            tracing::warn!(iface = tun, "DNS not installed: {why}");
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Full → primary resolver; Split → its match-domains; Split with none →
/// no DNS (the caller flags `dns_unused`).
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

/// The Tunnel's `tunnel` event body; `prompt` comes from the broker.
fn info(st: &State, id: &TunnelId) -> Option<TunnelInfo> {
    let slot = st.slots.get(id)?;
    let mut info = slot.tunnel.info();
    info.prompt = st.broker.of_tunnel(id).cloned();
    info.warnings.clone_from(&slot.warnings);
    Some(info)
}

fn live_shapes<'a>(st: &'a State, except: Option<&'a TunnelId>) -> impl Iterator<Item = &'a Shape> {
    st.slots
        .values()
        .filter(move |slot| slot.tunnel.is_live() && Some(&slot.tunnel.id) != except)
        .filter_map(|slot| slot.tunnel.shape())
}

/// One charon holds one credential set: IPsec Tunnels coexist only when each
/// has its own `remote_id`, which owns its secrets (§C.arch T23, D3).
fn engine_busy(st: &State, spec: &ConnectSpec) -> bool {
    let Some(new) = &spec.ipsec else {
        return false;
    };
    st.slots
        .values()
        .filter(|slot| slot.tunnel.is_live())
        .filter_map(|slot| slot.tunnel.spec.ipsec.as_ref())
        .any(|live| match (&new.remote_id, &live.remote_id) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => true,
        })
}

fn refused(refusal: Refusal) -> ApiError {
    ApiError::new(match refusal {
        Refusal::FullTunnelActive => ErrorCode::FullTunnelActive,
        Refusal::RouteOverlap => ErrorCode::RouteOverlap,
    })
}
