//! Shared L0 harness: the in-memory Platform fake (V11), a scripted fake
//! Engine and a hub with one attached Client that records every event.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use tokio::sync::mpsc;
use tunnelkeeper_api::error::ErrorCode;
use tunnelkeeper_api::wire::{
    AnswerValues, DaemonMsg, Engine, Event, TunnelId, TunnelInfo, TunnelState,
};
use tunnelkeeper_daemon::engine::{EngineEvent, Engines, Pushed, Report};
use tunnelkeeper_daemon::hub::Hub;
use tunnelkeeper_daemon::journal::Journal;
use tunnelkeeper_daemon::tunnel::ConnectSpec;
use tunnelkeeper_daemon::tunnels::Tunnels;
use tunnelkeeper_platform::RouteVia;
use tunnelkeeper_platform::fake::FakePlatform;
use tunnelkeeper_profile::{Ike, IkeMode, Ipsec, Ipv6Leak};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    Start,
    Stop,
    Hold,
    Answer,
}

/// Records what the driver asked of the Engine, answers included; the test
/// plays the Engine by sending [`Report`]s.
#[derive(Clone, Default)]
pub struct FakeEngines {
    calls: Arc<Mutex<Vec<(Call, TunnelId)>>>,
    answers: Arc<Mutex<Vec<(TunnelId, AnswerValues)>>>,
}

impl FakeEngines {
    pub fn starts(&self, id: &TunnelId) -> usize {
        let calls = self.calls.lock().expect("lock");
        calls
            .iter()
            .filter(|(c, i)| *c == Call::Start && i == id)
            .count()
    }

    pub fn last(&self, id: &TunnelId) -> Option<Call> {
        let calls = self.calls.lock().expect("lock");
        calls.iter().rev().find(|(_, i)| i == id).map(|(c, _)| *c)
    }

    /// Answers handed to the Engine, oldest first.
    pub fn answers(&self) -> Vec<(TunnelId, AnswerValues)> {
        self.answers.lock().expect("lock").clone()
    }
}

impl Engines for FakeEngines {
    async fn start(&self, id: &TunnelId, _spec: &ConnectSpec, _tun: &str) {
        self.calls
            .lock()
            .expect("lock")
            .push((Call::Start, id.clone()));
    }

    async fn stop(&self, id: &TunnelId) {
        self.calls
            .lock()
            .expect("lock")
            .push((Call::Stop, id.clone()));
    }

    async fn hold(&self, id: &TunnelId) {
        self.calls
            .lock()
            .expect("lock")
            .push((Call::Hold, id.clone()));
    }

    async fn answer(&self, id: &TunnelId, values: AnswerValues) {
        self.calls
            .lock()
            .expect("lock")
            .push((Call::Answer, id.clone()));
        self.answers
            .lock()
            .expect("lock")
            .push((id.clone(), values));
    }
}

pub struct H {
    pub os: FakePlatform,
    pub engines: FakeEngines,
    pub tunnels: Arc<Tunnels<FakePlatform, FakeEngines>>,
    pub reports: mpsc::UnboundedSender<Report>,
    pub events: mpsc::Receiver<DaemonMsg>,
    pub hub: Arc<Hub>,
    /// `conn` of the attached Client; `connect` goes out under it.
    pub conn: u64,
    _dir: TempDir,
}

impl H {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let os = FakePlatform::new();
        let (journal, _) = Journal::open(&dir.path().join("journal"), &os)
            .await
            .expect("journal");
        let hub = Arc::new(Hub::new(7));
        let (tx, events) = mpsc::channel(4096);
        let writer = tokio::spawn(async {}).abort_handle();
        let conn = hub.attach(0, tx, writer).expect("attach");
        let engines = FakeEngines::default();
        let tunnels = Tunnels::new(os.clone(), engines.clone(), hub.clone(), journal, || 0.0).await;
        let (reports, rx) = mpsc::unbounded_channel();
        tokio::spawn(tunnels.clone().run(rx));
        Self {
            os,
            engines,
            tunnels,
            reports,
            events,
            hub,
            conn,
            _dir: dir,
        }
    }

    pub async fn connect(&self, spec: ConnectSpec) -> TunnelId {
        self.tunnels
            .connect(spec, self.conn)
            .await
            .expect("connect")
    }

    pub async fn event(&self, id: &TunnelId, event: EngineEvent) {
        self.tunnels
            .report(Report::Tunnel {
                id: id.clone(),
                event,
            })
            .await;
    }

    /// Connect and bring up with `pushed`.
    pub async fn up(&self, spec: ConnectSpec, pushed: Pushed) -> TunnelId {
        let id = self.connect(spec).await;
        self.event(&id, EngineEvent::Configured(pushed)).await;
        assert_eq!(self.info(&id).await.state, TunnelState::Up);
        id
    }

    pub async fn info(&self, id: &TunnelId) -> TunnelInfo {
        self.tunnels.info(id).await.expect("tunnel listed")
    }

    /// Every event published so far (snapshot skipped).
    pub fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        while let Ok(msg) = self.events.try_recv() {
            if let DaemonMsg::Event(frame) = msg {
                out.push(frame.event);
            }
        }
        out
    }

    /// Every byte the Daemon wrote to its state dir (the journal).
    pub fn state_dir_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(self._dir.path()).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_file() {
                out.extend(std::fs::read(path).expect("read"));
            }
        }
        out
    }

    pub fn routes_into(&self, tun_routes: &str) -> bool {
        let net = tun_routes.parse().expect("net");
        self.os.state().routes.iter().any(|r| {
            r.dest == net
                && matches!(&r.via, RouteVia::Interface { iface } if iface.starts_with("tun"))
        })
    }
}

/// Let the run loop and timers catch up (paused clock auto-advances).
pub async fn wait(secs: f64) {
    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
}

pub fn nets(list: &[&str]) -> Vec<ipnet::IpNet> {
    list.iter().map(|s| s.parse().expect("net")).collect()
}

pub fn spec(profile: &str, routes: Option<&[&str]>, domains: &[&str]) -> ConnectSpec {
    ConnectSpec {
        profile: profile.into(),
        rev: "r1".into(),
        engine: Engine::Openvpn2,
        routes: routes.map(nets),
        exclude: Vec::new(),
        dns_servers: None,
        dns_domains: domains.iter().map(|d| (*d).into()).collect(),
        ipv6_leak: Ipv6Leak::Block,
        ipsec: None,
        openvpn: None,
        globalprotect: None,
        forti_ssl: None,
    }
}

/// FortiGate-style IKEv1 Aggressive + XAuth settings.
pub fn ipsec_settings(remote_id: Option<&str>) -> Ipsec {
    Ipsec {
        gateway: "vpn.example.net".into(),
        ike: Ike::V1(IkeMode::Aggressive),
        ike_proposals: vec!["aes256-sha256-modp2048".into()],
        esp_proposals: vec!["aes256-sha256".into()],
        local_id: None,
        remote_id: remote_id.map(Into::into),
        dpd_s: None,
        ike_lifetime_s: None,
        esp_lifetime_s: None,
    }
}

/// An IPsec Profile's connect-time copy.
pub fn ipsec_spec(profile: &str, remote_id: Option<&str>) -> ConnectSpec {
    ConnectSpec {
        engine: Engine::Charon,
        ipsec: Some(ipsec_settings(remote_id)),
        openvpn: None,
        globalprotect: None,
        forti_ssl: None,
        ..spec(profile, None, &[])
    }
}

pub fn pushed(routes: &[&str], domains: &[&str]) -> Pushed {
    Pushed {
        gateway: Some("vpn.example.net".into()),
        gateway_addr: None,
        addresses: nets(&["10.255.0.2/24"]),
        routes: nets(routes),
        dns_servers: vec!["10.255.0.1".parse().expect("ip")],
        dns_domains: domains.iter().map(|d| (*d).into()).collect(),
        selectors: None,
    }
}

pub fn code(e: tunnelkeeper_api::ApiError) -> ErrorCode {
    e.code
}
