//! L0: the GUI task against a scripted fake Daemon on a Unix socket.

use std::sync::Mutex;

use tempfile::TempDir;
use tokio::io::BufReader;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tunnelkeeper_api::codec::{CLIENT_FRAME_MAX, DAEMON_FRAME_MAX, read_msg, write_msg};
use tunnelkeeper_api::error::ApiError;
use tunnelkeeper_api::wire::{
    ClientMsg, DaemonMsg, EventFrame, PromptOutcome, Reply, Request, Snapshot,
};
use tunnelkeeper_keychain::MemStore;

use super::*;
use crate::model::fixture::{field, profile, prompt, snapshot, tunnel};

const WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
    Note(Note),
    Show(PromptId),
    Saml(PromptId, String),
    Close(PromptId),
    /// T46: a browser login started for this prompt (its network task is faked).
    Start(PromptId, bool),
    Browser(PromptId),
    CloseBrowser(PromptId),
    OpenUrl(String),
}

/// Status windows and "Connecting" notes (T55), kept apart from `Ev` so the older tests keep
/// their exact event order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Side {
    Connecting(String),
    Status(String),
    CloseStatus(String),
}

#[derive(Clone)]
struct FakeUi {
    ev: mpsc::UnboundedSender<Ev>,
    link: Arc<Mutex<Option<Link>>>,
    side: Arc<Mutex<Vec<Side>>>,
}

impl Ui for FakeUi {
    fn render(&self, link: &Link, _: Option<&Mirror>, _: &BTreeSet<TunnelId>) {
        *self.link.lock().unwrap() = Some(link.clone());
    }
    fn notify(&self, n: Note) {
        if let Note::Connecting(p) = n {
            self.side.lock().unwrap().push(Side::Connecting(p));
            return;
        }
        let _ = self.ev.send(Ev::Note(n));
    }
    fn show_status(&self, profile: &str) {
        self.side.lock().unwrap().push(Side::Status(profile.into()));
    }
    fn close_status(&self, profile: &str) {
        self.side
            .lock()
            .unwrap()
            .push(Side::CloseStatus(profile.into()));
    }
    fn show_prompt(&self, id: &PromptId) {
        let _ = self.ev.send(Ev::Show(id.clone()));
    }
    fn show_saml(&self, id: &PromptId, _title: &str, t: &crate::saml::Target) {
        let _ = self.ev.send(Ev::Saml(id.clone(), t.login_url.to_string()));
    }
    fn close_prompt(&self, id: &PromptId) {
        let _ = self.ev.send(Ev::Close(id.clone()));
    }
    fn show_browser(&self, id: &PromptId) {
        let _ = self.ev.send(Ev::Browser(id.clone()));
    }
    fn close_browser(&self, id: &PromptId) {
        let _ = self.ev.send(Ev::CloseBrowser(id.clone()));
    }
    fn open_url(&self, url: &url::Url) -> bool {
        let _ = self.ev.send(Ev::OpenUrl(url.to_string()));
        !url.as_str().contains("no-opener")
    }
    fn start_browser(&self, job: crate::browser::Job) -> crate::browser::Running {
        let _ = self.ev.send(Ev::Start(job.prompt, job.target.gp));
        crate::browser::Running::default()
    }
}

struct Peer {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    partial: Vec<u8>,
    seq: u64,
}

impl Peer {
    async fn accept(l: &UnixListener, snap: Snapshot) -> Self {
        let (s, _): (UnixStream, _) = tokio::time::timeout(WAIT, l.accept())
            .await
            .expect("no Client")
            .unwrap();
        let (r, w) = s.into_split();
        let mut p = Self {
            r: BufReader::new(r),
            w,
            partial: Vec::new(),
            seq: 0,
        };
        assert!(matches!(p.recv().await, ClientMsg::Hello(h) if h.caps == ["saml"]));
        p.send(DaemonMsg::Snapshot(snap)).await;
        p
    }

    async fn send(&mut self, m: DaemonMsg) {
        write_msg(&mut self.w, &m, DAEMON_FRAME_MAX).await.unwrap();
    }

    async fn event(&mut self, event: Event) {
        self.seq += 1;
        self.send(DaemonMsg::Event(EventFrame {
            seq: self.seq,
            event,
        }))
        .await;
    }

    async fn recv(&mut self) -> ClientMsg {
        tokio::time::timeout(
            WAIT,
            read_msg(&mut self.r, CLIENT_FRAME_MAX, &mut self.partial),
        )
        .await
        .expect("nothing from the GUI")
        .unwrap()
        .expect("GUI closed the socket")
    }

    async fn request(&mut self) -> Request {
        match self.recv().await {
            ClientMsg::Request(r) => r,
            m => panic!("expected a request, got {m:?}"),
        }
    }

    /// Nothing arrives from the GUI for a while.
    async fn quiet(&mut self) {
        let r = read_msg::<ClientMsg, _>(&mut self.r, CLIENT_FRAME_MAX, &mut self.partial);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), r)
                .await
                .is_err(),
            "unexpected request"
        );
    }

    /// Takes an `answer`, accepts it.
    async fn accept_answer(&mut self) -> AnswerValues {
        let r = self.request().await;
        let Command::Answer { values, .. } = r.command else {
            panic!("not an answer: {r:?}")
        };
        self.send(DaemonMsg::Reply(Reply::ok(r.id))).await;
        values
    }
}

struct Rig {
    _dir: TempDir,
    listener: UnixListener,
    tx: mpsc::UnboundedSender<Cmd>,
    ev: mpsc::UnboundedReceiver<Ev>,
    link: Arc<Mutex<Option<Link>>>,
    side: Arc<Mutex<Vec<Side>>>,
    store: MemStore,
}

impl Rig {
    fn new() -> Self {
        let store = MemStore::default();
        let s = store.clone();
        let stores: Stores = Arc::new(move || Some(Box::new(s.clone()) as Box<dyn Store>));
        Self::with_stores(store, stores)
    }

    fn with_stores(store: MemStore, stores: Stores) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tk.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (ev_tx, ev) = mpsc::unbounded_channel();
        let link = Arc::new(Mutex::new(None));
        let (tx, rx) = mpsc::unbounded_channel();
        let side = Arc::new(Mutex::new(Vec::new()));
        let ui = FakeUi {
            ev: ev_tx,
            link: link.clone(),
            side: side.clone(),
        };
        tokio::spawn(Agent::new(path, ui, stores, tx.clone()).run(rx));
        Self {
            _dir: dir,
            listener,
            tx,
            ev,
            link,
            side,
            store,
        }
    }

    async fn ev(&mut self) -> Ev {
        tokio::time::timeout(WAIT, self.ev.recv())
            .await
            .expect("no UI event")
            .unwrap()
    }

    /// Connects as the user and lets the Daemon raise an own prompt 1 for Tunnel 1.
    async fn own_prompt(
        &mut self,
        peer: &mut Peer,
        fields: Vec<tunnelkeeper_api::wire::PromptField>,
    ) -> PromptId {
        self.own(peer, prompt(1, 1, Some(7), fields)).await
    }

    /// Connects as the user and raises `p` on Tunnel 1.
    async fn own(&mut self, peer: &mut Peer, p: PromptInfo) -> PromptId {
        self.tx.send(Cmd::Connect("corp".into())).unwrap();
        let r = peer.request().await;
        assert_eq!(
            r.command,
            Command::Connect {
                profile: "corp".into()
            }
        );
        peer.send(DaemonMsg::Reply(Reply {
            tunnel: Some(TunnelId::new(1, 1)),
            ..Reply::ok(r.id)
        }))
        .await;
        peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
            .await;
        self.raise(peer, p).await
    }

    async fn raise(&mut self, peer: &mut Peer, p: PromptInfo) -> PromptId {
        let id = p.id.clone();
        peer.event(Event::Prompt(p)).await;
        id
    }

    async fn view(&self, id: &PromptId) -> Option<View> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::View(id.clone(), tx)).unwrap();
        tokio::time::timeout(WAIT, rx)
            .await
            .expect("no view")
            .ok()
            .flatten()
    }

    fn submit(
        &self,
        id: &PromptId,
        values: &[(&str, &str)],
        save: bool,
    ) -> oneshot::Receiver<Vec<String>> {
        let mut s = Submitted::default();
        s.values = values
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        s.save = save;
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::Submit(id.clone(), s, tx)).unwrap();
        rx
    }

    /// Waits until the vault has written something, or `ms` passed.
    async fn items_after(&self, ms: u64) -> usize {
        for _ in 0..ms / 10 {
            if !self.store.items().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.store.items().len()
    }
}

fn snap() -> Snapshot {
    snapshot(vec![], vec![], vec![profile("corp", true)])
}

fn password() -> Vec<tunnelkeeper_api::wire::PromptField> {
    vec![field("password", true, false)]
}

#[tokio::test]
async fn typed_values_are_saved_at_up_only() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut d, password()).await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    assert!(rig.view(&id).await.unwrap().offer_save);
    let done = rig.submit(&id, &[("password", "pw")], true);
    assert_eq!(d.accept_answer().await.0["password"], "pw");
    assert_eq!(done.await.unwrap(), Vec::<String>::new());
    assert_eq!(rig.ev().await, Ev::Close(id.clone()));
    assert_eq!(rig.items_after(200).await, 0, "not before up");
    d.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Up)))
        .await;
    assert_eq!(rig.ev().await, Ev::Note(Note::Up("corp".into())));
    assert_eq!(rig.items_after(5000).await, 1);
}

#[tokio::test]
async fn save_off_writes_nothing() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut d, password()).await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    let done = rig.submit(&id, &[("password", "pw")], false);
    d.accept_answer().await;
    done.await.unwrap();
    d.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Up)))
        .await;
    assert_eq!(rig.items_after(300).await, 0);
}

#[tokio::test]
async fn saved_values_answer_own_prompt_silently() {
    let mut rig = Rig::new();
    rig.store.put("corp", "password", "saved").unwrap();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut d, password()).await;
    assert_eq!(d.accept_answer().await.0["password"], "saved");
    assert_eq!(rig.ev().await, Ev::Close(id));
}

#[tokio::test]
async fn saved_values_never_answer_another_clients_prompt() {
    let mut rig = Rig::new();
    rig.store.put("corp", "password", "saved").unwrap();
    let other = prompt(1, 1, Some(99), password());
    let id = other.id.clone();
    let t = tunnel(1, "corp", TunnelState::NeedsInput);
    let mut d = Peer::accept(&rig.listener, snapshot(vec![t], vec![other], vec![])).await;
    let note = Note::Prompt("corp".into(), tunnelkeeper_api::wire::PromptKind::Password);
    assert_eq!(rig.ev().await, Ev::Note(note));
    d.quiet().await;
    // Opened from the menu: filled, but only a submit sends it.
    rig.tx.send(Cmd::OpenPrompt(id.clone())).unwrap();
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    assert_eq!(rig.view(&id).await.unwrap().saved, ["Password"]);
    d.quiet().await;
    let done = rig.submit(&id, &[], false);
    assert_eq!(d.accept_answer().await.0["password"], "saved");
    assert!(done.await.unwrap().is_empty());
}

/// B56: another Client that answers its prompt at once (CLI `connect` with saved values) raises
/// no "needs input" notification; one still open after the grace does.
#[tokio::test]
async fn other_clients_prompt_answered_at_once_is_not_announced() {
    let mut rig = Rig::new();
    let t = tunnel(1, "corp", TunnelState::Connecting);
    let mut d = Peer::accept(&rig.listener, snapshot(vec![t], vec![], vec![])).await;
    let p = prompt(1, 1, Some(99), password());
    let id = p.id.clone();
    d.event(Event::Prompt(p)).await;
    d.event(Event::PromptClosed {
        id: id.clone(),
        outcome: PromptOutcome::Answered,
        by: Some(99),
    })
    .await;
    let end = tokio::time::Instant::now() + Duration::from_millis(800);
    while let Ok(Some(e)) = tokio::time::timeout_at(end, rig.ev.recv()).await {
        assert!(
            !matches!(e, Ev::Note(_)),
            "announced an answered prompt: {e:?}"
        );
    }
    // Still open after the grace: announced once.
    let p = prompt(2, 1, Some(99), password());
    d.event(Event::Prompt(p)).await;
    let note = Note::Prompt("corp".into(), tunnelkeeper_api::wire::PromptKind::Password);
    assert_eq!(rig.ev().await, Ev::Note(note));
}

/// A mid-life prompt of another Client's Tunnel takes focus, but is not answered silently.
#[tokio::test]
async fn midlife_prompt_of_another_client_waits_for_submit() {
    let mut rig = Rig::new();
    rig.store.put("corp", "password", "saved").unwrap();
    let up = tunnel(1, "corp", TunnelState::Up);
    let mut d = Peer::accept(&rig.listener, snapshot(vec![up], vec![], vec![])).await;
    let p = prompt(1, 1, Some(99), password());
    let id = p.id.clone();
    d.event(Event::Prompt(p)).await;
    assert_eq!(rig.ev().await, Ev::Show(id));
    d.quiet().await;
}

#[tokio::test]
async fn refused_silent_answer_asks_everything() {
    let mut rig = Rig::new();
    rig.store.put("corp", "password", "saved").unwrap();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut d, password()).await;
    let r = d.request().await;
    let mut e = ApiError::new(ErrorCode::AnswerInvalid);
    e.errors = vec!["password: bad".into()];
    d.send(DaemonMsg::Reply(Reply::err(Some(r.id), e))).await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    let v = rig.view(&id).await.unwrap();
    assert_eq!(v.fields.len(), 1);
    assert_eq!(v.errors, ["password: bad"]);
    d.quiet().await;
}

#[tokio::test]
async fn forget_during_connect_stops_the_save() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut d, password()).await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    let done = rig.submit(&id, &[("password", "pw")], true);
    d.accept_answer().await;
    done.await.unwrap();
    let (tx, rx) = oneshot::channel();
    rig.tx.send(Cmd::Forget("corp".into(), tx)).unwrap();
    assert_eq!(rx.await.unwrap(), Ok(0));
    d.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Up)))
        .await;
    assert_eq!(rig.items_after(300).await, 0);
}

#[tokio::test]
async fn prompt_answered_elsewhere_closes_and_saves_nothing() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut d, password()).await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    d.event(Event::PromptClosed {
        id: id.clone(),
        outcome: PromptOutcome::Answered,
        by: Some(99),
    })
    .await;
    assert_eq!(rig.ev().await, Ev::Close(id.clone()));
    assert_eq!(rig.view(&id).await, None);
    d.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Up)))
        .await;
    assert_eq!(rig.items_after(300).await, 0);
}

/// T55: a refused `connect` shows in its status window (reason + Try again), not as a separate
/// notification; with the window already closed it falls back to one.
#[tokio::test]
async fn refused_connect_shows_in_the_window() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    rig.tx.send(Cmd::Connect("corp".into())).unwrap();
    let r = d.request().await;
    d.send(DaemonMsg::Reply(Reply::err(
        Some(r.id),
        ApiError::new(ErrorCode::FullTunnelActive),
    )))
    .await;
    let v = stage_reaches(&rig, crate::status::Stage::FailRoute).await;
    assert!(v.note_error && !v.note.is_empty(), "{v:?}");
    assert!(
        v.buttons
            .iter()
            .any(|b| b.action == crate::status::Action::Retry)
    );
    assert_eq!(rig.items_after(300).await, 0, "no extra notification");

    rig.tx.send(Cmd::Connect("corp".into())).unwrap();
    let r = d.request().await;
    rig.tx.send(Cmd::StatusClosed("corp".into())).unwrap();
    d.send(DaemonMsg::Reply(Reply::err(
        Some(r.id),
        ApiError::new(ErrorCode::FullTunnelActive),
    )))
    .await;
    assert!(matches!(rig.ev().await, Ev::Note(Note::Refused(p, _)) if p == "corp"));
}

#[tokio::test]
async fn link_follows_the_socket_and_prompts_survive_a_resync() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut d, password()).await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    assert_eq!(*rig.link.lock().unwrap(), Some(Link::Up));
    drop(d);
    let t = tunnel(1, "corp", TunnelState::NeedsInput);
    let p = prompt(1, 1, Some(7), password());
    let _d = Peer::accept(&rig.listener, snapshot(vec![t], vec![p], vec![])).await;
    assert!(rig.view(&id).await.is_some(), "same prompt, same window");
    assert!(rig.ev.try_recv().is_err(), "nothing raised twice");
}

#[tokio::test]
async fn unreachable_daemon_shows_down() {
    let dir = tempfile::tempdir().unwrap();
    let (ev, _ev) = mpsc::unbounded_channel();
    let link = Arc::new(Mutex::new(None));
    let (tx, rx) = mpsc::unbounded_channel();
    let ui = FakeUi {
        ev,
        link: link.clone(),
        side: Arc::default(),
    };
    let stores: Stores = Arc::new(|| None);
    tokio::spawn(Agent::new(dir.path().join("none.sock"), ui, stores, tx.clone()).run(rx));
    for _ in 0..500 {
        // No socket file: macOS shows the setup guide (T33), Linux the CLI hint.
        let down = match &*link.lock().unwrap() {
            Some(Link::NoDaemon) => cfg!(target_os = "macos"),
            Some(Link::Down(Some(_))) => !cfg!(target_os = "macos"),
            _ => false,
        };
        if down {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("link never went down: {:?}", link.lock().unwrap());
}

fn saml(n: u64, server: Option<&str>) -> PromptInfo {
    let mut p = prompt(
        n,
        1,
        Some(7),
        vec![field("username", false, false), field("cookie", true, true)],
    );
    p.kind = tunnelkeeper_api::wire::PromptKind::Saml;
    p.login_url = Some("https://idp.example/sso".into());
    p.saml_server = server.map(Into::into);
    p.expires_in_s = 300;
    p
}

/// T32: a SAML prompt with a `saml_server` opens the built-in window; the result it finds is
/// the answer, and the window closes once the Daemon takes it.
#[tokio::test]
async fn saml_prompt_opens_window_and_answers_with_its_result() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig
        .own(&mut d, saml(2, Some("https://vpn.example.com")))
        .await;
    assert_eq!(
        rig.ev().await,
        Ev::Saml(id.clone(), "https://idp.example/sso".into())
    );
    let mut a = AnswerValues::default();
    a.0.insert("username".into(), "bob".into());
    a.0.insert("cookie".into(), "prelogin-cookie=C1".into());
    let (tx, rx) = oneshot::channel();
    rig.tx.send(Cmd::SamlResult(id.clone(), a, tx)).unwrap();
    let got = d.accept_answer().await;
    assert_eq!(got.0["cookie"], "prelogin-cookie=C1");
    assert_eq!(got.0["username"], "bob");
    assert!(rx.await.unwrap().is_empty());
    assert_eq!(rig.ev().await, Ev::Close(id));
}

/// An older Daemon sends no `saml_server`: no origin to check, so the typed form instead.
#[tokio::test]
async fn saml_prompt_without_server_uses_the_form() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own(&mut d, saml(2, None)).await;
    assert_eq!(rig.ev().await, Ev::Show(id));
}

/// T52: a prompt closed while its vault lookup is still in flight never shows when the late
/// `Filled` arrives, and a follow-up prompt still displays cleanly.
#[tokio::test]
async fn closed_prompt_before_fill_never_shows() {
    use tunnelkeeper_keychain::{Listed, Saved, StoreError};

    struct GatedStore {
        inner: MemStore,
        entered: Mutex<Option<oneshot::Sender<()>>>,
        release: Mutex<Option<std_mpsc::Receiver<()>>>,
    }

    impl Store for GatedStore {
        fn get(&self, profile: &str, field: &str) -> Result<Option<Saved>, StoreError> {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            self.inner.get(profile, field)
        }
        fn put(&self, profile: &str, field: &str, value: &str) -> Result<(), StoreError> {
            self.inner.put(profile, field, value)
        }
        fn mark_stale(&self, profile: &str, field: &str) -> Result<(), StoreError> {
            self.inner.mark_stale(profile, field)
        }
        fn forget(&self, profile: &str) -> Result<usize, StoreError> {
            self.inner.forget(profile)
        }
        fn fields(&self, profile: &str) -> Result<Vec<Listed>, StoreError> {
            self.inner.fields(profile)
        }
    }

    let store = MemStore::default();
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = std_mpsc::channel();
    let gated = Arc::new(GatedStore {
        inner: store.clone(),
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
    });
    let stores: Stores = Arc::new(move || {
        struct Ref(Arc<GatedStore>);
        impl Store for Ref {
            fn get(&self, profile: &str, field: &str) -> Result<Option<Saved>, StoreError> {
                self.0.get(profile, field)
            }
            fn put(&self, profile: &str, field: &str, value: &str) -> Result<(), StoreError> {
                self.0.put(profile, field, value)
            }
            fn mark_stale(&self, profile: &str, field: &str) -> Result<(), StoreError> {
                self.0.mark_stale(profile, field)
            }
            fn forget(&self, profile: &str) -> Result<usize, StoreError> {
                self.0.forget(profile)
            }
            fn fields(&self, profile: &str) -> Result<Vec<Listed>, StoreError> {
                self.0.fields(profile)
            }
        }
        Some(Box::new(Ref(gated.clone())) as Box<dyn Store>)
    });

    let mut rig = Rig::with_stores(store, stores);
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let first = rig.own_prompt(&mut d, password()).await;
    tokio::time::timeout(WAIT, entered_rx)
        .await
        .expect("vault never started fill")
        .unwrap();
    d.event(Event::PromptClosed {
        id: first.clone(),
        outcome: PromptOutcome::Cancelled,
        by: None,
    })
    .await;
    assert_eq!(rig.ev().await, Ev::Close(first));
    // Release the paused fill of `first` before raising `second`; the vault thread and Agent cmd
    // queue are FIFO, so the late `Filled(first)` is processed before `Filled(second)`.
    release_tx.send(()).unwrap();
    let second = rig.raise(&mut d, prompt(2, 1, Some(7), password())).await;
    assert_eq!(rig.ev().await, Ev::Show(second));
}

// ---- T55: status windows ----

impl Rig {
    async fn status(&self, profile: &str) -> Option<crate::status::View> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::StatusView(profile.into(), tx)).unwrap();
        tokio::time::timeout(WAIT, rx)
            .await
            .expect("no view")
            .ok()
            .flatten()
    }

    /// Sets the switches and waits until the task has them (commands run in order).
    async fn prefs(&self, p: Prefs) {
        self.tx.send(Cmd::Prefs(p)).unwrap();
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::Profiles(tx)).unwrap();
        tokio::time::timeout(WAIT, rx)
            .await
            .expect("no reply")
            .unwrap();
    }

    fn side(&self) -> Vec<Side> {
        self.side.lock().unwrap().clone()
    }
}

/// Waits until the status view of `corp` reaches `stage`.
async fn stage_reaches(rig: &Rig, stage: crate::status::Stage) -> crate::status::View {
    for _ in 0..200 {
        if let Some(v) = rig.status("corp").await
            && v.stage == stage
        {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "status never reached {stage:?}: {:?}",
        rig.status("corp").await
    );
}

/// T55: the user's own Connect opens the status window at once (before the reply) and posts
/// "Connecting"; the window follows the stages, "Signing in" coming from the answered prompt.
#[tokio::test]
async fn own_connect_opens_status_window_through_every_stage() {
    use crate::status::Stage;
    let mut rig = Rig::new();
    let mut peer = Peer::accept(
        &rig.listener,
        snapshot(vec![], vec![], vec![profile("corp", true)]),
    )
    .await;
    rig.tx.send(Cmd::Connect("corp".into())).unwrap();
    let r = peer.request().await;
    assert_eq!(
        rig.side(),
        [Side::Connecting("corp".into()), Side::Status("corp".into())]
    );
    peer.send(DaemonMsg::Reply(Reply {
        tunnel: Some(TunnelId::new(1, 1)),
        ..Reply::ok(r.id)
    }))
    .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
        .await;
    let id = rig
        .raise(
            &mut peer,
            prompt(1, 1, Some(7), vec![field("password", true, false)]),
        )
        .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::NeedsInput)))
        .await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    stage_reaches(&rig, Stage::Wait).await;
    let sent = rig.submit(&id, &[("password", "pw")], false);
    peer.accept_answer().await;
    assert!(sent.await.unwrap().is_empty());
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
        .await;
    stage_reaches(&rig, Stage::Sign).await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Configuring)))
        .await;
    stage_reaches(&rig, Stage::Config).await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Up)))
        .await;
    let v = stage_reaches(&rig, Stage::Up).await;
    assert_eq!(v.close_after_ms, Some(crate::status::CLOSE_AFTER_MS));
}

/// Cancel = `disconnect` of the Tunnel; the window closes.
#[tokio::test]
async fn cancel_disconnects_and_closes() {
    let mut rig = Rig::new();
    let mut peer = Peer::accept(
        &rig.listener,
        snapshot(vec![], vec![], vec![profile("corp", true)]),
    )
    .await;
    rig.own_prompt(&mut peer, vec![field("password", true, false)])
        .await;
    rig.tx
        .send(Cmd::StatusAction(
            "corp".into(),
            crate::status::Action::Cancel,
        ))
        .unwrap();
    let r = peer.request().await;
    assert_eq!(
        r.command,
        Command::Disconnect {
            tunnel: TunnelId::new(1, 1)
        }
    );
    peer.send(DaemonMsg::Reply(Reply::ok(r.id))).await;
    assert!(rig.side().contains(&Side::CloseStatus("corp".into())));
    assert!(rig.status("corp").await.is_none());
}

/// A connect from another Client (CLI) opens no window; the menu row can open one.
#[tokio::test]
async fn other_clients_connect_opens_no_window() {
    let rig = Rig::new();
    let mut peer = Peer::accept(
        &rig.listener,
        snapshot(vec![], vec![], vec![profile("corp", true)]),
    )
    .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
        .await;
    peer.quiet().await;
    assert_eq!(rig.side(), []);
    rig.tx.send(Cmd::Status("corp".into())).unwrap();
    let v = stage_reaches(&rig, crate::status::Stage::Reach).await;
    assert_eq!(v.close_after_ms, None);
    assert_eq!(rig.side(), [Side::Status("corp".into())]);
}

/// An answer from another Client (CLI) counts too: the Daemon reports the prompt closed as
/// answered, and the window moves on to "signing in" (Linux run 2026-12-11).
#[tokio::test]
async fn answer_by_another_client_means_signing_in() {
    let mut rig = Rig::new();
    let mut peer = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own_prompt(&mut peer, password()).await;
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    peer.event(Event::PromptClosed {
        id,
        outcome: PromptOutcome::Answered,
        by: Some(99),
    })
    .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
        .await;
    stage_reaches(&rig, crate::status::Stage::Sign).await;
}

// ---- Settings (T60) ----

fn all_off() -> Prefs {
    Prefs {
        progress_window: false,
        notify_connecting: false,
        notify_connected: false,
        notify_problems: false,
        new_version: false,
    }
}

/// V44: with every switch off, another Client's failure stays quiet, but this GUI's own Connect
/// still shows its prompt window, and its failure (no window open) still posts.
#[tokio::test]
async fn settings_never_hide_prompts_or_own_failures() {
    let mut rig = Rig::new();
    let mut peer = Peer::accept(
        &rig.listener,
        snapshot(
            vec![],
            vec![],
            vec![profile("corp", true), profile("lab", true)],
        ),
    )
    .await;
    rig.prefs(all_off()).await;
    peer.event(Event::Tunnel(tunnel(2, "lab", TunnelState::Connecting)))
        .await;
    peer.event(Event::Tunnel(tunnel(2, "lab", TunnelState::Failed)))
        .await;

    rig.tx.send(Cmd::Connect("corp".into())).unwrap();
    let r = peer.request().await;
    peer.send(DaemonMsg::Reply(Reply {
        tunnel: Some(TunnelId::new(1, 1)),
        ..Reply::ok(r.id)
    }))
    .await;
    // No progress window, no "Connecting" note.
    assert_eq!(rig.side(), []);
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
        .await;
    let id = rig
        .raise(&mut peer, prompt(1, 1, Some(7), password()))
        .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::NeedsInput)))
        .await;
    // First UI event: the prompt (the lab failure posted nothing).
    assert_eq!(rig.ev().await, Ev::Show(id.clone()));
    peer.event(Event::PromptClosed {
        id: id.clone(),
        outcome: PromptOutcome::Cancelled,
        by: None,
    })
    .await;
    assert_eq!(rig.ev().await, Ev::Close(id));
    let mut failed = tunnel(1, "corp", TunnelState::Failed);
    failed.reason = Some(FailReason::AuthNeeded);
    peer.event(Event::Tunnel(failed)).await;
    assert_eq!(
        rig.ev().await,
        Ev::Note(Note::Failed("corp".into(), Some(FailReason::AuthNeeded)))
    );
}

/// With the progress window on, the window shows the failure: the switch may hide the note.
#[tokio::test]
async fn own_failure_in_an_open_window_follows_the_switch() {
    let mut rig = Rig::new();
    let mut peer = Peer::accept(&rig.listener, snap()).await;
    rig.prefs(Prefs {
        notify_problems: false,
        ..Prefs::default()
    })
    .await;
    rig.tx.send(Cmd::Connect("corp".into())).unwrap();
    let r = peer.request().await;
    peer.send(DaemonMsg::Reply(Reply {
        tunnel: Some(TunnelId::new(1, 1)),
        ..Reply::ok(r.id)
    }))
    .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
        .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Failed)))
        .await;
    stage_reaches(&rig, crate::status::Stage::FailAuth).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), rig.ev.recv())
            .await
            .is_err(),
        "no note"
    );
}

/// Import… (T27 rules): the file's credentials answer the Tunnel's prompt without the user and
/// are saved only once it is up (V33).
#[tokio::test]
async fn imported_credentials_answer_and_are_saved_after_up() {
    let rig = Rig::new();
    let mut peer = Peer::accept(&rig.listener, snap()).await;
    let offers = vec![(
        "password".to_owned(),
        zeroize::Zeroizing::new("pw".to_owned()),
    )];
    rig.tx
        .send(Cmd::ConnectWith("corp".into(), offers))
        .unwrap();
    let r = peer.request().await;
    peer.send(DaemonMsg::Reply(Reply {
        tunnel: Some(TunnelId::new(1, 1)),
        ..Reply::ok(r.id)
    }))
    .await;
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Connecting)))
        .await;
    peer.event(Event::Prompt(prompt(1, 1, Some(7), password())))
        .await;
    assert_eq!(peer.accept_answer().await.0["password"], "pw");
    assert_eq!(rig.items_after(200).await, 0, "not before up");
    peer.event(Event::Tunnel(tunnel(1, "corp", TunnelState::Up)))
        .await;
    assert_eq!(rig.items_after(2000).await, 1);
    assert_eq!(rig.store.items()[0].2, "pw");
}

/// Delete…: the rev the user saw goes as `base_rev`; saved credentials go too; a live Tunnel
/// is refused in plain words.
#[tokio::test]
async fn delete_sends_shown_rev_and_forgets() {
    let rig = Rig::new();
    rig.store.put("corp", "password", "pw").unwrap();
    let mut peer = Peer::accept(&rig.listener, snap()).await;
    let (tx, rx) = oneshot::channel();
    rig.tx
        .send(Cmd::ProfileDelete("corp".into(), "r1".into(), tx))
        .unwrap();
    let r = peer.request().await;
    assert_eq!(
        r.command,
        Command::ProfileDelete {
            name: "corp".into(),
            base_rev: Some("r1".into())
        }
    );
    peer.send(DaemonMsg::Reply(Reply::ok(r.id))).await;
    assert_eq!(rx.await.unwrap(), Ok(()));
    for _ in 0..200 {
        if rig.store.items().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(rig.store.items().is_empty());

    let (tx, rx) = oneshot::channel();
    rig.tx
        .send(Cmd::ProfileDelete("corp".into(), "r2".into(), tx))
        .unwrap();
    let r = peer.request().await;
    peer.send(DaemonMsg::Reply(Reply::err(
        Some(r.id),
        ApiError::new(ErrorCode::ProfileBusy),
    )))
    .await;
    assert_eq!(
        rx.await.unwrap(),
        Err("It is in use. Disconnect it first.".into())
    );
}

/// The Profiles list: state words as in the menu; Connect only for a valid idle Profile.
#[tokio::test]
async fn profiles_list_rows() {
    let rig = Rig::new();
    let mut peer = Peer::accept(
        &rig.listener,
        snapshot(
            vec![tunnel(1, "corp", TunnelState::Up)],
            vec![],
            vec![
                profile("corp", true),
                profile("bad", false),
                profile("lab", true),
            ],
        ),
    )
    .await;
    peer.quiet().await;
    let (tx, rx) = oneshot::channel();
    rig.tx.send(Cmd::Profiles(tx)).unwrap();
    let rows = rx.await.unwrap().unwrap();
    let get = |n: &str| rows.iter().find(|r| r.name == n).unwrap().clone();
    assert_eq!(
        rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["bad", "corp", "lab"]
    );
    assert_eq!(
        (
            get("corp").dot,
            get("corp").state.as_str(),
            get("corp").action
        ),
        ("up", "Connected", Some("disconnect"))
    );
    assert_eq!(
        (get("bad").state.as_str(), get("bad").action),
        ("Invalid Profile", None)
    );
    assert_eq!(
        (get("lab").dot, get("lab").action),
        ("off", Some("connect"))
    );
}

/// Linux run 2026-12-11: with the Daemon gone the client's mirror is stale; Settings must say
/// "not reachable" instead of listing it.
#[tokio::test]
async fn profiles_list_is_none_while_the_daemon_is_gone() {
    let rig = Rig::new();
    let peer = Peer::accept(&rig.listener, snap()).await;
    let (tx, rx) = oneshot::channel();
    rig.tx.send(Cmd::Profiles(tx)).unwrap();
    assert!(rx.await.unwrap().is_some());
    // Daemon stopped: its socket goes away with it.
    std::fs::remove_file(rig._dir.path().join("tk.sock")).unwrap();
    drop(peer);
    for _ in 0..300 {
        if !matches!(*rig.link.lock().unwrap(), Some(Link::Up)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (tx, rx) = oneshot::channel();
    rig.tx.send(Cmd::Profiles(tx)).unwrap();
    let r = tokio::time::timeout(WAIT, rx)
        .await
        .expect("no reply")
        .unwrap();
    assert!(r.is_none(), "{r:?}");
}

// ---- B51 / V45: Connect of a live Profile ----

/// Waits until the status view of `profile` reaches `stage`.
async fn stage_of(rig: &Rig, profile: &str, stage: crate::status::Stage) -> crate::status::View {
    for _ in 0..200 {
        if let Some(v) = rig.status(profile).await
            && v.stage == stage
        {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "{profile} never reached {stage:?}: {:?}",
        rig.status(profile).await
    );
}

/// No user-facing event (prompt, notification) for a while.
async fn no_ev(rig: &mut Rig) {
    let r = tokio::time::timeout(Duration::from_millis(300), rig.ev.recv()).await;
    assert!(r.is_err(), "unexpected UI event: {r:?}");
}

/// V45: Connect (menu, Retry) of a Profile whose Tunnel is live sends no `connect`, posts no
/// "Connecting" note and opens that Tunnel's window; a `profile_busy` reply (the Tunnel came from
/// another Client while this click was on its way) does the same, with no failure shown.
#[tokio::test]
async fn connect_with_live_tunnel_opens_its_window() {
    use crate::status::Stage;
    let mut rig = Rig::new();
    let mut peer = Peer::accept(
        &rig.listener,
        snapshot(
            vec![tunnel(1, "corp", TunnelState::Up)],
            vec![],
            vec![profile("corp", true), profile("lab", true)],
        ),
    )
    .await;
    peer.quiet().await;
    rig.tx.send(Cmd::Connect("corp".into())).unwrap();
    rig.tx
        .send(Cmd::NoteAction("corp".into(), NoteAction::Retry))
        .unwrap();
    peer.quiet().await;
    let v = stage_of(&rig, "corp", Stage::Up).await;
    assert!(!v.note_error, "{v:?}");
    assert!(
        !rig.side().contains(&Side::Connecting("corp".into())),
        "{:?}",
        rig.side()
    );
    assert!(rig.side().contains(&Side::Status("corp".into())));
    no_ev(&mut rig).await;

    rig.tx.send(Cmd::Connect("lab".into())).unwrap();
    let r = peer.request().await;
    peer.event(Event::Tunnel(tunnel(2, "lab", TunnelState::Connecting)))
        .await;
    peer.send(DaemonMsg::Reply(Reply::err(
        Some(r.id),
        ApiError::new(ErrorCode::ProfileBusy),
    )))
    .await;
    let v = stage_of(&rig, "lab", Stage::Reach).await;
    assert!(!v.note_error, "{v:?}");
    peer.event(Event::Tunnel(tunnel(2, "lab", TunnelState::Up)))
        .await;
    let v = stage_of(&rig, "lab", Stage::Up).await;
    assert!(!v.note_error, "{v:?}");
    assert_eq!(rig.ev().await, Ev::Note(Note::Up("lab".into())));
    no_ev(&mut rig).await;
}

/// V45: connect refusals reach the user in plain words, never the wire code: in the window, and
/// in the notification when the window was closed first.
#[tokio::test]
async fn connect_refusal_in_plain_words() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    for code in [
        ErrorCode::FullTunnelActive,
        ErrorCode::RouteOverlap,
        ErrorCode::EngineBusy,
        ErrorCode::NoSuchProfile,
        ErrorCode::ProfileInvalid,
        ErrorCode::DaemonStopping,
    ] {
        rig.tx.send(Cmd::Connect("corp".into())).unwrap();
        let r = d.request().await;
        d.send(DaemonMsg::Reply(Reply::err(
            Some(r.id),
            ApiError::new(code),
        )))
        .await;
        let v = stage_reaches(&rig, crate::status::Stage::FailRoute).await;
        assert!(
            !v.note.contains(code.as_str()) && v.note.ends_with('.'),
            "{code:?}: {:?}",
            v.note
        );
    }

    rig.tx.send(Cmd::Connect("corp".into())).unwrap();
    let r = d.request().await;
    rig.tx.send(Cmd::StatusClosed("corp".into())).unwrap();
    d.send(DaemonMsg::Reply(Reply::err(
        Some(r.id),
        ApiError::new(ErrorCode::EngineBusy),
    )))
    .await;
    match rig.ev().await {
        Ev::Note(Note::Refused(p, why)) => {
            assert_eq!(p, "corp");
            assert!(
                !why.contains("engine_busy") && why.ends_with('.'),
                "{why:?}"
            );
        }
        e => panic!("expected a refusal note, got {e:?}"),
    }
}

// ---- updates (T61) ----

async fn attached(rig: &Rig) {
    for _ in 0..200 {
        if *rig.link.lock().unwrap() == Some(Link::Up) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never attached");
}

/// The Profiles up before an update connect when the Daemon answers, once: a later attach
/// connects nothing.
#[tokio::test]
async fn reconnect_after_update_connects_once() {
    let rig = Rig::new();
    rig.tx
        .send(Cmd::ReconnectAfter(vec!["corp".into()]))
        .unwrap();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let r = d.request().await;
    assert_eq!(
        r.command,
        Command::Connect {
            profile: "corp".into()
        }
    );
    d.send(DaemonMsg::Reply(Reply {
        tunnel: Some(TunnelId::new(1, 1)),
        ..Reply::ok(r.id)
    }))
    .await;
    d.quiet().await;
    drop(d);
    let mut d = Peer::accept(&rig.listener, snap()).await;
    d.quiet().await;
}

/// The update warning and the reconnect record name live Tunnels only (not failed, not
/// leaving), each Profile once.
#[tokio::test]
async fn live_profiles_are_the_live_tunnels() {
    let rig = Rig::new();
    let ts = vec![
        tunnel(1, "corp", TunnelState::Up),
        tunnel(2, "home", TunnelState::Failed),
        tunnel(3, "lab", TunnelState::Disconnecting),
        tunnel(4, "alpha", TunnelState::Connecting),
    ];
    let _d = Peer::accept(&rig.listener, snapshot(ts, vec![], vec![])).await;
    attached(&rig).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    rig.tx.send(Cmd::LiveProfiles(tx)).unwrap();
    assert_eq!(rx.await.unwrap(), ["alpha", "corp"]);
}

/// T65: `Cmd::LiveTunnels` distinguishes connected (`Up`, `Reauth`) from still-connecting states
/// (`Connecting`, `Configuring`, `NeedsInput`, `Reconnecting`) and excludes `Failed`/`Disconnecting`.
#[tokio::test]
async fn live_tunnels_distinguishes_connected_and_connecting() {
    let rig = Rig::new();
    let ts = vec![
        tunnel(1, "corp", TunnelState::Up),
        tunnel(2, "reauth", TunnelState::Reauth),
        tunnel(3, "conn", TunnelState::Connecting),
        tunnel(4, "conf", TunnelState::Configuring),
        tunnel(5, "office", TunnelState::NeedsInput),
        tunnel(6, "reconn", TunnelState::Reconnecting),
        tunnel(7, "home", TunnelState::Failed),
        tunnel(8, "lab", TunnelState::Disconnecting),
    ];
    let _d = Peer::accept(&rig.listener, snapshot(ts, vec![], vec![])).await;
    attached(&rig).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    rig.tx.send(Cmd::LiveTunnels(tx)).unwrap();
    let live = rx.await.unwrap();
    let expected = [
        ("conf", false),
        ("conn", false),
        ("corp", true),
        ("office", false),
        ("reauth", true),
        ("reconn", false),
    ]
    .into_iter()
    .map(|(profile, connected)| LiveTunnel {
        profile: profile.into(),
        connected,
    })
    .collect::<Vec<_>>();
    assert_eq!(live, expected);
}

// ---- T46: browser-first SAML (V46) ----

fn gp_saml(n: u64, tunnel: u64) -> PromptInfo {
    let mut p = saml(n, Some("https://vpn.example.com"));
    p.tunnel = TunnelId::new(1, tunnel);
    p.gp_stage = Some(tunnelkeeper_api::wire::GpStage::Portal);
    p
}

fn cas(user: &str, token: &str) -> Cmd {
    Cmd::Callback(Zeroizing::new(format!("cas-as=1&un={user}&token={token}")))
}

const IDP: &str = "https://idp.example/sso?SAMLRequest=x";

/// Starts the browser login of an own GP SAML prompt and lets its task "open" the IdP page.
async fn waiting_in_browser(rig: &mut Rig, d: &mut Peer) -> PromptId {
    let id = rig.own(d, gp_saml(2, 1)).await;
    assert_eq!(rig.ev().await, Ev::Start(id.clone(), true));
    rig.tx
        .send(Cmd::Browser(
            id.clone(),
            browser::Step::Open(Url::parse(IDP).unwrap()),
        ))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::OpenUrl(IDP.into()));
    assert_eq!(rig.ev().await, Ev::Browser(id.clone()));
    id
}

async fn browser_state(rig: &Rig, id: &PromptId) -> Option<browser::State> {
    let (tx, rx) = oneshot::channel();
    rig.tx.send(Cmd::BrowserView(id.clone(), tx)).unwrap();
    rx.await.unwrap().map(|v| v.state)
}

/// V46: a callback answers only the one prompt this GUI sent the browser for, while it is open;
/// any other callback goes nowhere, and a second SAML prompt gets the built-in window.
#[tokio::test]
async fn browser_callback_binding() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;

    // Nothing waits: dropped, nothing reaches the Daemon.
    rig.tx.send(cas("eve", "EVIL")).unwrap();
    d.quiet().await;

    let id = rig.own(&mut d, gp_saml(2, 1)).await;
    assert_eq!(rig.ev().await, Ev::Start(id.clone(), true));
    // Still starting: the browser was not sent anywhere yet.
    rig.tx.send(cas("eve", "EVIL")).unwrap();
    d.quiet().await;
    rig.tx
        .send(Cmd::Browser(
            id.clone(),
            browser::Step::Open(Url::parse(IDP).unwrap()),
        ))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::OpenUrl(IDP.into()));
    assert_eq!(rig.ev().await, Ev::Browser(id.clone()));
    assert_eq!(
        browser_state(&rig, &id).await,
        Some(browser::State::Waiting)
    );

    // A second SAML prompt meanwhile: built-in window, never a second browser login.
    d.event(Event::Tunnel(tunnel(2, "lab", TunnelState::Connecting)))
        .await;
    let other = rig.raise(&mut d, gp_saml(3, 2)).await;
    rig.tx.send(Cmd::OpenPrompt(other.clone())).unwrap();
    loop {
        match rig.ev().await {
            Ev::Saml(p, _) if p == other => break,
            Ev::Note(_) => {}
            e => panic!("second SAML prompt: {e:?}"),
        }
    }

    rig.tx.send(cas("ann%40corp.example", "T0K")).unwrap();
    let got = d.accept_answer().await;
    assert_eq!(got.0["cookie"], "token=T0K");
    assert_eq!(got.0["username"], "ann@corp.example");
    assert_eq!(rig.ev().await, Ev::Close(id.clone()));

    // Answered: a replayed callback goes nowhere.
    rig.tx.send(cas("ann", "T0K")).unwrap();
    d.quiet().await;
}

/// The Gateway says the browser login failed: the window says so, the prompt stays; a stale
/// step of the stopped login is ignored; Try again starts a fresh one.
#[tokio::test]
async fn browser_failed_callback_and_retry() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = waiting_in_browser(&mut rig, &mut d).await;
    let failed = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        "<saml-auth-status>-1</saml-auth-status><saml-username>ann</saml-username>",
    );
    rig.tx.send(Cmd::Callback(Zeroizing::new(failed))).unwrap();
    assert_eq!(rig.ev().await, Ev::Browser(id.clone()));
    assert_eq!(browser_state(&rig, &id).await, Some(browser::State::Failed));
    d.quiet().await;

    rig.tx
        .send(Cmd::BrowserAction(id.clone(), browser::Action::Again))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::Start(id.clone(), true));
    assert_eq!(
        browser_state(&rig, &id).await,
        Some(browser::State::Starting)
    );
}

/// Open browser again while waiting: the same page, the same login (no second task, so Forti's
/// 8020 listener is never bound twice).
#[tokio::test]
async fn browser_again_while_waiting_reopens_the_page() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = waiting_in_browser(&mut rig, &mut d).await;
    rig.tx
        .send(Cmd::BrowserAction(id.clone(), browser::Action::Again))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::OpenUrl(IDP.into()));
    assert_eq!(
        browser_state(&rig, &id).await,
        Some(browser::State::Waiting)
    );
    // The login still answers its callback.
    rig.tx.send(cas("ann", "T1")).unwrap();
    assert_eq!(d.accept_answer().await.0["cookie"], "token=T1");
}

/// "Sign in here instead" and a task that finds no browser flow both end in the built-in window;
/// Not now stops the login, and its callback is then dropped.
#[tokio::test]
async fn browser_falls_back_to_the_window() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = waiting_in_browser(&mut rig, &mut d).await;
    rig.tx
        .send(Cmd::BrowserAction(id.clone(), browser::Action::Window))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::CloseBrowser(id.clone()));
    assert!(matches!(rig.ev().await, Ev::Saml(p, _) if p == id));
    assert_eq!(browser_state(&rig, &id).await, None);
    rig.tx.send(cas("ann", "T")).unwrap();
    d.quiet().await;

    // No browser flow offered (task step Window).
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own(&mut d, gp_saml(2, 1)).await;
    assert_eq!(rig.ev().await, Ev::Start(id.clone(), true));
    rig.tx
        .send(Cmd::Browser(id.clone(), browser::Step::Window))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::CloseBrowser(id.clone()));
    assert!(matches!(rig.ev().await, Ev::Saml(p, _) if p == id));

    // Not now.
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = waiting_in_browser(&mut rig, &mut d).await;
    rig.tx
        .send(Cmd::BrowserAction(id.clone(), browser::Action::NotNow))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::CloseBrowser(id.clone()));
    rig.tx.send(cas("ann", "T")).unwrap();
    d.quiet().await;
}

/// V36: a wrong server key stops the login; neither Try again nor the built-in window are offered.
#[tokio::test]
async fn browser_key_mismatch_stays_stopped() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let id = rig.own(&mut d, gp_saml(2, 1)).await;
    assert_eq!(rig.ev().await, Ev::Start(id.clone(), true));
    rig.tx
        .send(Cmd::Browser(id.clone(), browser::Step::KeyMismatch))
        .unwrap();
    assert_eq!(rig.ev().await, Ev::Browser(id.clone()));
    for a in [browser::Action::Again, browser::Action::Window] {
        rig.tx.send(Cmd::BrowserAction(id.clone(), a)).unwrap();
    }
    assert_eq!(
        browser_state(&rig, &id).await,
        Some(browser::State::KeyMismatch)
    );
    rig.tx.send(cas("ann", "T")).unwrap();
    d.quiet().await;
    // Nothing else was shown meanwhile.
    assert!(rig.ev.try_recv().is_err());
}

/// Forti: the task's `SVPNCOOKIE` answers the prompt; a prompt closed by its deadline drops the
/// login, and a late step of it does nothing.
#[tokio::test]
async fn forti_browser_answer_and_expiry() {
    let mut rig = Rig::new();
    let mut d = Peer::accept(&rig.listener, snap()).await;
    let mut p = prompt(2, 1, Some(7), vec![field("cookie", true, true)]);
    p.kind = tunnelkeeper_api::wire::PromptKind::Saml;
    p.login_url = Some("https://gw.example.com/remote/saml/start".into());
    p.saml_server = Some("https://gw.example.com".into());
    let id = rig.own(&mut d, p.clone()).await;
    assert_eq!(rig.ev().await, Ev::Start(id.clone(), false));
    let mut a = AnswerValues::default();
    a.0.insert("cookie".into(), "SVPNCOOKIE=S1".into());
    rig.tx
        .send(Cmd::Browser(id.clone(), browser::Step::Answer(a)))
        .unwrap();
    assert_eq!(d.accept_answer().await.0["cookie"], "SVPNCOOKIE=S1");
    assert_eq!(rig.ev().await, Ev::Close(id));

    let mut p2 = p;
    p2.id = PromptId::new(1, 3);
    let id = rig.raise(&mut d, p2).await;
    rig.tx.send(Cmd::OpenPrompt(id.clone())).unwrap();
    assert_eq!(rig.ev().await, Ev::Start(id.clone(), false));
    d.event(Event::PromptClosed {
        id: id.clone(),
        outcome: PromptOutcome::Timeout,
        by: None,
    })
    .await;
    assert_eq!(rig.ev().await, Ev::Close(id.clone()));
    let mut a = AnswerValues::default();
    a.0.insert("cookie".into(), "SVPNCOOKIE=late".into());
    rig.tx
        .send(Cmd::Browser(id.clone(), browser::Step::Answer(a)))
        .unwrap();
    d.quiet().await;
}
