//! Event hub (§C.api, V26). Owns `epoch`, `seq` and the published view of
//! Daemon state, plus one bounded outbox per attached Client.
//!
//! One lock covers all of it, so a snapshot and the subscription that
//! follows it are atomic: a Client sees its snapshot at `seq` N, then every
//! event from N + 1 on, with no gap and no repeat. A Client whose outbox is
//! full is too far behind: the hub drops its outbox and aborts its writer,
//! which closes the connection, and the Client re-attaches for a fresh snapshot.
//!
//! A prompt's `expires_in_s` is time left: the hub keeps each open prompt's
//! deadline and recomputes it for every snapshot.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::{Duration, Instant};
use tunnelkeeper_api::mirror::{Mirror, Step};
use tunnelkeeper_api::wire::{
    API_VERSION, DaemonMsg, Event, EventFrame, ProfileMeta, PromptId, Reply, Snapshot,
};

pub type Outbox = mpsc::Sender<DaemonMsg>;

pub struct Hub {
    epoch: u64,
    inner: Mutex<Inner>,
}

/// An attached Client: its outbox and the task writing it out. Dropping
/// the outbox alone is not enough when the writer is stuck on a full socket
/// buffer, so a drop also aborts the writer, which closes the socket.
struct Sub {
    outbox: Outbox,
    writer: AbortHandle,
}

struct Inner {
    view: Mirror,
    conns: BTreeMap<u64, Sub>,
    next_conn: u64,
    /// Deadline of each open prompt.
    deadlines: BTreeMap<PromptId, Instant>,
}

impl Hub {
    pub fn new(epoch: u64) -> Self {
        let empty = Snapshot {
            api: API_VERSION,
            epoch,
            seq: 0,
            conn: 0,
            uid: 0,
            tunnels: Vec::new(),
            prompts: Vec::new(),
            profiles: Vec::new(),
        };
        Self {
            epoch,
            inner: Mutex::new(Inner {
                view: Mirror::new(empty),
                conns: BTreeMap::new(),
                next_conn: 1,
                deadlines: BTreeMap::new(),
            }),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves the view as it was before
        // the panicking call; keep serving.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Gives `event` the next `seq`, folds it into the view and queues it
    /// for every attached Client. Returns its `seq`.
    pub fn publish(&self, event: Event) -> u64 {
        self.lock().publish(event)
    }

    /// Replaces Profile metadata for later snapshots, without an event:
    /// for the load before the first Client attaches.
    pub fn set_profiles(&self, profiles: Vec<ProfileMeta>) {
        self.lock().view.set_profiles(profiles);
    }

    /// Replaces Profile metadata and publishes `profiles_changed {names}`
    /// under one lock, so no snapshot sees one without the other.
    pub fn profiles_changed(&self, profiles: Vec<ProfileMeta>, names: Vec<String>) -> u64 {
        let mut inner = self.lock();
        inner.view.set_profiles(profiles);
        inner.publish(Event::ProfilesChanged { names })
    }

    /// Snapshot + subscribe, atomically. Queues the snapshot as the first
    /// message on `outbox` and returns the new `conn`. `writer` is aborted
    /// if the hub drops this Client.
    pub fn attach(&self, uid: u32, outbox: Outbox, writer: AbortHandle) -> Option<u64> {
        let mut inner = self.lock();
        let conn = inner.next_conn;
        inner.next_conn += 1;
        let view = &inner.view;
        let snapshot = Snapshot {
            api: API_VERSION,
            epoch: self.epoch,
            seq: view.seq(),
            conn,
            uid,
            tunnels: view.tunnels().cloned().collect(),
            prompts: view
                .prompts()
                .map(|p| {
                    let mut p = p.clone();
                    if let Some(deadline) = inner.deadlines.get(&p.id) {
                        let left = deadline.saturating_duration_since(Instant::now());
                        p.expires_in_s = left.as_secs_f64().ceil() as u32;
                    }
                    p
                })
                .collect(),
            profiles: view.profiles().to_vec(),
        };
        outbox.try_send(DaemonMsg::Snapshot(snapshot)).ok()?;
        inner.conns.insert(conn, Sub { outbox, writer });
        Some(conn)
    }

    /// Queues a reply. `false` = the Client is gone or was dropped.
    pub fn reply(&self, conn: u64, reply: Reply) -> bool {
        let mut inner = self.lock();
        let Some(sub) = inner.conns.get(&conn) else {
            return false;
        };
        if sub.keep(conn, sub.outbox.try_send(DaemonMsg::Reply(reply))) {
            return true;
        }
        inner.conns.remove(&conn);
        false
    }

    pub fn detach(&self, conn: u64) {
        self.lock().conns.remove(&conn);
    }

    /// Attached Clients.
    pub fn connections(&self) -> usize {
        self.lock().conns.len()
    }
}

impl Inner {
    fn publish(&mut self, event: Event) -> u64 {
        match &event {
            Event::Prompt(p) => {
                let ttl = Duration::from_secs(p.expires_in_s.into());
                self.deadlines.insert(p.id.clone(), Instant::now() + ttl);
            }
            Event::PromptClosed { id, .. } => {
                self.deadlines.remove(id);
            }
            _ => {}
        }
        let frame = EventFrame {
            seq: self.view.seq() + 1,
            event,
        };
        let step = self.view.apply(&frame);
        debug_assert_eq!(step, Step::Applied);
        let seq = frame.seq;
        let msg = DaemonMsg::Event(frame);
        self.conns
            .retain(|&conn, sub| sub.keep(conn, sub.outbox.try_send(msg.clone())));
        seq
    }
}

impl Sub {
    /// `false` = drop this Client; its writer is aborted.
    fn keep(&self, conn: u64, sent: Result<(), mpsc::error::TrySendError<DaemonMsg>>) -> bool {
        match sent {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(conn, "client too far behind; dropped");
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
        self.writer.abort();
        false
    }
}
