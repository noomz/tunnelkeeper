//! Drives the Daemon over its API (`tunnelkeeper-api` Client) the way a
//! Client would: put Profiles, connect, answer prompts, follow events.

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::time::{Instant, timeout_at};
use tunnelkeeper_api::client::{Client, Update};
use tunnelkeeper_api::wire::{
    AnswerValues, Command, Event, PromptInfo, TunnelId, TunnelInfo, TunnelState,
};

use crate::sandbox::Daemon;

pub struct Driver {
    pub client: Client,
    /// Every event seen, in order.
    pub history: Vec<Event>,
    /// Prompts answered (ids, kinds, fields), in order.
    pub answered: Vec<PromptInfo>,
}

/// Field name -> value; a prompt is answered with the fields it asks.
#[derive(Clone, Default)]
pub struct Answers(pub BTreeMap<String, String>);

impl Answers {
    pub fn new(pairs: &[(&str, &str)]) -> Self {
        Self(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }
}

impl Driver {
    pub async fn new(daemon: &Daemon) -> Self {
        Self::with_client(daemon.client().await)
    }

    /// For a harness with its own Daemon type (L2).
    pub fn with_client(client: Client) -> Self {
        Self {
            client,
            history: Vec::new(),
            answered: Vec::new(),
        }
    }

    /// Creates or replaces Profile `name` (replace passes the current rev).
    pub async fn put_profile(&mut self, name: &str, toml: &str) {
        let base_rev = self
            .client
            .request(Command::ProfileGet { name: name.into() })
            .await
            .ok()
            .and_then(|r| r.rev);
        self.client
            .request(Command::ProfilePut {
                name: name.into(),
                toml: toml.into(),
                base_rev,
            })
            .await
            .unwrap_or_else(|e| panic!("profile_put {name}: {e}"));
    }

    pub async fn connect(&mut self, profile: &str) -> TunnelId {
        let r = self
            .client
            .request(Command::Connect {
                profile: profile.into(),
            })
            .await
            .unwrap_or_else(|e| panic!("connect {profile}: {e}"));
        r.tunnel.expect("connect reply names the tunnel")
    }

    pub async fn disconnect(&mut self, id: &TunnelId) {
        self.client
            .request(Command::Disconnect { tunnel: id.clone() })
            .await
            .unwrap_or_else(|e| panic!("disconnect {}: {e}", id.0));
    }

    pub fn tunnel(&self, id: &TunnelId) -> Option<TunnelInfo> {
        self.client.mirror().tunnel(id).cloned()
    }

    /// Next event (applied to the mirror), or None at `deadline`.
    async fn next(&mut self, deadline: Instant) -> Option<Event> {
        loop {
            match timeout_at(deadline, self.client.next_update()).await {
                Err(_) => return None,
                Ok(Ok(Update::Event(e))) => {
                    self.history.push(e.clone());
                    return Some(e);
                }
                Ok(Ok(Update::Resynced)) => {}
                Ok(Err(e)) => panic!("daemon connection: {e}"),
            }
        }
    }

    async fn answer(&mut self, p: &PromptInfo, answers: &Answers) {
        let values: BTreeMap<String, String> = p
            .fields
            .iter()
            .filter_map(|f| answers.0.get(&f.name).map(|v| (f.name.clone(), v.clone())))
            .collect();
        assert_eq!(
            values.len(),
            p.fields.len(),
            "prompt {:?} asks {:?}; answers have {:?}",
            p.kind,
            p.fields.iter().map(|f| &f.name).collect::<Vec<_>>(),
            answers.0.keys().collect::<Vec<_>>()
        );
        self.answered.push(p.clone());
        self.client
            .request(Command::Answer {
                prompt: p.id.clone(),
                values: AnswerValues(values),
            })
            .await
            .unwrap_or_else(|e| panic!("answer {:?}: {e}", p.kind));
    }

    /// Follows events until `done(tunnel)` holds, answering this Tunnel's
    /// prompts from `answers`. Panics on timeout, naming the last state.
    pub async fn until(
        &mut self,
        id: &TunnelId,
        answers: &Answers,
        within: Duration,
        done: impl Fn(&TunnelInfo) -> bool,
    ) -> TunnelInfo {
        let deadline = Instant::now() + within;
        let pending: Vec<PromptInfo> = self
            .client
            .mirror()
            .prompts()
            .filter(|p| &p.tunnel == id)
            .cloned()
            .collect();
        for p in pending {
            if !self.answered.iter().any(|a| a.id == p.id) {
                self.answer(&p, answers).await;
            }
        }
        loop {
            if let Some(t) = self.tunnel(id)
                && done(&t)
            {
                return t;
            }
            match self.next(deadline).await {
                None => panic!(
                    "tunnel {} not done in {within:?}; now {:?}",
                    id.0,
                    self.tunnel(id)
                ),
                Some(Event::Prompt(p)) if &p.tunnel == id => self.answer(&p, answers).await,
                Some(_) => {}
            }
        }
    }

    /// Until the Tunnel is in `state`.
    pub async fn until_state(
        &mut self,
        id: &TunnelId,
        answers: &Answers,
        within: Duration,
        state: TunnelState,
    ) -> TunnelInfo {
        self.until(id, answers, within, |t| {
            assert!(
                t.state == state || t.state != TunnelState::Failed,
                "tunnel {} failed ({:?}) waiting for {state:?}",
                t.id.0,
                t.reason
            );
            t.state == state
        })
        .await
    }

    /// Until `tunnel_removed` for `id`.
    pub async fn until_removed(&mut self, id: &TunnelId, within: Duration) {
        let deadline = Instant::now() + within;
        if self
            .history
            .iter()
            .any(|e| matches!(e, Event::TunnelRemoved { id: i, .. } if i == id))
        {
            return;
        }
        loop {
            match self.next(deadline).await {
                None => panic!("tunnel {} not removed in {within:?}", id.0),
                Some(Event::TunnelRemoved { id: i, .. }) if &i == id => return,
                Some(_) => {}
            }
        }
    }

    /// Follows events for `d`, answering nothing.
    pub async fn settle(&mut self, d: Duration) {
        let deadline = Instant::now() + d;
        while self.next(deadline).await.is_some() {}
    }

    /// Tunnel events for `id` seen so far, in order.
    pub fn states(&self, id: &TunnelId) -> Vec<TunnelState> {
        self.history
            .iter()
            .filter_map(|e| match e {
                Event::Tunnel(t) if &t.id == id => Some(t.state),
                _ => None,
            })
            .collect()
    }
}
