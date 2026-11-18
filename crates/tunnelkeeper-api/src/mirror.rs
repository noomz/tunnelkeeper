//! Client's copy of Daemon state: a snapshot plus every event after it.
//!
//! Events must arrive with `seq` = last + 1. Anything else (a gap, a repeat)
//! means the copy can no longer be trusted: [`Mirror::apply`] returns
//! [`Step::Resync`] and the Client re-attaches for a fresh snapshot (V26).

use std::collections::BTreeMap;

use crate::wire::{
    Event, EventFrame, ProfileMeta, PromptId, PromptInfo, Snapshot, TunnelId, TunnelInfo,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Step {
    Applied,
    /// Copy is out of step; discard it and take a new snapshot.
    Resync,
}

#[derive(Debug, Clone)]
pub struct Mirror {
    epoch: u64,
    seq: u64,
    uid: u32,
    /// Every `conn` this Client had in this epoch, oldest first.
    conns: Vec<u64>,
    tunnels: BTreeMap<TunnelId, TunnelInfo>,
    prompts: BTreeMap<PromptId, PromptInfo>,
    profiles: Vec<ProfileMeta>,
}

impl Mirror {
    pub fn new(s: Snapshot) -> Self {
        Self {
            epoch: s.epoch,
            seq: s.seq,
            uid: s.uid,
            conns: vec![s.conn],
            tunnels: s.tunnels.into_iter().map(|t| (t.id.clone(), t)).collect(),
            prompts: s.prompts.into_iter().map(|p| (p.id.clone(), p)).collect(),
            profiles: s.profiles,
        }
    }

    /// Replaces the copy with a fresh snapshot. Earlier `conn`s are kept when
    /// the epoch is the same, so prompts this Client asked for stay its own.
    pub fn reset(&mut self, s: Snapshot) {
        let mut conns = if s.epoch == self.epoch {
            std::mem::take(&mut self.conns)
        } else {
            Vec::new()
        };
        *self = Self::new(s);
        conns.append(&mut self.conns);
        self.conns = conns;
    }

    pub fn apply(&mut self, frame: &EventFrame) -> Step {
        if self.seq.checked_add(1) != Some(frame.seq) {
            return Step::Resync;
        }
        self.seq = frame.seq;
        match &frame.event {
            Event::Tunnel(t) => {
                self.tunnels.insert(t.id.clone(), t.clone());
            }
            Event::TunnelRemoved { id, .. } => {
                self.tunnels.remove(id);
            }
            Event::Prompt(p) => {
                self.prompts.insert(p.id.clone(), p.clone());
            }
            Event::PromptClosed { id, .. } => {
                self.prompts.remove(id);
            }
            // Tunnel states arrive as their own `tunnel` events.
            Event::Engine { .. } => {}
            // Metadata is not in the event; Clients re-list and call
            // [`Mirror::set_profiles`].
            Event::ProfilesChanged { .. } => {}
        }
        Step::Applied
    }

    pub fn set_profiles(&mut self, profiles: Vec<ProfileMeta>) {
        self.profiles = profiles;
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Current connection id.
    pub fn conn(&self) -> u64 {
        self.conns.last().copied().unwrap_or_default()
    }

    pub fn conns(&self) -> &[u64] {
        &self.conns
    }

    pub fn tunnels(&self) -> impl Iterator<Item = &TunnelInfo> {
        self.tunnels.values()
    }

    pub fn tunnel(&self, id: &TunnelId) -> Option<&TunnelInfo> {
        self.tunnels.get(id)
    }

    pub fn prompts(&self) -> impl Iterator<Item = &PromptInfo> {
        self.prompts.values()
    }

    pub fn prompt(&self, id: &PromptId) -> Option<&PromptInfo> {
        self.prompts.get(id)
    }

    pub fn profiles(&self) -> &[ProfileMeta] {
        &self.profiles
    }

    /// Prompt raised by a `connect` from this Client, on any of its `conn`s.
    pub fn is_own(&self, prompt: &PromptInfo) -> bool {
        prompt.requested_by.is_some_and(|c| self.conns.contains(&c))
    }
}
