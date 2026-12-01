use std::collections::{BTreeMap, HashMap, HashSet};

use tunnelkeeper_api::wire::{AnswerValues, FailReason, PromptField, PromptInfo, PromptKind};
use zeroize::Zeroizing;

use crate::{Store, StoreError, is_reusable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// Saved in the keychain.
    Store,
    /// Handed over by `profile import`, not saved yet.
    Offer,
}

/// Prompt kind + its sorted field names. The same shape asked again after
/// a reused answer means the Gateway refused that answer.
type Shape = (PromptKind, Vec<String>);

fn shape(p: &PromptInfo) -> Shape {
    let mut names: Vec<String> = p.fields.iter().map(|f| f.name.clone()).collect();
    names.sort();
    (p.kind, names)
}

/// What [`Vault::fill`] could answer for one prompt.
pub struct Fill {
    /// Values taken from the keychain or from import offers.
    pub values: AnswerValues,
    /// Fields the user still has to type, in prompt order.
    pub ask: Vec<PromptField>,
    from: Vec<(String, Source)>,
    shape: Shape,
}

impl Fill {
    /// Every field answered without the user.
    pub fn is_silent(&self) -> bool {
        self.ask.is_empty() && !self.values.0.is_empty()
    }

    /// The prompt still asks the user for a value that could be saved.
    pub fn asks_reusable(&self) -> bool {
        self.ask.iter().any(is_reusable)
    }
}

/// Saved-credential rules for one connect of one Profile (§C.secret, V33):
///
/// - A prompt is answered from saved values when they are there and not
///   stale; a field missing or stale is asked.
/// - Values the user types (reusable fields only, never `one_time`) are
///   held until the Tunnel is up, then written all at once.
/// - Rejection = `failed auth_failed`, or the same prompt shape asked
///   again after a reused answer. The reused saved values are marked stale,
///   never deleted, and that shape is not filled again in this attempt (no
///   lockout loop). Other failures neither save nor mark stale.
/// - Only answers this Client sent are recorded (`answered`), so a value
///   another Client gave is never saved.
///
/// A keychain that cannot be reached is not an error: the Vault warns
/// once and the user is asked as if nothing were saved.
pub struct Vault {
    profile: String,
    store: Option<Box<dyn Store>>,
    save: Option<bool>,
    offers: BTreeMap<String, Zeroizing<String>>,
    /// Values sent this attempt that are not saved yet, by field.
    held: BTreeMap<String, Zeroizing<String>>,
    /// Shapes answered with at least one reused value, and those fields.
    reused: HashMap<Shape, Vec<(String, Source)>>,
    /// Shapes refused this attempt: always asked in full.
    refused: HashSet<Shape>,
    warnings: Vec<String>,
}

impl Vault {
    /// `store` = None: no keychain (switched off or not available).
    pub fn new(profile: impl Into<String>, store: Option<Box<dyn Store>>) -> Self {
        Self {
            profile: profile.into(),
            store,
            save: None,
            offers: BTreeMap::new(),
            held: BTreeMap::new(),
            reused: HashMap::new(),
            refused: HashSet::new(),
            warnings: Vec::new(),
        }
    }

    pub fn has_store(&self) -> bool {
        self.store.is_some()
    }

    /// Save typed values once the Tunnel is up. Undecided = yes (`Save` is
    /// on by default).
    pub fn set_save(&mut self, on: bool) {
        self.save = Some(on);
    }

    pub fn save_decided(&self) -> bool {
        self.save.is_some()
    }

    /// A value from `profile import`: answers its field like a saved one
    /// and is saved after the Tunnel is up. Fields outside I.keychain are
    /// ignored.
    pub fn offer(&mut self, field: &str, value: Zeroizing<String>) {
        if crate::FIELDS.contains(&field) {
            self.offers.insert(field.to_owned(), value);
        }
    }

    pub fn has_offers(&self) -> bool {
        !self.offers.is_empty()
    }

    /// Warnings since the last call (keychain trouble). Never hold values.
    pub fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
    }

    /// What can be answered for `p` without the user. Call once per prompt
    /// shown.
    pub fn fill(&mut self, p: &PromptInfo) -> Fill {
        let shape = shape(p);
        if let Some(used) = self.reused.remove(&shape) {
            self.refuse(used);
            self.refused.insert(shape.clone());
        }
        let refused = self.refused.contains(&shape);
        let mut fill = Fill {
            values: AnswerValues::default(),
            ask: Vec::new(),
            from: Vec::new(),
            shape,
        };
        for f in &p.fields {
            if refused || !is_reusable(f) {
                fill.ask.push(f.clone());
                continue;
            }
            let found = match self.offers.get(&f.name) {
                Some(v) => Some((v.clone(), Source::Offer)),
                None => self.saved(&f.name).map(|v| (v, Source::Store)),
            };
            match found {
                Some((v, source)) => {
                    fill.values.0.insert(f.name.clone(), v.to_string());
                    fill.from.push((f.name.clone(), source));
                }
                None => fill.ask.push(f.clone()),
            }
        }
        fill
    }

    /// Asks every field of `p`, reusing nothing: for an answer the
    /// Daemon refused as invalid.
    pub fn ask_all(&self, p: &PromptInfo) -> Fill {
        Fill {
            values: AnswerValues::default(),
            ask: p.fields.clone(),
            from: Vec::new(),
            shape: shape(p),
        }
    }

    /// Typed or offered values wait for `up` to be saved.
    pub fn has_held(&self) -> bool {
        !self.held.is_empty()
    }

    /// The Daemon accepted this Client's answer: `fill` from [`Vault::fill`]
    /// for the same prompt, `typed` = values the user entered for
    /// `fill.ask`.
    pub fn answered(&mut self, fill: Fill, typed: &AnswerValues) {
        for f in fill.ask.iter().filter(|f| is_reusable(f)) {
            if let Some(v) = typed.0.get(&f.name) {
                self.held.insert(f.name.clone(), Zeroizing::new(v.clone()));
            }
        }
        for (name, source) in &fill.from {
            match source {
                Source::Offer => {
                    if let Some(v) = self.offers.get(name) {
                        self.held.insert(name.clone(), v.clone());
                    }
                }
                // Already saved; a held value from earlier is outdated.
                Source::Store => {
                    self.held.remove(name);
                }
            }
        }
        if fill.from.is_empty() {
            self.reused.remove(&fill.shape);
        } else {
            self.reused.insert(fill.shape, fill.from);
        }
    }

    /// The Gateway accepted: the Tunnel is up. Writes held values unless
    /// saving was turned off, then starts a new attempt (a later re-auth is
    /// judged on its own). Returns the fields written.
    pub fn up(&mut self) -> Vec<String> {
        let held = std::mem::take(&mut self.held);
        self.reset();
        if self.save == Some(false) {
            return Vec::new();
        }
        let mut written = Vec::new();
        for (field, value) in &held {
            let Some(store) = self.store.as_ref() else {
                break;
            };
            match store.put(&self.profile, field, value) {
                Ok(()) => written.push(field.clone()),
                Err(e) => {
                    self.trouble(e);
                    break;
                }
            }
        }
        written
    }

    /// The attempt ended without `up` (Tunnel failed or removed). Only
    /// `auth_failed` marks reused values stale.
    pub fn failed(&mut self, reason: Option<FailReason>) {
        if reason == Some(FailReason::AuthFailed) {
            let used: Vec<_> = self.reused.drain().flat_map(|(_, u)| u).collect();
            self.refuse(used);
        }
        self.held.clear();
        self.reset();
        self.offers.clear();
    }

    fn reset(&mut self) {
        self.reused.clear();
        self.refused.clear();
        self.offers.clear();
    }

    /// Reused values were refused: saved ones go stale, offered ones are
    /// dropped.
    fn refuse(&mut self, used: Vec<(String, Source)>) {
        for (field, source) in used {
            self.held.remove(&field);
            match source {
                Source::Offer => {
                    self.offers.remove(&field);
                }
                Source::Store => {
                    let r = match self.store.as_ref() {
                        Some(s) => s.mark_stale(&self.profile, &field),
                        None => Ok(()),
                    };
                    if let Err(e) = r {
                        self.trouble(e);
                    }
                }
            }
        }
    }

    fn saved(&mut self, field: &str) -> Option<Zeroizing<String>> {
        let r = self.store.as_ref()?.get(&self.profile, field);
        match r {
            Ok(Some(s)) if !s.stale => Some(s.value),
            Ok(_) => None,
            Err(e) => {
                self.trouble(e);
                None
            }
        }
    }

    fn trouble(&mut self, e: StoreError) {
        if matches!(e, StoreError::Unavailable(_)) {
            self.store = None;
        }
        self.warnings
            .push(format!("{e}; credentials are not saved or reused"));
    }
}
