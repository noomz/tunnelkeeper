use std::fmt;

use tunnelkeeper_api::wire::PromptField;
use zeroize::Zeroizing;

/// Prompt fields that may be saved (I.keychain). `one_time` fields never
/// are, whatever their name.
pub const FIELDS: &[&str] = &["username", "password", "psk", "passphrase", "cert", "key"];

/// Item service for a Profile.
pub fn service(profile: &str) -> String {
    format!("space.noomz.tunnelkeeper.{profile}")
}

/// A field whose value may be saved and reused.
pub fn is_reusable(f: &PromptField) -> bool {
    !f.one_time && FIELDS.contains(&f.name.as_str())
}

/// A saved value. `Debug` never shows it.
pub struct Saved {
    pub value: Zeroizing<String>,
    /// The Gateway rejected it; kept until a new value works.
    pub stale: bool,
}

impl fmt::Debug for Saved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Saved")
            .field("value", &"<redacted>")
            .field("stale", &self.stale)
            .finish()
    }
}

/// A saved item as listed: its field name and stale mark, never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub field: String,
    pub stale: bool,
}

/// Listed items in [`FIELDS`] order (unknown names after, by name).
pub fn listed(items: impl IntoIterator<Item = (String, bool)>) -> Vec<Listed> {
    let mut v: Vec<Listed> = items
        .into_iter()
        .map(|(field, stale)| Listed { field, stale })
        .collect();
    let rank = |f: &str| FIELDS.iter().position(|x| *x == f).unwrap_or(FIELDS.len());
    v.sort_by(|a, b| (rank(&a.field), &a.field).cmp(&(rank(&b.field), &b.field)));
    v.dedup_by(|a, b| a.field == b.field);
    v
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// No keychain to talk to: no session bus, locked and no UI allowed,
    /// user cancelled. Callers carry on without saved values.
    Unavailable(String),
    Other(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(d) => write!(f, "keychain unavailable: {d}"),
            Self::Other(d) => write!(f, "keychain: {d}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Items of one user's keychain, keyed by (Profile, field). Calls block
/// and may show a system dialog; async callers run them off the runtime.
pub trait Store: Send {
    fn get(&self, profile: &str, field: &str) -> Result<Option<Saved>, StoreError>;
    /// Writes a fresh item, replacing any old one (stale or not).
    fn put(&self, profile: &str, field: &str, value: &str) -> Result<(), StoreError>;
    /// Marks an item stale; absent item = no-op.
    fn mark_stale(&self, profile: &str, field: &str) -> Result<(), StoreError>;
    /// Deletes every item of a Profile; returns how many.
    fn forget(&self, profile: &str) -> Result<usize, StoreError>;
    /// Saved items of a Profile, without reading a value (I.keychain list).
    fn fields(&self, profile: &str) -> Result<Vec<Listed>, StoreError>;
}
