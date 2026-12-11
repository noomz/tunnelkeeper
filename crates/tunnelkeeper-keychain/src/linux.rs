//! Linux backend: items in the user's default Secret Service collection
//! (gnome-keyring, KWallet, KeePassXC), attributes `service` + `account`
//! (I.keychain). Secrets cross the bus in an encrypted (DH) session.
//!
//! Each call opens its own connection: a handful of calls per connect, and
//! a restarted keyring daemon costs nothing. Calls block (unlock prompts);
//! async callers run them off the runtime.
//!
//! zbus is built with its tokio backend only (the platform crate needs it),
//! which connects only where a tokio runtime is current. So the store owns
//! a one-worker runtime and enters it around each call: it works from any
//! thread, whatever the caller runs.

use std::collections::HashMap;
use std::sync::OnceLock;

use secret_service::blocking::{Item, SecretService};
use secret_service::{EncryptionType, Error};
use zeroize::Zeroizing;

use crate::{Listed, Saved, Store, StoreError, listed, service};

const STALE_ATTR: &str = "stale";

/// The user's Secret Service.
#[derive(Default)]
pub struct SecretStore {
    rt: OnceLock<tokio::runtime::Runtime>,
}

impl Drop for SecretStore {
    /// Never blocks, so the store can be dropped inside async code.
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl SecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `f` with the store's runtime current and a fresh connection.
    fn with<T>(
        &self,
        f: impl FnOnce(&SecretService<'static>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let rt = match self.rt.get() {
            Some(rt) => rt,
            None => {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("tk-secret-service")
                    .enable_all()
                    .build()
                    .map_err(|e| StoreError::Unavailable(format!("Secret Service runtime: {e}")))?;
                self.rt.get_or_init(|| rt)
            }
        };
        let _entered = rt.enter();
        let ss = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| StoreError::Unavailable(format!("Secret Service: {e}")))?;
        f(&ss)
    }
}

fn map(e: Error) -> StoreError {
    match e {
        Error::Unavailable | Error::Locked | Error::Prompt | Error::PromptDisconnected => {
            StoreError::Unavailable(format!("Secret Service: {e}"))
        }
        e => StoreError::Other(format!("Secret Service: {e}")),
    }
}

fn attrs<'a>(svc: &'a str, field: Option<&'a str>) -> HashMap<&'a str, &'a str> {
    let mut a = HashMap::from([("service", svc)]);
    if let Some(f) = field {
        a.insert("account", f);
    }
    a
}

/// Matching items, unlocked (may prompt the user).
fn find<'a>(
    ss: &'a SecretService<'a>,
    svc: &str,
    field: Option<&str>,
) -> Result<Vec<Item<'a>>, StoreError> {
    let found = ss.search_items(attrs(svc, field)).map_err(map)?;
    if !found.locked.is_empty() {
        let locked: Vec<&Item<'_>> = found.locked.iter().collect();
        ss.unlock_all(&locked).map_err(map)?;
    }
    let mut items = found.unlocked;
    items.extend(found.locked);
    Ok(items)
}

impl Store for SecretStore {
    fn get(&self, profile: &str, field: &str) -> Result<Option<Saved>, StoreError> {
        self.with(|ss| get(ss, profile, field))
    }

    fn put(&self, profile: &str, field: &str, value: &str) -> Result<(), StoreError> {
        self.with(|ss| put(ss, profile, field, value))
    }

    fn mark_stale(&self, profile: &str, field: &str) -> Result<(), StoreError> {
        self.with(|ss| mark_stale(ss, profile, field))
    }

    fn forget(&self, profile: &str) -> Result<usize, StoreError> {
        self.with(|ss| forget(ss, profile))
    }

    fn fields(&self, profile: &str) -> Result<Vec<Listed>, StoreError> {
        self.with(|ss| fields(ss, profile))
    }
}

/// Attributes only: no unlock, no secret read (a locked item's attributes
/// are public in the Secret Service API).
fn fields(ss: &SecretService<'_>, profile: &str) -> Result<Vec<Listed>, StoreError> {
    let svc = service(profile);
    let found = ss.search_items(attrs(&svc, None)).map_err(map)?;
    let mut out = Vec::new();
    for item in found.unlocked.iter().chain(found.locked.iter()) {
        let a = item.get_attributes().map_err(map)?;
        if let Some(f) = a.get("account") {
            out.push((f.clone(), a.get(STALE_ATTR).is_some_and(|v| v == "1")));
        }
    }
    Ok(listed(out))
}

fn get(ss: &SecretService<'_>, profile: &str, field: &str) -> Result<Option<Saved>, StoreError> {
    let svc = service(profile);
    let Some(item) = find(ss, &svc, Some(field))?.into_iter().next() else {
        return Ok(None);
    };
    let raw = Zeroizing::new(item.get_secret().map_err(map)?);
    let value = std::str::from_utf8(&raw)
        .map_err(|_| StoreError::Other("Secret Service: value not UTF-8".into()))?;
    let stale = item
        .get_attributes()
        .map_err(map)?
        .get(STALE_ATTR)
        .is_some_and(|v| v == "1");
    Ok(Some(Saved {
        value: Zeroizing::new(value.to_owned()),
        stale,
    }))
}

fn put(ss: &SecretService<'_>, profile: &str, field: &str, value: &str) -> Result<(), StoreError> {
    let svc = service(profile);
    // Delete + create: no stale attribute survives.
    for item in find(ss, &svc, Some(field))? {
        item.delete().map_err(map)?;
    }
    let collection = ss.get_default_collection().map_err(|e| match e {
        Error::NoResult => StoreError::Unavailable("Secret Service: no default collection".into()),
        e => map(e),
    })?;
    collection.ensure_unlocked().map_err(map)?;
    let label = format!("tunnelkeeper: {profile} ({field})");
    collection
        .create_item(
            &label,
            attrs(&svc, Some(field)),
            value.as_bytes(),
            true,
            "text/plain",
        )
        .map_err(map)?;
    Ok(())
}

fn mark_stale(ss: &SecretService<'_>, profile: &str, field: &str) -> Result<(), StoreError> {
    let svc = service(profile);
    for item in find(ss, &svc, Some(field))? {
        let mut a = attrs(&svc, Some(field));
        a.insert(STALE_ATTR, "1");
        item.set_attributes(a).map_err(map)?;
    }
    Ok(())
}

fn forget(ss: &SecretService<'_>, profile: &str) -> Result<usize, StoreError> {
    let svc = service(profile);
    let items = find(ss, &svc, None)?;
    for item in &items {
        item.delete().map_err(map)?;
    }
    Ok(items.len())
}
