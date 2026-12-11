//! Saved credentials for Clients (§C.secret, I.keychain): one item per
//! reusable prompt field in the user's own login keychain (macOS) or Secret
//! Service collection (Linux), service `space.noomz.tunnelkeeper.<profile>`.
//!
//! [`Store`] is the item layer; [`Vault`] holds the rules for one connect:
//! answer from saved values, write only after the Gateway accepts, mark a
//! rejected value stale instead of deleting it (V33). The Daemon never links
//! this crate (V35).
//!
//! `unsafe` is denied here except in the macOS backend module, which wraps
//! the deprecated Security framework calls the item ACL needs (V10).
#![deny(unsafe_code)]

mod choice;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos;
mod store;
mod vault;

#[cfg(any(test, feature = "fake"))]
mod mem;

pub use choice::{ENV, store};
pub use store::{FIELDS, Listed, Saved, Store, StoreError, is_reusable, listed, service};
pub use vault::{Fill, Vault};

#[cfg(target_os = "linux")]
pub use linux::SecretStore;
#[cfg(target_os = "macos")]
pub use macos::Keychain;
#[cfg(any(test, feature = "fake"))]
pub use mem::MemStore;

/// Where [`user_store`] keeps items, for messages.
#[cfg(target_os = "macos")]
pub const STORE_NAME: &str = "login keychain";
#[cfg(target_os = "linux")]
pub const STORE_NAME: &str = "Secret Service keyring";

/// The signed-in user's store: login keychain (macOS) or Secret Service
/// (Linux). Reaching it happens on first use, so this never fails.
pub fn user_store() -> Box<dyn Store> {
    #[cfg(target_os = "macos")]
    return Box::new(Keychain::new());
    #[cfg(target_os = "linux")]
    return Box::new(SecretStore::new());
}
