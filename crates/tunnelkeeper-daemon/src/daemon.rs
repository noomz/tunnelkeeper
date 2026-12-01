//! The Daemon's [`Handler`]: Profile commands go to the [`Store`], Tunnel
//! commands to a [`TunnelOps`]. `connect` reads the Profile under the store
//! lock and keeps it across the Tunnel's creation, as does a delete across its
//! live-Tunnel check, so a racing connect and delete cannot leave a Tunnel on
//! a deleted Profile. Lock order: store, then Tunnels.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tunnelkeeper_api::error::ApiError;
use tunnelkeeper_api::wire::{AnswerValues, Command, Engine, PromptId, Reply, TunnelId};
use tunnelkeeper_platform::Platform;
use tunnelkeeper_profile::{Profile, Settings};

use crate::engine::Engines;
use crate::profiles::{Changed, Store};
use crate::server::{Caller, Handler};
use crate::tunnel::ConnectSpec;
use crate::tunnels::Tunnels;

/// Quiet time after a watcher event before the rescan: editors write in
/// bursts (temp file, rename, chmod).
pub const DEBOUNCE: Duration = Duration::from_millis(200);

/// What the handler needs from the Tunnel side.
pub trait TunnelOps: Send + Sync + 'static {
    fn connect(
        &self,
        spec: ConnectSpec,
        conn: u64,
    ) -> impl Future<Output = Result<TunnelId, ApiError>> + Send;
    fn disconnect(&self, id: &TunnelId) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn answer(
        &self,
        conn: u64,
        prompt: &PromptId,
        values: AnswerValues,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn has_live(&self, profile: &str) -> impl Future<Output = bool> + Send;
    fn profile_changed(&self, profile: &str, rev: Option<&str>) -> impl Future<Output = ()> + Send;
}

impl<P: Platform, E: Engines> TunnelOps for Tunnels<P, E> {
    async fn connect(&self, spec: ConnectSpec, conn: u64) -> Result<TunnelId, ApiError> {
        Tunnels::connect(self, spec, conn).await
    }

    async fn disconnect(&self, id: &TunnelId) -> Result<(), ApiError> {
        Tunnels::disconnect(self, id).await
    }

    async fn answer(
        &self,
        conn: u64,
        prompt: &PromptId,
        values: AnswerValues,
    ) -> Result<(), ApiError> {
        Tunnels::answer(self, conn, prompt, values).await
    }

    async fn has_live(&self, profile: &str) -> bool {
        Tunnels::has_live(self, profile).await
    }

    async fn profile_changed(&self, profile: &str, rev: Option<&str>) {
        Tunnels::profile_changed(self, profile, rev).await
    }
}

pub struct Daemon<T> {
    store: Arc<Store>,
    tunnels: Arc<T>,
}

impl<T: TunnelOps> Daemon<T> {
    pub fn new(store: Arc<Store>, tunnels: Arc<T>) -> Self {
        Self { store, tunnels }
    }

    /// Reads the store dir again (root edited it); marks Tunnels of
    /// changed Profiles `profile_outdated`.
    pub async fn rescan(&self) {
        let mut store = self.store.lock().await;
        match store.rescan() {
            Ok(changed) => self.mark(&changed).await,
            Err(e) => tracing::warn!(error = %e, "profile store rescan failed"),
        }
    }

    /// Rescans after each burst of watcher events until the watcher's
    /// channel closes.
    pub async fn follow(&self, mut events: mpsc::UnboundedReceiver<()>) {
        while events.recv().await.is_some() {
            tokio::time::sleep(DEBOUNCE).await;
            while events.try_recv().is_ok() {}
            self.rescan().await;
        }
    }

    async fn mark(&self, changed: &[Changed]) {
        for c in changed {
            self.tunnels
                .profile_changed(&c.name, c.rev.as_deref())
                .await;
        }
    }
}

impl<T: TunnelOps> Handler for Daemon<T> {
    async fn handle(&self, caller: Caller, command: Command) -> Result<Reply, ApiError> {
        let reply = match command {
            Command::Connect { profile } => {
                let store = self.store.lock().await;
                let (typed, rev) = store.load(&profile)?;
                let spec = connect_spec(profile, &typed, rev);
                let id = self.tunnels.connect(spec, caller.conn).await?;
                drop(store);
                Reply {
                    tunnel: Some(id),
                    ..Reply::default()
                }
            }
            Command::Disconnect { tunnel } => {
                self.tunnels.disconnect(&tunnel).await?;
                Reply::default()
            }
            Command::Answer { prompt, values } => {
                self.tunnels.answer(caller.conn, &prompt, values).await?;
                Reply::default()
            }
            Command::ProfileList => Reply {
                profiles: Some(self.store.lock().await.list()),
                ..Reply::default()
            },
            Command::ProfileGet { name } => {
                let (toml, rev) = self.store.lock().await.get(&name)?;
                Reply {
                    toml: Some(toml),
                    rev: Some(rev),
                    ..Reply::default()
                }
            }
            Command::ProfilePut {
                name,
                toml,
                base_rev,
            } => {
                let mut store = self.store.lock().await;
                let (rev, changed) = store.put(&name, &toml, base_rev.as_deref())?;
                self.mark(&changed).await;
                Reply {
                    rev: Some(rev),
                    ..Reply::default()
                }
            }
            Command::ProfileDelete { name, base_rev } => {
                let mut store = self.store.lock().await;
                let busy = self.tunnels.has_live(&name).await;
                let changed = store.delete(&name, base_rev.as_deref(), busy)?;
                self.mark(&changed).await;
                Reply::default()
            }
            Command::ProfileValidate { toml } => Reply {
                errors: Some(Store::validate(&toml)),
                ..Reply::default()
            },
        };
        Ok(reply)
    }
}

/// The connect-time copy a Tunnel keeps (§C.profile).
pub fn connect_spec(name: String, profile: &Profile, rev: String) -> ConnectSpec {
    let engine = match profile.settings {
        Settings::Ipsec(_) => Engine::Charon,
        Settings::Openvpn(_) => Engine::Openvpn2,
        Settings::Globalprotect(_) | Settings::FortiSsl(_) => Engine::Openconnect,
    };
    ConnectSpec {
        profile: name,
        rev,
        engine,
        routes: profile.routes.clone(),
        exclude: profile.exclude.clone(),
        dns_servers: profile.dns_servers.clone(),
        dns_domains: profile.dns_domains.clone(),
        ipv6_leak: profile.ipv6_leak,
        ipsec: match &profile.settings {
            Settings::Ipsec(ipsec) => Some(ipsec.clone()),
            _ => None,
        },
        openvpn: match &profile.settings {
            Settings::Openvpn(openvpn) => Some(openvpn.clone()),
            _ => None,
        },
        globalprotect: match &profile.settings {
            Settings::Globalprotect(gp) => Some(gp.clone()),
            _ => None,
        },
        forti_ssl: match &profile.settings {
            Settings::FortiSsl(forti) => Some(forti.clone()),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T25: GP and Forti SSL Profiles reach the openconnect adapter with
    /// their own table; the other per-Engine slots stay empty.
    #[test]
    fn connect_spec_openconnect_settings() {
        let gp = tunnelkeeper_profile::validate(
            "version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\nportal = \"portal.example.com\"\nclient_cert = true\n",
        )
        .unwrap();
        let spec = connect_spec("gp".into(), &gp, "r".into());
        assert_eq!(spec.engine, Engine::Openconnect);
        assert!(spec.globalprotect.as_ref().is_some_and(|s| s.client_cert));
        assert!(spec.forti_ssl.is_none() && spec.ipsec.is_none() && spec.openvpn.is_none());

        let forti = tunnelkeeper_profile::validate(
            "version = 1\nprotocol = \"forti_ssl\"\n[forti_ssl]\ngateway = \"vpn.example.com\"\nsaml = true\n",
        )
        .unwrap();
        let spec = connect_spec("f".into(), &forti, "r".into());
        assert_eq!(spec.engine, Engine::Openconnect);
        assert!(
            spec.forti_ssl
                .as_ref()
                .is_some_and(|s| s.saml && !s.client_cert)
        );
        assert!(spec.globalprotect.is_none());
    }
}
