//! OS layer (utun/tun, routes, DNS). The only crate allowed to use `unsafe` (V10).
//!
//! The Daemon reaches the OS only through [`Platform`] (V11); tests use the
//! in-memory [`fake::FakePlatform`] behind the `fake` feature.

mod model;
mod platform;
mod secret;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod split;

#[cfg(any(test, feature = "fake"))]
pub mod fake;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{MacOs, open_utun};

#[cfg(target_os = "macos")]
pub mod macos_bundle;
#[cfg(target_os = "macos")]
pub mod macos_notify;
#[cfg(target_os = "macos")]
pub mod macos_service;

#[cfg(target_os = "macos")]
pub mod codesign;

#[cfg(unix)]
pub mod child;

#[cfg(target_os = "linux")]
pub mod linux_notify;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Linux;

pub use model::{
    Address, Applied, DnsConfig, DnsScope, InterfaceInfo, PlatformError, Route, RouteVia, Uplink,
};
pub use platform::Platform;
pub use secret::{LockError, LockedBytes};
