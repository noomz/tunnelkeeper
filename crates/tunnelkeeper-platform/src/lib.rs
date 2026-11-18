//! OS layer (utun/tun, routes, DNS). The only crate allowed to use `unsafe` (V10).

#[cfg(target_os = "macos")]
pub mod macos_service;
