//! openconnect adapter (§C.engine T25): GlobalProtect and Forti SSL-VPN.
//! Per Engine session two processes: a login (`--authenticate`, as
//! nobody) that prints the session cookie, then the tunnel
//! (`--cookie-on-stdin`, `-U nobody`) that reports push data through
//! `tunnelkeeper engine-hook` on a private fd.
//!
//! [`codec`] holds what is pure: argv, login output, prompt order, GP
//! gateway choice, hook report → [`Pushed`](crate::engine::Pushed),
//! failure classification, redaction.

pub mod actor;
pub mod codec;

pub use actor::{Config, Openconnect};
