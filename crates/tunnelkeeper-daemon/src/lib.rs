//! Daemon logic and one Engine-adapter module per Engine. Never depends on `tunnelkeeper-import` or `tunnelkeeper-keychain` (V14, V35).
#![forbid(unsafe_code)]

pub mod admission;
pub mod backoff;
pub mod charon;
pub mod daemon;
pub mod engine;
pub mod engine_hook;
pub mod epoch;
pub mod group;
pub mod hub;
pub mod journal;
pub mod launcher;
pub mod openconnect;
pub mod openvpn;
pub mod profiles;
pub mod prompts;
pub mod run;
pub mod secrets;
pub mod server;
pub mod tunnel;
pub mod tunnels;
pub mod vici;
