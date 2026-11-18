//! Daemon logic and one Engine-adapter module per Engine. Never depends on `tunnelkeeper-import` or `tunnelkeeper-keychain` (V14, V35).
#![forbid(unsafe_code)]

pub mod journal;
