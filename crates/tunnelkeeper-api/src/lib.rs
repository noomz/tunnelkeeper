//! Daemon<->Client wire types and Rust client (§C.api, I.api).
//!
//! [`wire`] holds every message, [`error`] the typed errors, [`codec`] the
//! bounded newline-delimited JSON framing both sides use, [`mirror`] the
//! Client's copy of Daemon state kept in step by `seq`, and [`client`] the
//! async Client that resyncs on a gap, a new epoch or a dropped connection.
#![forbid(unsafe_code)]

pub mod client;
pub mod codec;
pub mod error;
pub mod mirror;
pub mod reach;
pub mod wire;

pub use client::{Client, ClientError, Update};
pub use error::{ApiError, ErrorCode};
pub use mirror::{Mirror, Step};
