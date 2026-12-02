//! L1 harness (§C.test, T28). Each test gets:
//!
//! - a client netns where the real `tunnelkeeper daemon run` runs as a
//!   transient systemd service ([`Daemon`]): `NetworkNamespacePath=`, its
//!   fixed paths bound to a private per-test dir, no system bus (DNS takes
//!   the resolv.conf path on a private `/etc/resolv.conf`), the §C.arch
//!   unit hardening, `KillMode=control-group`;
//! - a Gateway fake in a container ([`Fake`]) whose netns is joined to the
//!   client netns by a veth ([`Lab`]).
//!
//! Binaries come from a root-owned staged tree ([`stage`]) because the
//! launcher refuses Engines on a path another user could write (V12).
//! Inputs: `TK_L1_EXE` (built `tunnelkeeper`), `TK_L1_ENGINES` (dir with
//! `openvpn`, `openconnect`, `charon`), fake images built by
//! `ci/l1/run.sh`. `TK_L1_KEEP=1` keeps per-test dirs for a post-mortem.
#![forbid(unsafe_code)]

pub mod cmd;
pub mod drive;
pub mod fake;
pub mod journal;
pub mod lab;
pub mod net;
pub mod sandbox;
pub mod scan;
pub mod stage;

pub use drive::Driver;
pub use fake::Fake;
pub use lab::Lab;
pub use net::Netns;
pub use sandbox::Daemon;
