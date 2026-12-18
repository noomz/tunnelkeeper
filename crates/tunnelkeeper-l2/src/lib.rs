//! L2 harness (§C.test, T29), macOS only. The real `tunnelkeeper daemon run`
//! from a self-signed stage runs as a launchd job with a test label
//! ([`Daemon`]); Gateway fakes are processes on the host ([`Openvpn`],
//! [`Openconnect`]) at
//! an lo0 alias. There is no netns and no bind mount: the fixed paths
//! (§C.arch) and the host's routes and DNS are the real ones, so
//! ci/l2/run.sh refuses to start on a machine with an install, and tests
//! run one at a time.
//!
//! Inputs (set by ci/l2/run.sh): `TK_L2_STAGE` (dir with `MacOS/` and
//! `Helpers/`), `TK_L2_ENGINES` (the bundle's bin dir, for the fakes).
#![forbid(unsafe_code)]

pub mod daemon;
pub mod host;
pub mod ikev2;
pub mod lab;
pub mod openconnect;
pub mod openvpn;

pub use daemon::Daemon;
pub use lab::Lab;
pub use openconnect::Openconnect;
pub use openvpn::Openvpn;
