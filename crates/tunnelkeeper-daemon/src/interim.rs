//! Handler for `daemon run` until the Tunnel state machine (T12), prompt
//! broker (T13) and Profile store (T15, T16) land. It holds no state, so
//! each answer is the truth today: there are no Profiles, Tunnels or prompts.

use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{Command, Reply};

use crate::server::{Caller, Handler};

pub struct Interim;

impl Handler for Interim {
    async fn handle(&self, _caller: Caller, command: Command) -> Result<Reply, ApiError> {
        let code = match command {
            Command::ProfileList => {
                return Ok(Reply {
                    profiles: Some(Vec::new()),
                    ..Reply::default()
                });
            }
            Command::Connect { .. }
            | Command::ProfileGet { .. }
            | Command::ProfileDelete { .. } => ErrorCode::NoSuchProfile,
            Command::Disconnect { .. } => ErrorCode::NoSuchTunnel,
            Command::Answer { .. } => ErrorCode::NoSuchPrompt,
            Command::ProfilePut { .. } | Command::ProfileValidate { .. } => {
                let mut e = ApiError::new(ErrorCode::BadRequest);
                e.detail = Some("Profile store not built yet (T15, T16)".into());
                return Err(e);
            }
        };
        Err(ApiError::new(code))
    }
}
