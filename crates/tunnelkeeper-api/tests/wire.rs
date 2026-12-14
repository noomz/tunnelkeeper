//! Wire shapes match §C.api exactly, both ways; secrets never in Debug (V6).
#![forbid(unsafe_code)]

use serde_json::{Value, json};
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::*;

fn roundtrip<T>(msg: &T, expect: Value)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    assert_eq!(serde_json::to_value(msg).expect("encode"), expect);
    let back: T = serde_json::from_value(expect).expect("decode");
    assert_eq!(&back, msg);
}

fn tunnel(state: TunnelState) -> TunnelInfo {
    TunnelInfo {
        id: TunnelId::new(3, 7),
        profile: "office".into(),
        state,
        engine: Engine::Charon,
        gateway: None,
        prompt: None,
        reason: None,
        attempt: None,
        retry_in_s: None,
        profile_outdated: false,
        warnings: vec![],
    }
}

#[test]
fn wire_roundtrip_client_messages() {
    roundtrip(
        &ClientMsg::Hello(Hello {
            v: 1,
            caps: vec!["saml".into()],
        }),
        json!({"type": "hello", "v": 1, "caps": ["saml"]}),
    );
    let req = |id, command| ClientMsg::Request(Request { id, command });
    roundtrip(
        &req(
            1,
            Command::Connect {
                profile: "office".into(),
            },
        ),
        json!({"type": "connect", "id": 1, "profile": "office"}),
    );
    roundtrip(
        &req(
            2,
            Command::Disconnect {
                tunnel: TunnelId::new(3, 7),
            },
        ),
        json!({"type": "disconnect", "id": 2, "tunnel": "t3.7"}),
    );
    let values = AnswerValues([("password".to_owned(), "hunter2".to_owned())].into());
    roundtrip(
        &req(
            3,
            Command::Answer {
                prompt: PromptId::new(3, 1),
                values,
            },
        ),
        json!({"type": "answer", "id": 3, "prompt": "p3.1", "values": {"password": "hunter2"}}),
    );
    roundtrip(
        &req(4, Command::ProfileList),
        json!({"type": "profile_list", "id": 4}),
    );
    roundtrip(
        &req(
            5,
            Command::ProfileGet {
                name: "office".into(),
            },
        ),
        json!({"type": "profile_get", "id": 5, "name": "office"}),
    );
    roundtrip(
        &req(
            6,
            Command::ProfilePut {
                name: "office".into(),
                toml: "version = 1".into(),
                base_rev: Some("r1".into()),
            },
        ),
        json!({"type": "profile_put", "id": 6, "name": "office", "toml": "version = 1", "base_rev": "r1"}),
    );
    roundtrip(
        &req(
            7,
            Command::ProfileDelete {
                name: "office".into(),
                base_rev: None,
            },
        ),
        json!({"type": "profile_delete", "id": 7, "name": "office"}),
    );
    roundtrip(
        &req(8, Command::ProfileValidate { toml: "x".into() }),
        json!({"type": "profile_validate", "id": 8, "toml": "x"}),
    );
}

#[test]
fn wire_roundtrip_snapshot_and_reply() {
    let snap = Snapshot {
        api: 1,
        epoch: 3,
        seq: 41,
        conn: 9,
        uid: 501,
        tunnels: vec![tunnel(TunnelState::Up)],
        prompts: vec![],
        profiles: vec![
            ProfileMeta {
                name: "office".into(),
                valid: true,
                protocol: Some(Protocol::FortiSsl),
            },
            ProfileMeta {
                name: "broken".into(),
                valid: false,
                protocol: None,
            },
        ],
    };
    roundtrip(
        &DaemonMsg::Snapshot(snap),
        json!({"type": "snapshot", "api": 1, "epoch": 3, "seq": 41, "conn": 9, "uid": 501,
               "tunnels": [{"id": "t3.7", "profile": "office", "state": "up", "engine": "charon"}],
               "prompts": [],
               "profiles": [{"name": "office", "valid": true, "protocol": "forti_ssl"},
                            {"name": "broken", "valid": false}]}),
    );
    roundtrip(
        &DaemonMsg::Reply(Reply {
            tunnel: Some(TunnelId::new(3, 8)),
            ..Reply::ok(1)
        }),
        json!({"type": "reply", "re": 1, "ok": true, "tunnel": "t3.8"}),
    );
    roundtrip(
        &DaemonMsg::Reply(Reply {
            toml: Some("version = 1".into()),
            rev: Some("r2".into()),
            ..Reply::ok(5)
        }),
        json!({"type": "reply", "re": 5, "ok": true, "toml": "version = 1", "rev": "r2"}),
    );
    let invalid = ApiError {
        code: ErrorCode::ProfileInvalid,
        detail: None,
        errors: vec!["unknown key user".into()],
    };
    roundtrip(
        &DaemonMsg::Reply(Reply::err(Some(6), invalid)),
        json!({"type": "reply", "re": 6, "ok": false,
               "error": {"code": "profile_invalid", "errors": ["unknown key user"]}}),
    );
    // bad_frame has no id to answer: re is null, not absent.
    roundtrip(
        &DaemonMsg::Reply(Reply::err(None, ApiError::new(ErrorCode::BadFrame))),
        json!({"type": "reply", "re": null, "ok": false, "error": {"code": "bad_frame"}}),
    );
}

#[test]
fn wire_roundtrip_events() {
    let ev = |seq, event| DaemonMsg::Event(EventFrame { seq, event });
    let failed = TunnelInfo {
        state: TunnelState::Failed,
        reason: Some(FailReason::ReconnectExhausted),
        gateway: Some("vpn.example.net".into()),
        attempt: Some(4),
        retry_in_s: Some(16),
        profile_outdated: true,
        warnings: vec![Warning::DnsUnused],
        ..tunnel(TunnelState::Failed)
    };
    roundtrip(
        &ev(42, Event::Tunnel(failed)),
        json!({"type": "tunnel", "seq": 42, "id": "t3.7", "profile": "office", "state": "failed",
               "engine": "charon", "gateway": "vpn.example.net", "reason": "reconnect_exhausted",
               "attempt": 4, "retry_in_s": 16, "profile_outdated": true, "warnings": ["dns_unused"]}),
    );
    roundtrip(
        &ev(
            43,
            Event::TunnelRemoved {
                id: TunnelId::new(3, 7),
                reason: "disconnected".into(),
            },
        ),
        json!({"type": "tunnel_removed", "seq": 43, "id": "t3.7", "reason": "disconnected"}),
    );
    let prompt = PromptInfo {
        id: PromptId::new(3, 2),
        tunnel: TunnelId::new(3, 7),
        kind: PromptKind::Xauth,
        fields: vec![
            PromptField {
                name: "username".into(),
                label: Some("User".into()),
                secret: false,
                one_time: false,
                blob: false,
            },
            PromptField {
                name: "password".into(),
                label: None,
                secret: true,
                one_time: true,
                blob: false,
            },
        ],
        login_url: None,
        saml_server: None,
        gp_stage: None,
        expires_in_s: 120,
        requested_by: Some(9),
    };
    roundtrip(
        &ev(44, Event::Prompt(prompt)),
        json!({"type": "prompt", "seq": 44, "id": "p3.2", "tunnel": "t3.7", "kind": "xauth",
               "fields": [{"name": "username", "label": "User"},
                          {"name": "password", "secret": true, "one_time": true}],
               "expires_in_s": 120, "requested_by": 9}),
    );
    roundtrip(
        &ev(
            45,
            Event::PromptClosed {
                id: PromptId::new(3, 2),
                outcome: PromptOutcome::Answered,
                by: Some(9),
            },
        ),
        json!({"type": "prompt_closed", "seq": 45, "id": "p3.2", "outcome": "answered", "by": 9}),
    );
    roundtrip(
        &ev(
            46,
            Event::Engine {
                engine: Engine::Charon,
                state: EngineState::Crashed,
                tunnels: vec![TunnelId::new(3, 7)],
            },
        ),
        json!({"type": "engine", "seq": 46, "engine": "charon", "state": "crashed", "tunnels": ["t3.7"]}),
    );
    roundtrip(
        &ev(
            47,
            Event::ProfilesChanged {
                names: vec!["office".into()],
            },
        ),
        json!({"type": "profiles_changed", "seq": 47, "names": ["office"]}),
    );
}

#[test]
fn wire_error_codes_match_spec_names() {
    let names: Vec<String> = ErrorCode::ALL
        .iter()
        .map(|c| {
            serde_json::to_value(c)
                .expect("encode")
                .as_str()
                .expect("str")
                .to_owned()
        })
        .collect();
    let spec = "unsupported_version profile_busy full_tunnel_active route_overlap prompt_closed \
                no_such_tunnel profile_invalid profile_conflict bad_frame bad_request hello_required \
                stale_epoch no_such_profile no_such_prompt answer_invalid too_many_clients \
                store_failed engine_busy daemon_stopping";
    assert_eq!(names, spec.split_whitespace().collect::<Vec<_>>());
    for c in ErrorCode::ALL {
        assert_eq!(serde_json::to_value(c).expect("encode"), json!(c.as_str()));
    }
}

#[test]
fn wire_ids_carry_epoch() {
    assert_eq!(TunnelId::new(12, 3).to_string(), "t12.3");
    assert_eq!(TunnelId::new(12, 3).epoch(), Some(12));
    assert_eq!(PromptId::new(4, 1).epoch(), Some(4));
    // A prompt id is not a tunnel id, and junk has no epoch.
    for bad in ["p12.3", "t12", "t.3", "t12.", "t1x.3", "12.3", "t-1.3", ""] {
        assert_eq!(TunnelId(bad.into()).epoch(), None, "{bad:?}");
    }
}

#[test]
fn answer_debug_redacts() {
    let values = AnswerValues([("password".to_owned(), "hunter2".to_owned())].into());
    let cmd = Command::Answer {
        prompt: PromptId::new(1, 1),
        values,
    };
    let shown = format!("{cmd:?} {cmd:#?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(
        shown.contains("password") && shown.contains("<redacted>"),
        "{shown}"
    );
}

#[test]
fn hello_carries_only_version_and_caps() {
    // V27, api half: hello has no field that could ask for authority. The
    // Daemon-side check caps_grant_nothing is T11.
    let hello = serde_json::to_value(ClientMsg::Hello(Hello {
        v: 1,
        caps: vec!["saml".into()],
    }))
    .expect("encode");
    let mut keys: Vec<_> = hello.as_object().expect("object").keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["caps", "type", "v"]);
}
