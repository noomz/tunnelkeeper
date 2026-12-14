//! V26, client half: the mirror accepts only seq = last + 1 and asks for a
//! resync on any gap or repeat; a new epoch replaces everything. The Daemon
//! half (old-epoch ids refused, atomic snapshot + subscribe) is
//! epoch_seq_rules in T11.
#![forbid(unsafe_code)]

use tunnelkeeper_api::mirror::{Mirror, Step};
use tunnelkeeper_api::wire::*;

fn snap(epoch: u64, seq: u64, conn: u64) -> Snapshot {
    Snapshot {
        api: 1,
        epoch,
        seq,
        conn,
        uid: 501,
        tunnels: vec![],
        prompts: vec![],
        profiles: vec![],
    }
}

fn tunnel_ev(seq: u64, n: u64, state: TunnelState) -> EventFrame {
    EventFrame {
        seq,
        event: Event::Tunnel(TunnelInfo {
            id: TunnelId::new(1, n),
            profile: format!("p{n}"),
            state,
            engine: Engine::Openvpn2,
            gateway: None,
            prompt: None,
            reason: None,
            attempt: None,
            retry_in_s: None,
            profile_outdated: false,
            warnings: vec![],
        }),
    }
}

fn prompt(n: u64, requested_by: Option<u64>) -> PromptInfo {
    PromptInfo {
        id: PromptId::new(1, n),
        tunnel: TunnelId::new(1, 1),
        kind: PromptKind::Password,
        fields: vec![],
        login_url: None,
        saml_server: None,
        gp_stage: None,
        expires_in_s: 120,
        requested_by,
    }
}

#[test]
fn client_seq_rising_applies() {
    let mut m = Mirror::new(snap(1, 10, 5));
    assert_eq!(
        m.apply(&tunnel_ev(11, 1, TunnelState::Connecting)),
        Step::Applied
    );
    assert_eq!(m.apply(&tunnel_ev(12, 1, TunnelState::Up)), Step::Applied);
    assert_eq!(m.seq(), 12);
    assert_eq!(
        m.tunnel(&TunnelId::new(1, 1)).map(|t| t.state),
        Some(TunnelState::Up)
    );
    let removed = EventFrame {
        seq: 13,
        event: Event::TunnelRemoved {
            id: TunnelId::new(1, 1),
            reason: "disconnected".into(),
        },
    };
    assert_eq!(m.apply(&removed), Step::Applied);
    assert!(m.tunnel(&TunnelId::new(1, 1)).is_none());
}

#[test]
fn client_seq_gap_or_repeat_resyncs() {
    let mut m = Mirror::new(snap(1, 10, 5));
    assert_eq!(
        m.apply(&tunnel_ev(12, 1, TunnelState::Up)),
        Step::Resync,
        "gap"
    );
    assert_eq!(m.seq(), 10, "gap not applied");
    assert!(m.tunnel(&TunnelId::new(1, 1)).is_none());
    assert_eq!(
        m.apply(&tunnel_ev(10, 1, TunnelState::Up)),
        Step::Resync,
        "repeat"
    );
    assert_eq!(
        m.apply(&tunnel_ev(9, 1, TunnelState::Up)),
        Step::Resync,
        "older"
    );
    let mut top = Mirror::new(snap(1, u64::MAX, 5));
    assert_eq!(
        top.apply(&tunnel_ev(0, 1, TunnelState::Up)),
        Step::Resync,
        "no wraparound"
    );
}

#[test]
fn client_epoch_resync_keeps_own_prompts() {
    let mut m = Mirror::new(snap(1, 10, 5));
    let mine = prompt(1, Some(5));
    let theirs = prompt(2, Some(6));
    // Same epoch, new conn: prompts raised from the old conn stay ours.
    m.reset(Snapshot {
        prompts: vec![mine.clone(), theirs.clone()],
        ..snap(1, 20, 7)
    });
    assert_eq!(m.conns(), [5, 7]);
    assert_eq!(m.conn(), 7);
    assert!(m.is_own(&mine));
    assert!(!m.is_own(&theirs));
    assert!(!m.is_own(&prompt(3, None)));
    // New epoch: Daemon restarted, old conns mean nothing, state replaced.
    m.reset(snap(2, 0, 5));
    assert_eq!(m.epoch(), 2);
    assert_eq!(m.conns(), [5]);
    assert_eq!(m.prompts().count(), 0);
    assert!(m.is_own(&mine), "conn 5 again in the new epoch is ours");
    assert!(!m.is_own(&prompt(4, Some(7))));
}

#[test]
fn client_prompt_lifecycle() {
    let mut m = Mirror::new(snap(1, 0, 5));
    assert_eq!(
        m.apply(&EventFrame {
            seq: 1,
            event: Event::Prompt(prompt(1, Some(5)))
        }),
        Step::Applied
    );
    assert!(m.prompt(&PromptId::new(1, 1)).is_some());
    let closed = Event::PromptClosed {
        id: PromptId::new(1, 1),
        outcome: PromptOutcome::Timeout,
        by: None,
    };
    assert_eq!(
        m.apply(&EventFrame {
            seq: 2,
            event: closed
        }),
        Step::Applied
    );
    assert!(m.prompt(&PromptId::new(1, 1)).is_none());
}
