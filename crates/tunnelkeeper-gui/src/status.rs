//! Status window view-model (§C.gui T55): what one Tunnel's status window shows. Pure, so L0
//! tests cover every stage on every OS; the page only draws what this returns.

use serde::Serialize;
use tunnelkeeper_api::wire::{FailReason, PromptKind, TunnelInfo, TunnelState};

use crate::model::{clean, prompt_name};

/// The scene and step a Tunnel is at, as the window draws it (the page's `s-*` class).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    /// `connecting`, no prompt of this Tunnel answered yet.
    Reach,
    /// `needs_input`.
    Wait,
    /// `connecting` after this GUI saw a prompt of the Tunnel answered: the Daemon goes back to
    /// plain `connecting` while the Gateway checks the answer.
    Sign,
    /// `configuring`.
    Config,
    /// `up` or `reauth`.
    Up,
    /// Failed at reaching the Gateway or signing in.
    FailAuth,
    /// Failed at routes and DNS, or refused at admission.
    FailRoute,
    Reconnect,
}

impl Stage {
    /// Which of the three steps the stage is on.
    fn step(self) -> usize {
        match self {
            Self::Reach | Self::Reconnect => 0,
            Self::Wait | Self::Sign | Self::FailAuth => 1,
            Self::Config | Self::Up | Self::FailRoute => 2,
        }
    }
}

/// Where this GUI's view of the Tunnel stands; the agent keeps one per status window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    pub profile: String,
    /// Opened by this GUI's Connect click (closes itself once up), else from the menu.
    pub from_connect: bool,
    /// A prompt of the current Tunnel was answered.
    pub answered: bool,
    /// The last live stage seen: a failure is drawn at that step.
    pub last: Stage,
    /// The Daemon refused the `connect` itself (admission, busy, …): cleaned error text.
    pub refused: Option<String>,
    /// The Tunnel was up: only then are routes and DNS held while it reconnects.
    pub was_up: bool,
}

impl Watch {
    pub fn new(profile: &str, from_connect: bool) -> Self {
        Self {
            profile: profile.to_owned(),
            from_connect,
            answered: false,
            last: Stage::Reach,
            refused: None,
            was_up: false,
        }
    }

    /// Learns the live stage of a Tunnel event, for where a later failure is drawn.
    pub fn saw(&mut self, t: &TunnelInfo) {
        let s = stage(t, self.answered, self.last);
        if !matches!(s, Stage::FailAuth | Stage::FailRoute) {
            self.last = s;
        }
        self.was_up |= s == Stage::Up;
    }
}

pub fn stage(t: &TunnelInfo, answered: bool, last: Stage) -> Stage {
    use TunnelState as S;
    match t.state {
        S::Connecting if answered => Stage::Sign,
        S::Connecting | S::Disconnecting => Stage::Reach,
        S::NeedsInput => Stage::Wait,
        S::Configuring => Stage::Config,
        S::Up | S::Reauth => Stage::Up,
        S::Reconnecting => Stage::Reconnect,
        S::Failed => match t.reason {
            Some(FailReason::RouteOverlap | FailReason::RoutesOutsidePolicy) => Stage::FailRoute,
            Some(FailReason::AuthFailed | FailReason::AuthNeeded) => Stage::FailAuth,
            _ if last.step() == 2 => Stage::FailRoute,
            _ => Stage::FailAuth,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepState {
    Todo,
    Active,
    /// Waiting for the user.
    Wait,
    Done,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub label: &'static str,
    pub state: StepState,
    pub sub: Option<String>,
}

/// What a button asks for; the page sends the id back (`status_action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// `disconnect`: cancels a connect.
    Cancel,
    Disconnect,
    /// A new `connect` of the Profile: only ever a click (V3).
    Retry,
    /// Closes the window; the Tunnel goes on.
    Hide,
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Button {
    pub action: Action,
    pub label: &'static str,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct View {
    pub profile: String,
    pub stage: Stage,
    pub sub: String,
    /// "" · "ok" · "bad" · "warn".
    pub tone: &'static str,
    pub steps: [Step; 3],
    pub note: String,
    pub note_error: bool,
    /// Seconds shown in the footer: since this GUI saw the click, or since up; None = blank.
    pub elapsed_s: Option<u64>,
    pub buttons: Vec<Button>,
    /// Set when the window closes by itself (up after this GUI's connect).
    pub close_after_ms: Option<u64>,
}

const LABELS: [&str; 3] = ["Reach the Gateway", "Sign in", "Set up routes and DNS"];
const HINT: &str =
    "You can close this window. The menu shows progress, and a notification says when it is up.";
/// How long "Connected" stays before a window this GUI opened at Connect closes.
/// Long enough to see the mole reach the surface (its walk takes ~1.8 s).
pub const CLOSE_AFTER_MS: u64 = 3000;

fn button(action: Action, label: &'static str, primary: bool) -> Button {
    Button {
        action,
        label,
        primary,
    }
}

/// The failure sentence of the window; fixed words only (V6).
pub fn failure_text(r: Option<FailReason>) -> &'static str {
    match r {
        Some(FailReason::AuthFailed) => {
            "The Gateway refused the sign-in: wrong username or password."
        }
        Some(FailReason::AuthNeeded) => "The sign-in was not answered in time.",
        Some(FailReason::EngineCrashed) => "The VPN program stopped unexpectedly.",
        Some(FailReason::UnsupportedInput) => {
            "The Gateway asked for a sign-in step Tunnelkeeper does not support."
        }
        Some(FailReason::RouteOverlap) => {
            "Its routes overlap a Tunnel that is already up. Disconnect that one first."
        }
        Some(FailReason::RoutesOutsidePolicy) => {
            "The Gateway's routes are outside what it negotiated. Ask your VPN admin."
        }
        Some(FailReason::ReconnectExhausted) => {
            "The connection was lost and could not be restored."
        }
        None => "It stopped for an unknown reason.",
    }
}

/// `t` = the Profile's current Tunnel, None while the `connect` reply is on its way.
/// `kind` = the open prompt's kind; `elapsed_s` = since the click (connecting) or since up.
/// None = nothing left to show: the window closes.
pub fn view(
    w: &Watch,
    t: Option<&TunnelInfo>,
    kind: Option<PromptKind>,
    elapsed_s: Option<u64>,
) -> Option<View> {
    let (stage, refused) = match (t, &w.refused) {
        (_, Some(why)) => (Stage::FailRoute, Some(why.clone())),
        (Some(t), None) if t.state == TunnelState::Disconnecting => return None,
        (Some(t), None) => (stage(t, w.answered, w.last), None),
        (None, None) => (Stage::Reach, None),
    };
    let gateway = t.and_then(|t| t.gateway.as_deref()).map(clean);
    let failed = matches!(stage, Stage::FailAuth | Stage::FailRoute);
    // A refused `connect` never reached the Gateway.
    let at = match (failed, &refused) {
        (true, Some(_)) => 0,
        (true, None) => fail_step(t.and_then(|t| t.reason), w.last),
        (false, _) => stage.step(),
    };
    let steps = std::array::from_fn(|i| {
        let state = if stage == Stage::Up || i < at {
            StepState::Done
        } else if i > at {
            StepState::Todo
        } else if failed {
            StepState::Fail
        } else if stage == Stage::Wait {
            StepState::Wait
        } else {
            StepState::Active
        };
        let sub = match (stage, i) {
            (Stage::Reach, 0) => gateway.clone(),
            (Stage::Wait, 1) => Some(match kind {
                Some(k) => format!("Enter your {} in the sign-in window", prompt_name(k)),
                None => "Answer the sign-in window".into(),
            }),
            (Stage::Sign, 1) => Some("Checking your sign-in".into()),
            (Stage::Reconnect, 0) => Some(reconnect_sub(t)),
            _ => None,
        };
        Step {
            label: LABELS[i],
            state,
            sub,
        }
    });
    let running = vec![
        button(Action::Cancel, "Cancel", false),
        button(Action::Hide, "Hide", true),
    ];
    let failed_buttons = vec![
        button(Action::Close, "Close", false),
        button(Action::Retry, "Try again", true),
    ];
    let (sub, tone, note, note_error, buttons, close_after_ms) = match stage {
        Stage::Reach | Stage::Sign | Stage::Config => {
            ("Connecting…".into(), "", HINT.into(), false, running, None)
        }
        Stage::Wait => (
            "Waiting for you".into(),
            "",
            HINT.into(),
            false,
            running,
            None,
        ),
        Stage::Up if w.from_connect => (
            "Connected".into(),
            "ok",
            "This window closes by itself.".into(),
            false,
            vec![button(Action::Close, "Close", true)],
            Some(CLOSE_AFTER_MS),
        ),
        Stage::Up => (
            "Connected".into(),
            "ok",
            gateway
                .as_ref()
                .map_or_else(String::new, |g| format!("Gateway: {g}")),
            false,
            vec![
                button(Action::Disconnect, "Disconnect", false),
                button(Action::Close, "Close", true),
            ],
            None,
        ),
        Stage::FailAuth | Stage::FailRoute => (
            "Could not connect".into(),
            "bad",
            refused.unwrap_or_else(|| failure_text(t.and_then(|t| t.reason)).into()),
            true,
            failed_buttons,
            None,
        ),
        Stage::Reconnect if w.was_up => (
            "Connection lost · reconnecting".into(),
            "warn",
            "Routes and DNS stay in place while it reconnects.".into(),
            false,
            vec![
                button(Action::Disconnect, "Disconnect", false),
                button(Action::Hide, "Hide", true),
            ],
            None,
        ),
        Stage::Reconnect => (
            "Gateway not reached · trying again".into(),
            "warn",
            "Nothing is changed on this computer until the Tunnel is up.".into(),
            false,
            vec![
                button(Action::Disconnect, "Disconnect", false),
                button(Action::Hide, "Hide", true),
            ],
            None,
        ),
    };
    // A finished attempt does not keep counting.
    let elapsed_s = if failed { None } else { elapsed_s };
    Some(View {
        profile: w.profile.clone(),
        stage,
        sub,
        tone,
        steps,
        note,
        note_error,
        elapsed_s,
        buttons,
        close_after_ms,
    })
}

/// The step a failure is drawn at: named by the reason, else the step the Tunnel was on.
fn fail_step(r: Option<FailReason>, last: Stage) -> usize {
    match r {
        Some(FailReason::AuthFailed | FailReason::AuthNeeded) => 1,
        Some(FailReason::RouteOverlap | FailReason::RoutesOutsidePolicy) => 2,
        _ => last.step(),
    }
}

fn reconnect_sub(t: Option<&TunnelInfo>) -> String {
    let attempt = t.and_then(|t| t.attempt);
    let retry = t.and_then(|t| t.retry_in_s);
    match (attempt, retry) {
        (Some(a), Some(s)) => format!("Attempt {a} · next try in {s} s"),
        (Some(a), None) => format!("Attempt {a}"),
        (None, Some(s)) => format!("Next try in {s} s"),
        (None, None) => "Waiting for the network".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::fixture::tunnel;
    use TunnelState as S;

    fn states(v: &View) -> [StepState; 3] {
        v.steps.clone().map(|s| s.state)
    }

    fn at(state: S, answered: bool) -> View {
        let mut w = Watch::new("corp", true);
        w.answered = answered;
        let t = tunnel(1, "corp", state);
        w.saw(&t);
        view(&w, Some(&t), Some(PromptKind::Password), Some(3)).unwrap()
    }

    #[test]
    fn stage_per_state() {
        use StepState::*;
        let v = at(S::Connecting, false);
        assert_eq!((v.stage, states(&v)), (Stage::Reach, [Active, Todo, Todo]));
        let v = at(S::NeedsInput, false);
        assert_eq!((v.stage, states(&v)), (Stage::Wait, [Done, Wait, Todo]));
        assert_eq!(
            v.steps[1].sub.as_deref(),
            Some("Enter your password in the sign-in window")
        );
        let v = at(S::Connecting, true);
        assert_eq!((v.stage, states(&v)), (Stage::Sign, [Done, Active, Todo]));
        let v = at(S::Configuring, true);
        assert_eq!((v.stage, states(&v)), (Stage::Config, [Done, Done, Active]));
        let v = at(S::Up, true);
        assert_eq!((v.stage, states(&v)), (Stage::Up, [Done, Done, Done]));
        assert_eq!(v.close_after_ms, Some(CLOSE_AFTER_MS));
        let v = at(S::Reconnecting, true);
        assert_eq!((v.stage, v.tone), (Stage::Reconnect, "warn"));
    }

    #[test]
    fn up_from_menu_stays_open() {
        let w = Watch::new("corp", false);
        let mut t = tunnel(1, "corp", S::Up);
        t.gateway = Some("gw.example\u{202e}".into());
        let v = view(&w, Some(&t), None, Some(60)).unwrap();
        assert_eq!(v.close_after_ms, None);
        assert_eq!(v.note, "Gateway: gw.example", "Gateway text cleaned");
        assert!(v.buttons.iter().any(|b| b.action == Action::Disconnect));
    }

    /// V3: a failure offers Try again as a button; nothing retries by itself.
    #[test]
    fn failure_is_drawn_where_it_happened() {
        use StepState::*;
        let mut w = Watch::new("corp", true);
        w.answered = true;
        w.saw(&tunnel(1, "corp", S::Connecting));
        let mut t = tunnel(1, "corp", S::Failed);
        t.reason = Some(FailReason::AuthFailed);
        let v = view(&w, Some(&t), None, None).unwrap();
        assert_eq!((v.stage, states(&v)), (Stage::FailAuth, [Done, Fail, Todo]));
        assert_eq!(v.note, failure_text(Some(FailReason::AuthFailed)));
        assert!(v.note_error && v.close_after_ms.is_none());
        let retry: Vec<_> = v
            .buttons
            .iter()
            .filter(|b| b.action == Action::Retry)
            .collect();
        assert_eq!(retry.len(), 1);

        t.reason = Some(FailReason::RouteOverlap);
        let v = view(&w, Some(&t), None, None).unwrap();
        assert_eq!(
            (v.stage, states(&v)),
            (Stage::FailRoute, [Done, Done, Fail])
        );

        // An Engine crash is drawn at the step the Tunnel was on.
        t.reason = Some(FailReason::EngineCrashed);
        let mut early = Watch::new("corp", true);
        early.saw(&tunnel(1, "corp", S::Connecting));
        assert_eq!(
            states(&view(&early, Some(&t), None, None).unwrap()),
            [Fail, Todo, Todo]
        );
        w.saw(&tunnel(1, "corp", S::Configuring));
        let v = view(&w, Some(&t), None, None).unwrap();
        assert_eq!(
            (v.stage, states(&v)),
            (Stage::FailRoute, [Done, Done, Fail])
        );
    }

    #[test]
    fn refused_connect_and_pending_reply() {
        use StepState::*;
        let mut w = Watch::new("corp", true);
        let v = view(&w, None, None, Some(0)).unwrap();
        assert_eq!((v.stage, states(&v)), (Stage::Reach, [Active, Todo, Todo]));
        w.refused = Some("full_tunnel_active".into());
        let v = view(&w, None, None, None).unwrap();
        assert_eq!(states(&v), [Fail, Todo, Todo]);
        assert_eq!(v.note, "full_tunnel_active");
    }

    /// A Tunnel that never came up has applied nothing: its retry says so (Linux run 2026-12-11).
    #[test]
    fn retry_before_up_promises_nothing() {
        let mut w = Watch::new("corp", true);
        let t = tunnel(1, "corp", S::Reconnecting);
        w.saw(&t);
        let v = view(&w, Some(&t), None, Some(5)).unwrap();
        assert!(!v.note.contains("Routes"), "{}", v.note);
        w.saw(&tunnel(1, "corp", S::Up));
        w.saw(&t);
        let v = view(&w, Some(&t), None, Some(5)).unwrap();
        assert!(v.note.contains("Routes and DNS stay"), "{}", v.note);
    }

    #[test]
    fn failed_clock_stops() {
        let w = Watch::new("corp", true);
        let v = view(&w, Some(&tunnel(1, "corp", S::Failed)), None, Some(40)).unwrap();
        assert_eq!(v.elapsed_s, None);
    }

    #[test]
    fn disconnecting_closes() {
        let w = Watch::new("corp", true);
        assert_eq!(
            view(&w, Some(&tunnel(1, "corp", S::Disconnecting)), None, None),
            None
        );
    }

    /// Every stage keeps the same rows: one height on Linux, where windows only grow (B43).
    #[test]
    fn every_stage_has_three_steps_a_note_and_buttons() {
        for s in [
            S::Connecting,
            S::NeedsInput,
            S::Configuring,
            S::Up,
            S::Reconnecting,
            S::Failed,
        ] {
            let v = at(s, false);
            assert_eq!(v.steps.len(), 3);
            assert!(!v.buttons.is_empty() && !v.note.is_empty(), "{s:?}");
        }
    }
}
