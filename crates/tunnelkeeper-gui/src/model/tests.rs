use super::fixture::*;
use super::*;
use TunnelState as S;

fn mirror(t: Vec<TunnelInfo>, p: Vec<PromptInfo>) -> Mirror {
    Mirror::new(snapshot(
        t,
        p,
        vec![profile("corp", true), profile("bad", false)],
    ))
}

fn none() -> BTreeSet<TunnelId> {
    BTreeSet::new()
}

/// The Profile row whose text starts with `start`: (text, dot, click).
fn row<'a>(rows: &'a [Row], start: &str) -> (&'a str, Dot, Option<&'a Click>) {
    rows.iter()
        .find_map(|r| match r {
            Row::Profile(t, d, c) if t.starts_with(start) => Some((t.as_str(), *d, c.as_ref())),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no {start} in {rows:?}"))
}

fn has(rows: &[Row], c: &Click) -> bool {
    rows.iter().any(|r| matches!(r, Row::Item(_, k) if k == c))
}

#[test]
fn icon_precedence() {
    let i = |t, p| icon(&Link::Up, Some(&mirror(t, p)));
    let up = || tunnel(1, "corp", S::Up);
    assert_eq!(i(vec![], vec![]), Icon::Idle);
    assert_eq!(i(vec![tunnel(1, "corp", S::Failed)], vec![]), Icon::Idle);
    assert_eq!(i(vec![up()], vec![]), Icon::Up);
    for s in [S::Connecting, S::Configuring, S::Reauth, S::Reconnecting] {
        assert_eq!(i(vec![up(), tunnel(2, "b", s)], vec![]), Icon::Connecting);
    }
    let needs = vec![
        up(),
        tunnel(2, "b", S::NeedsInput),
        tunnel(3, "c", S::Connecting),
    ];
    assert_eq!(i(needs, vec![]), Icon::NeedsInput);
    // The prompt event comes before its Tunnel's needs_input.
    let p = prompt(1, 1, None, vec![field("password", true, false)]);
    assert_eq!(i(vec![up()], vec![p]), Icon::NeedsInput);
    let m = mirror(vec![up()], vec![]);
    assert_eq!(icon(&Link::Down(None), Some(&m)), Icon::Idle);
}

/// T55: one flat row per Profile; a click connects an idle Profile and opens the status window
/// of anything else. No Profile submenus.
#[test]
fn menu_rows_per_state() {
    let rows_for = |t: Option<TunnelInfo>, answered: &BTreeSet<TunnelId>| {
        menu(
            &Link::Up,
            Some(&mirror(t.into_iter().collect(), vec![])),
            Some(true),
            &Extras::default(),
            answered,
        )
    };
    let rows = rows_for(None, &none());
    assert_eq!(rows[0], Row::Text("Tunnelkeeper".into()));
    assert_eq!(
        row(&rows, "corp"),
        ("corp", Dot::Off, Some(&Click::Connect("corp".into())))
    );
    assert_eq!(row(&rows, "bad").2, None, "invalid Profile cannot connect");
    let status = Click::Status("corp".into());
    for (s, words, d) in [
        (S::Connecting, "corp · Reaching the Gateway…", Dot::Busy),
        (S::NeedsInput, "corp · Waiting for you", Dot::Input),
        (
            S::Configuring,
            "corp · Setting up routes and DNS…",
            Dot::Busy,
        ),
        (S::Up, "corp · Connected", Dot::Up),
        (S::Reconnecting, "corp · Reconnecting…", Dot::Busy),
        (S::Failed, "corp · Unknown", Dot::Failed),
    ] {
        let rows = rows_for(Some(tunnel(1, "corp", s)), &none());
        assert_eq!(row(&rows, "corp"), (words, d, Some(&status)), "{s:?}");
    }
    let answered = BTreeSet::from([TunnelId::new(1, 1)]);
    let rows = rows_for(Some(tunnel(1, "corp", S::Connecting)), &answered);
    assert_eq!(row(&rows, "corp").0, "corp · Signing in…");
    let rows = rows_for(Some(tunnel(1, "corp", S::Disconnecting)), &none());
    assert_eq!(row(&rows, "corp").2, None);
    assert!(
        !rows
            .iter()
            .any(|r| matches!(r, Row::Sub(l, _) if l.starts_with("corp")))
    );

    let mut failed = tunnel(1, "corp", S::Failed);
    failed.reason = Some(FailReason::AuthFailed);
    let rows = rows_for(Some(failed), &none());
    assert_eq!(row(&rows, "corp").0, "corp · Wrong username or password");
    assert!(!has(&rows, &Click::DisconnectAll));
    let rows = rows_for(Some(tunnel(1, "corp", S::Up)), &none());
    assert!(has(&rows, &Click::DisconnectAll));
    assert_eq!(rows[0], Row::Text("Tunnelkeeper · 1 connected".into()));
    // A Tunnel whose Profile was deleted still has a row.
    let rows = menu(
        &Link::Up,
        Some(&mirror(vec![tunnel(1, "gone", S::Up)], vec![])),
        None,
        &Extras::default(),
        &none(),
    );
    assert_eq!(row(&rows, "gone").2, Some(&Click::Status("gone".into())));
    // Forget stays reachable until the Settings window (T60).
    assert!(rows.iter().any(|r| matches!(r, Row::Sub(l, s)
        if l == "Forget Saved Credentials" && s.contains(&Row::Item("corp".into(), Click::Forget("corp".into()))))));
}

/// T50 (§C.lic): the way to the non-affiliation note is in the menu whatever the Daemon's state,
/// just above Quit.
#[test]
fn menu_has_about_in_every_state() {
    let live = mirror(vec![], vec![]);
    let states: [(Link, Option<&Mirror>); 4] = [
        (Link::Up, Some(&live)),
        (Link::Up, None),
        (Link::Down(None), None),
        (Link::NoDaemon, None),
    ];
    for (link, m) in states {
        let rows = menu(&link, m, None, &Extras::default(), &none());
        let n = rows.len();
        assert_eq!(
            rows[n - 2..],
            [
                Row::Item("About Tunnelkeeper".into(), Click::About),
                Row::Item("Quit Tunnelkeeper".into(), Click::Quit),
            ],
            "{link:?}"
        );
    }
}

#[test]
fn menu_shows_prompts_and_warnings() {
    let mut t = tunnel(1, "corp", S::NeedsInput);
    t.warnings.push(Warning::DnsUnused);
    t.profile_outdated = true;
    let p = prompt(4, 1, Some(99), vec![]);
    let rows = menu(
        &Link::Up,
        Some(&mirror(vec![t], vec![p])),
        None,
        &Extras::default(),
        &none(),
    );
    assert_eq!(
        row(&rows, "Answer: corp"),
        (
            "Answer: corp (password)…",
            Dot::Input,
            Some(&Click::Prompt("p1.4".into()))
        )
    );
    assert_eq!(
        row(&rows, "corp ").0,
        "corp · Waiting for you · Gateway DNS not used · Profile changed since connect"
    );
}

#[test]
fn unreachable_daemon_menu() {
    let hint = Some("You are not in the group. Run:\n  sudo usermod -aG tunnelkeeper al".into());
    let rows = menu(
        &Link::Down(hint),
        Some(&mirror(vec![], vec![])),
        None,
        &Extras::default(),
        &none(),
    );
    assert_eq!(rows[0], Row::Text("Daemon not reachable".into()));
    assert_eq!(
        rows[2],
        Row::Text("sudo usermod -aG tunnelkeeper al".into())
    );
    assert!(!rows.iter().any(|r| matches!(r, Row::Sub(..))));
    assert!(has(&rows, &Click::Quit));
}

fn facts(service: Service) -> Facts {
    Facts {
        in_applications: true,
        registered_here: true,
        service,
        register_error: None,
    }
}

/// V28: health is the socket alone. A live socket shows Profiles whatever
/// `SMAppService` says; a dead one shows the guide even when macOS says Enabled.
#[test]
fn health_by_socket() {
    let m = mirror(vec![], vec![]);
    for service in [Service::Absent, Service::RequiresApproval, Service::Unknown] {
        let extras = Extras {
            setup: Some(guide(&facts(service))),
            install_cli: true,
        };
        let rows = menu(&Link::Up, Some(&m), None, &extras, &none());
        assert!(
            !rows.contains(&Row::Text("Daemon not running".into())),
            "{service:?}"
        );
        assert!(
            rows.iter().any(|r| matches!(r, Row::Profile(..))),
            "{service:?}: Profiles shown"
        );
        assert!(!has(&rows, &Click::Register) && !has(&rows, &Click::OpenLoginItems));
    }
    let extras = Extras {
        setup: Some(guide(&facts(Service::Enabled))),
        install_cli: false,
    };
    let rows = menu(&Link::NoDaemon, None, None, &extras, &none());
    assert_eq!(rows[0], Row::Text("Daemon not running".into()));
    assert!(has(&rows, &Click::Register), "Enabled + no socket → repair");
}

#[test]
fn setup_guide_steps() {
    let f = |g: &dyn Fn(&mut Facts)| {
        let mut f = facts(Service::Absent);
        g(&mut f);
        guide(&f)
    };
    assert_eq!(f(&|f| f.in_applications = false), Setup::Move);
    // Move wins over everything: register only from /Applications.
    assert_eq!(
        f(&|f| {
            f.in_applications = false;
            f.service = Service::RequiresApproval;
        }),
        Setup::Move
    );
    assert_eq!(f(&|_| {}), Setup::Register);
    assert_eq!(
        f(&|f| f.service = Service::RequiresApproval),
        Setup::Approve
    );
    assert_eq!(
        f(&|f| f.register_error = Some((1, "Operation not permitted".into()))),
        Setup::Approve
    );
    assert_eq!(
        f(&|f| f.register_error = Some((22, "bad".into()))),
        Setup::Failed("bad".into())
    );
    // Registered from another path (bundle moved): register again.
    assert_eq!(
        f(&|f| {
            f.service = Service::Enabled;
            f.registered_here = false;
        }),
        Setup::Register
    );
    assert_eq!(f(&|f| f.service = Service::Enabled), Setup::Repair);
    assert_eq!(f(&|f| f.service = Service::Unknown), Setup::Repair);
}

#[test]
fn setup_rows_per_step() {
    let rows = |s: Setup| {
        menu(
            &Link::NoDaemon,
            None,
            None,
            &Extras {
                setup: Some(s),
                install_cli: true,
            },
            &none(),
        )
    };
    assert!(has(&rows(Setup::Move), &Click::MoveToApplications));
    assert!(has(&rows(Setup::Approve), &Click::OpenLoginItems));
    assert!(has(&rows(Setup::Register), &Click::Register));
    assert!(has(&rows(Setup::Failed("x".into())), &Click::Register));
    assert!(has(&rows(Setup::Move), &Click::InstallCli));
    // Linux: no guide, no CLI item.
    let linux = menu(
        &Link::Down(None),
        None,
        Some(true),
        &Extras::default(),
        &none(),
    );
    assert!(!has(&linux, &Click::InstallCli) && !has(&linux, &Click::Register));
}

#[test]
fn click_ids_round_trip() {
    for c in [
        Click::Connect("a-b".into()),
        Click::Disconnect(TunnelId::new(3, 4)),
        Click::Status("a b".into()),
        Click::DisconnectAll,
        Click::Prompt("p1.2".into()),
        Click::Forget("x".into()),
        Click::StartAtLogin,
        Click::About,
        Click::Quit,
        Click::MoveToApplications,
        Click::Register,
        Click::OpenLoginItems,
        Click::InstallCli,
    ] {
        assert_eq!(Click::parse(&c.id()), Some(c));
    }
    assert_eq!(Click::parse("nope:x"), None);
}

#[test]
fn notifications_on_transitions() {
    let mut tr = Tracker::default();
    let mut go = |s| tr.tunnel(&tunnel(1, "corp", s));
    assert_eq!(go(S::Connecting), None);
    assert_eq!(go(S::NeedsInput), None);
    assert_eq!(go(S::Configuring), None);
    assert_eq!(go(S::Up), Some(Note::Up("corp".into())));
    assert_eq!(go(S::Up), None);
    // A re-auth is not a new "up", with or without a prompt in between.
    assert_eq!(go(S::Reauth), None);
    assert_eq!(go(S::NeedsInput), None);
    assert_eq!(go(S::Up), None);
    // One notification per outage, then "up" again.
    assert_eq!(go(S::Reconnecting), Some(Note::Reconnecting("corp".into())));
    assert_eq!(go(S::NeedsInput), None);
    assert_eq!(go(S::Reconnecting), None);
    assert_eq!(go(S::Up), Some(Note::Up("corp".into())));
    assert_eq!(go(S::Failed), Some(Note::Failed("corp".into(), None)));
    assert_eq!(go(S::Failed), None);
    assert_eq!(tr.removed(&TunnelId::new(1, 1)), None);
}

#[test]
fn dropped_only_when_not_asked() {
    let id = TunnelId::new(1, 1);
    let up = tunnel(1, "corp", S::Up);
    let mut tr = Tracker::default();
    tr.tunnel(&up);
    tr.tunnel(&tunnel(1, "corp", S::Disconnecting));
    assert_eq!(tr.removed(&id), Some(Note::Dropped("corp".into())));
    tr.tunnel(&up);
    tr.asked(&id);
    assert_eq!(tr.removed(&id), None);
    // Never up: cancelling a connect is not a drop.
    tr.tunnel(&tunnel(1, "corp", S::Connecting));
    assert_eq!(tr.removed(&id), None);
}

#[test]
fn attach_is_silent_resync_is_not() {
    let mut tr = Tracker::default();
    tr.attach(&mirror(
        vec![tunnel(1, "corp", S::Up), tunnel(2, "b", S::Failed)],
        vec![],
    ));
    let same = mirror(
        vec![tunnel(1, "corp", S::Up), tunnel(2, "b", S::Failed)],
        vec![],
    );
    assert_eq!(tr.resync(&same), vec![]);
    // Daemon restarted: the Tunnel is gone.
    assert_eq!(
        tr.resync(&mirror(vec![], vec![])),
        vec![Note::Dropped("corp".into())]
    );
}

#[test]
fn focus_for_own_and_midlife_prompts_only() {
    let own = prompt(1, 1, Some(7), vec![]);
    let cli = prompt(2, 2, Some(99), vec![]);
    let m = mirror(
        vec![
            tunnel(1, "corp", S::Connecting),
            tunnel(2, "b", S::Connecting),
        ],
        vec![own.clone(), cli.clone()],
    );
    let mut tr = Tracker::default();
    tr.attach(&m);
    assert!(tr.takes_focus(&m, &own));
    assert!(
        !tr.takes_focus(&m, &cli),
        "a CLI login is never interrupted"
    );
    tr.tunnel(&tunnel(2, "b", S::Up));
    tr.tunnel(&tunnel(2, "b", S::NeedsInput));
    assert!(tr.takes_focus(&m, &cli), "mid-life prompt");
    // No history after a GUI start.
    let mut fresh = Tracker::default();
    fresh.attach(&mirror(
        vec![tunnel(2, "b", S::NeedsInput)],
        vec![cli.clone()],
    ));
    assert!(!fresh.takes_focus(&m, &cli));
}

/// T55: one look per outcome; failures say why in the shared reason words, and only a click
/// retries (V3).
#[test]
fn notification_kinds_and_actions() {
    let failed = Note::Failed("corp".into(), Some(FailReason::AuthFailed));
    assert_eq!(failed.kind(), NoteKind::Failure);
    assert_eq!(failed.title(), "corp could not connect");
    assert_eq!(failed.subtitle(), Some("Sign-in refused"));
    assert_eq!(failed.body(), "Wrong username or password.");
    assert_eq!(
        failed.actions().iter().map(|a| a.0).collect::<Vec<_>>(),
        [NoteAction::Retry, NoteAction::Show]
    );
    let c = Note::Connecting("corp".into());
    assert_eq!(
        (c.kind(), c.title().as_str()),
        (NoteKind::Progress, "Connecting to corp…")
    );
    assert_eq!(Note::Up("corp".into()).kind(), NoteKind::Success);
    assert!(Note::Up("corp".into()).actions().is_empty());
    assert_eq!(
        Note::Refused("corp".into(), "x".into()).kind(),
        NoteKind::Plain
    );
    for a in [NoteAction::Show, NoteAction::Retry] {
        assert_eq!(NoteAction::parse(a.id()), Some(a));
    }
}

#[test]
fn gateway_text_is_cleaned() {
    assert_eq!(clean("a\u{202e}b\n\u{1b}c"), "abc");
    assert_eq!(clean(&"x".repeat(999)).len(), 300);
}
