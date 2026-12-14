use std::path::Path;

use super::*;
use crate::model::Note;

fn found(v: &str, user: bool) -> Event {
    Event::Found {
        version: v.into(),
        description: Some("<ul><li>Status window</li><li>OpenSSL &amp; more</li></ul>".into()),
        date: Some("Fri, 18 Dec 2026 10:00:00 +0000".into()),
        user_initiated: user,
        got: Got::NotDownloaded,
    }
}

#[test]
fn background_find_shows_the_section_user_check_does_not() {
    let mut t = Tracker::new(Stage::Idle);
    assert_eq!(t.on(found("0.2.0", false)), Effect::Show);
    assert_eq!(
        t.stage(),
        &Stage::Available {
            version: "0.2.0".into(),
            notes: vec!["Status window".into(), "OpenSSL & more".into()],
            date: Some("Fri, 18 Dec 2026 10:00:00 +0000".into()),
        }
    );
    let mut t = Tracker::new(Stage::Idle);
    assert_eq!(t.on(Event::Checking), Effect::None);
    assert_eq!(t.on(found("0.2.0", true)), Effect::None);
}

/// B12 / V38: nothing reaches Sparkle's install before the Daemon stop, and only after a click.
#[test]
fn install_only_after_approval_and_daemon_stop_first() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(found("0.2.0", true));
    assert_eq!(t.approve(), Approve::Download);
    t.on(Event::Downloading);
    t.on(Event::Expected(100));
    t.on(Event::Received(40));
    t.on(Event::Received(60));
    assert_eq!(
        t.stage(),
        &Stage::Downloading {
            got: 100,
            total: 100
        }
    );
    t.on(Event::Extracting);
    assert_eq!(t.on(Event::Ready), Effect::Proceed);
    assert_eq!(t.stage(), &Stage::Stopping);
    assert_eq!(t.on(Event::Installing { terminated: false }), Effect::Exit);

    // Ready without a click in this run: asks, never proceeds.
    let mut t = Tracker::new(Stage::Idle);
    assert_eq!(t.on(Event::Ready), Effect::Show);
    assert!(matches!(t.stage(), Stage::Ready { .. }));
    assert_eq!(t.approve(), Approve::Proceed);
    assert_eq!(t.stage(), &Stage::Stopping);
}

fn found_got(got: Got) -> Event {
    Event::Found {
        version: "0.2.0".into(),
        description: None,
        date: None,
        user_initiated: true,
        got,
    }
}

#[test]
fn already_downloaded_update_goes_through_the_daemon_stop() {
    for got in [Got::Downloaded, Got::Installing] {
        let mut t = Tracker::new(Stage::Idle);
        t.on(found_got(got));
        assert_eq!(
            t.stage(),
            &Stage::Ready {
                version: "0.2.0".into()
            },
            "{got:?}"
        );
        assert_eq!(t.approve(), Approve::Proceed, "{got:?}");
    }
    assert_eq!(Got::of(0), Got::NotDownloaded);
    assert_eq!(Got::of(1), Got::Downloaded);
    assert_eq!(Got::of(2), Got::Installing);
}

/// SPUUserDriver.h: Skip of a found update skips the version for good; Dismiss of an armed
/// one (found while installing, or ready) installs it at quit (B12). Later never does either.
#[test]
fn later_never_skips_a_version_nor_installs_at_quit() {
    for (got, want) in [
        (Got::NotDownloaded, Choice::Dismiss),
        (Got::Downloaded, Choice::Dismiss),
        (Got::Installing, Choice::Skip),
    ] {
        let mut t = Tracker::new(Stage::Idle);
        t.on(found_got(got));
        assert_eq!(t.later(), Some(want), "{got:?}");
        assert_eq!(t.stage(), &Stage::Idle);
        assert_eq!(t.later(), None, "answered once");
    }
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    assert_eq!(t.later(), Some(Choice::Skip));
    // Nothing open while stopping: Later cannot interrupt an approved install.
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    t.approve();
    assert_eq!(t.later(), None);
    assert_eq!(Choice::Skip as isize, 0);
    assert_eq!(Choice::Install as isize, 1);
    assert_eq!(Choice::Dismiss as isize, 2);
}

#[test]
fn failed_stop_installs_nothing() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(found_got(Got::Downloaded));
    t.approve();
    assert_eq!(
        t.stop_failed("x"),
        Choice::Dismiss,
        "download kept, version not skipped"
    );
    let mut t = Tracker::new(Stage::Idle);
    t.on(found_got(Got::Installing));
    t.approve();
    assert_eq!(t.stop_failed("x"), Choice::Skip, "armed: cancelled");
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    t.approve();
    assert_eq!(t.stop_failed("Could not stop the Daemon."), Choice::Skip);
    assert_eq!(
        t.stage(),
        &Stage::Failed {
            why: "Could not stop the Daemon. The update was not installed.".into()
        }
    );
    assert_eq!(t.approve(), Approve::Nothing);
}

#[test]
fn finished_answers_stay_after_dismiss_questions_do_not() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::NotFound);
    t.on(Event::Dismissed);
    assert_eq!(t.stage(), &Stage::UpToDate);
    t.on(Event::Error {
        chain: sparkle(&[1002]),
    });
    t.on(Event::Dismissed);
    assert_eq!(
        t.stage(),
        &Stage::Failed {
            why: Problem::Check.words().into()
        }
    );
    t.on(found("0.2.0", true));
    t.on(Event::Dismissed);
    assert_eq!(t.stage(), &Stage::Idle);
}

/// B12: quitting with an armed update cancels it first; an approved install goes on.
#[test]
fn quit_cancels_an_armed_update_only() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    assert_eq!(t.quit(), Some(Choice::Skip));
    assert_eq!(t.quit(), None, "answered once");
    let mut t = Tracker::new(Stage::Idle);
    t.on(found_got(Got::Installing));
    assert_eq!(t.quit(), Some(Choice::Skip));
    for got in [Got::NotDownloaded, Got::Downloaded] {
        let mut t = Tracker::new(Stage::Idle);
        t.on(found_got(got));
        assert_eq!(t.quit(), None, "{got:?}: nothing installs at quit");
    }
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    t.approve();
    assert_eq!(t.quit(), None, "approved: the install goes on");
}

/// An install that fails after the Daemon stop brings the Daemon and the Tunnels back; a
/// failure before it, or a dismiss during the install, does not.
#[test]
fn failure_after_the_stop_restores() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(found("0.2.0", true));
    t.approve();
    assert_eq!(
        t.on(Event::Error {
            chain: sparkle(&[2001])
        }),
        Effect::None
    );
    assert_eq!(
        t.stage(),
        &Stage::Failed {
            why: Problem::Download.words().into()
        },
        "before the stop: nothing to restore, no restore words"
    );
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    t.approve();
    assert_eq!(
        t.on(Event::Error {
            chain: sparkle(&[4005])
        }),
        Effect::Restore
    );
    assert_eq!(
        t.stage(),
        &Stage::Failed {
            why: "The update could not be installed. The Daemon is starting again, and Tunnels that were up reconnect.".into()
        }
    );
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    t.approve();
    t.on(Event::Installing { terminated: false });
    assert_eq!(
        t.on(Event::Error {
            chain: vec![Cause::Other]
        }),
        Effect::Restore
    );
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    t.approve();
    t.on(Event::Installing { terminated: false });
    assert_eq!(t.on(Event::Dismissed), Effect::None);
    assert_eq!(t.stage(), &Stage::Installing);
}

fn sparkle(codes: &[isize]) -> Vec<Cause> {
    codes.iter().map(|c| Cause::Sparkle(*c)).collect()
}

/// The outer code names the phase; the cause decides (Sparkle 2.10.1 `_reportInstallerError`).
#[test]
fn the_cause_under_the_phase_decides() {
    let s = Stage::Idle;
    assert_eq!(
        Problem::of(&sparkle(&[4005, 4005, 3002]), &s),
        Problem::Signature
    );
    assert_eq!(Problem::of(&sparkle(&[4005, 3001]), &s), Problem::Signature);
    assert_eq!(
        Problem::of(
            &[Cause::Sparkle(4005), Cause::Sparkle(4005), Cause::NoWrite],
            &s
        ),
        Problem::NoPermission
    );
    assert_eq!(
        Problem::of(&sparkle(&[4012, 4005]), &s),
        Problem::NoPermission
    );
    // Installer connection lost (generic SUInstallationError, cause in another domain).
    assert_eq!(
        Problem::of(&[Cause::Sparkle(4005), Cause::Other], &s),
        Problem::Install
    );
    assert_eq!(Problem::of(&sparkle(&[3000, 4005]), &s), Problem::Unpack);
}

/// T66: Sparkle's own words never reach the page; each `SUError` of `SUErrors.h` (Sparkle
/// 2.10.1) has ours.
#[test]
fn every_sparkle_error_code_has_our_words() {
    let idle = Stage::Idle;
    let table: &[(&[isize], Problem)] = &[
        (&[2, 3001, 3002, 4009], Problem::Signature),
        (&[1, 3, 4, 5, 6, 7], Problem::Setup),
        (&[1000, 1002, 1004], Problem::Check),
        (&[1003, 1005], Problem::Location),
        (&[2000, 2001], Problem::Download),
        (&[3000], Problem::Unpack),
        (&[4001, 4008], Problem::NeedsAdmin),
        (&[4007], Problem::Cancelled),
        (&[4012], Problem::NoPermission),
        (
            &[4000, 4002, 4003, 4004, 4005, 4006, 4010, 4011],
            Problem::Install,
        ),
        (&[1001, 1006, 1007, 5000, 9999], Problem::Other),
    ];
    for (codes, want) in table {
        for c in *codes {
            assert_eq!(Problem::of(&sparkle(&[*c]), &idle), *want, "code {c}");
        }
    }
    // T64 run: a tampered edSignature showed "…improperly signed… contact the app developer".
    let mut t = Tracker::new(Stage::Idle);
    t.on(found("0.2.0", true));
    t.approve();
    t.on(Event::Downloading);
    t.on(Event::Extracting);
    // Sparkle 2.10.1 `SPUInstallerDriver`: SUInstallationError over the installer error over
    // SUValidationError.
    assert_eq!(
        t.on(Event::Error {
            chain: sparkle(&[4005, 4005, 3002])
        }),
        Effect::None
    );
    let Stage::Failed { why } = t.stage() else {
        panic!("{:?}", t.stage())
    };
    assert!(why.contains("signature check"), "{why}");
    assert!(!why.contains("developer"), "{why}");
}

/// Another domain (or a code Sparkle adds later): by the stage the error came in.
#[test]
fn foreign_errors_read_by_stage() {
    for (stage, want) in [
        (Stage::Checking, Problem::Check),
        (Stage::Downloading { got: 0, total: 0 }, Problem::Download),
        (Stage::Extracting, Problem::Unpack),
        (Stage::Stopping, Problem::Install),
        (Stage::Installing, Problem::Install),
        (Stage::Idle, Problem::Other),
        (Stage::UpToDate, Problem::Other),
    ] {
        assert_eq!(Problem::of(&[], &stage), want, "{stage:?}");
        assert_eq!(Problem::of(&[Cause::Other], &stage), want, "{stage:?}");
        assert_eq!(Problem::of(&sparkle(&[424_242]), &stage), want, "{stage:?}");
    }
}

#[test]
fn our_words_are_plain() {
    use Problem::*;
    for p in [
        Check,
        Download,
        Unpack,
        Signature,
        Install,
        NeedsAdmin,
        NoPermission,
        Cancelled,
        Location,
        Setup,
        Other,
    ] {
        let w = p.words();
        assert!(w.ends_with('.'), "{p:?}");
        assert!(w.len() < 200, "{p:?}");
        for jargon in ["Sparkle", "appcast", "EdDSA", "SU", "error"] {
            assert!(!w.contains(jargon), "{p:?}: {jargon}");
        }
    }
}

#[test]
fn sparkle_focus_request_shows_the_section() {
    let mut t = Tracker::new(Stage::Idle);
    assert_eq!(t.on(Event::InFocus), Effect::Show);
}

#[test]
fn off_stays_off() {
    let mut t = Tracker::new(Stage::Off {
        why: "no updater".into(),
    });
    assert_eq!(t.on(found("0.2.0", false)), Effect::None);
    assert_eq!(t.approve(), Approve::Nothing);
    assert!(t.off());
}

#[test]
fn warning_names_live_tunnels() {
    use crate::agent::LiveTunnel;

    let live = |profile: &str, connected| LiveTunnel {
        profile: profile.into(),
        connected,
    };

    assert_eq!(warning(&[]), None);
    assert_eq!(
        warning(&[live("office", true)]).unwrap(),
        "1 Tunnel is connected (office). It goes down during the update and reconnects after. If it asks for a code or a sign-in, you will be asked again."
    );
    assert_eq!(
        warning(&[live("a", true), live("b", true)]).unwrap(),
        "2 Tunnels are connected (a, b). They go down during the update and reconnect after. If one asks for a code or a sign-in, you will be asked again."
    );
    assert_eq!(
        warning(&[live("office", false)]).unwrap(),
        "1 Tunnel is still connecting (office). It goes down during the update and reconnects after. If it asks for a code or a sign-in, you will be asked again."
    );
    assert_eq!(
        warning(&[live("a", false), live("b", false)]).unwrap(),
        "2 Tunnels are still connecting (a, b). They go down during the update and reconnect after. If one asks for a code or a sign-in, you will be asked again."
    );
    assert_eq!(
        warning(&[live("corp", true), live("lab", true), live("office", false)]).unwrap(),
        "3 Tunnels are active (connected: corp, lab; still connecting: office). They go down during the update and reconnect after. If one asks for a code or a sign-in, you will be asked again."
    );
}

#[test]
fn notes_are_plain_text() {
    assert_eq!(
        notes_of(
            "<ul>\n <li><b>Bold</b>  item</li>\n<li class=x>&lt;script&gt;</li><li></li></ul>"
        ),
        vec!["Bold item", "<script>"]
    );
    assert_eq!(
        notes_of("- one\n* two<br>three</p>"),
        vec!["one", "two", "three"]
    );
    assert_eq!(notes_of(&"<li>x</li>".repeat(30)).len(), 20);
    assert!(notes_of("").is_empty());
}

#[test]
fn feed_must_be_https() {
    assert!(feed_ok(
        "https://noomz.github.io/tunnelkeeper/appcast.xml",
        false
    ));
    for bad in [
        "http://noomz.github.io/appcast.xml",
        "http://localhost:8000/appcast.xml",
        "https://user:pw@example.com/a.xml",
        "file:///tmp/appcast.xml",
        "appcast.xml",
        "",
    ] {
        assert!(!feed_ok(bad, false), "{bad}");
    }
    assert!(feed_ok("http://127.0.0.1:8000/appcast.xml", true));
    assert!(feed_ok("http://localhost/appcast.xml", true));
    assert!(!feed_ok("http://192.168.64.1/appcast.xml", true));
}

#[test]
fn key_is_32_bytes_base64() {
    assert!(key_ok("u2Qi0V797BF+t7DyxOiHu90S7NLbhIx8S1SlFLvaHiA="));
    assert!(!key_ok("AAAA"));
    assert!(!key_ok("not base64!"));
    assert!(!key_ok(""));
}

#[test]
fn reconnect_record_is_taken_once() {
    let d = tempfile::tempdir().unwrap();
    record(d.path(), &["office".into(), "work".into()]).unwrap();
    assert_eq!(take(d.path()), vec!["office", "work"]);
    assert!(take(d.path()).is_empty(), "second take");
    record(d.path(), &[]).unwrap();
    assert!(!d.path().join(RECONNECT).exists());
    std::fs::write(d.path().join(RECONNECT), "ok\n../etc\n\nok\nbad name\n").unwrap();
    assert_eq!(take(d.path()), vec!["ok"]);
}

#[test]
fn linux_source_and_command() {
    let deb = |p: &Path| p == Path::new("/usr/share/doc/tunnelkeeper-gui/copyright");
    let aur = |p: &Path| p == Path::new("/usr/share/licenses/tunnelkeeper-gui-bin");
    assert_eq!(source(deb), Source::Apt);
    assert_eq!(source(aur), Source::Aur);
    assert_eq!(source(|_: &Path| false), Source::Other);
    assert_eq!(
        how(Source::Apt).command,
        "sudo apt update && sudo apt upgrade"
    );
    assert!(how(Source::Other).command.is_empty());
}

#[test]
fn versions() {
    assert_eq!(tag_version("v0.2.0").as_deref(), Some("0.2.0"));
    for bad in [
        "engines-877c6b2e3d78dbef",
        "0.2.0",
        "v",
        "v1..2",
        "v1.2.3-rc1",
        "v1.2.3.4.5",
    ] {
        assert_eq!(tag_version(bad), None, "{bad}");
    }
    assert!(newer("0.2.0", "0.1.1"));
    assert!(newer("0.10.0", "0.9.9"));
    assert!(newer("1.0.1", "1.0"));
    assert!(!newer("0.1.1", "0.1.1"));
    assert!(!newer("1.0", "1.0.0"));
    assert!(!newer("0.1.0", "0.1.1"));
    assert!(!newer("x", "0.1.0"));
    assert_eq!(
        latest_of(br#"{"tag_name":"v0.3.1","draft":false}"#).as_deref(),
        Some("0.3.1")
    );
    assert_eq!(latest_of(b"{}"), None);
    assert_eq!(latest_of(b"<html>"), None);
}

#[test]
fn release_check_once_a_day_and_one_notice_per_version() {
    let d = tempfile::tempdir().unwrap();
    let mut rc = ReleaseCheck::load(d.path());
    assert!(rc.due(1_000_000));
    assert_eq!(
        rc.checked(1_000_000, Some("0.2.0".into()), "0.1.1")
            .as_deref(),
        Some("0.2.0")
    );
    assert!(!rc.due(1_000_000 + DAY - 1));
    assert!(rc.due(1_000_000 + DAY));
    assert!(rc.due(999_999), "clock set back");
    assert_eq!(
        rc.checked(1_000_000 + DAY, Some("0.2.0".into()), "0.1.1"),
        None,
        "same version again"
    );
    assert_eq!(rc.newer_than("0.1.1"), Some("0.2.0"));
    assert_eq!(rc.newer_than("0.2.0"), None);
    assert_eq!(
        rc.checked(1_000_000 + 2 * DAY, None, "0.1.1"),
        None,
        "no answer"
    );
    assert_eq!(rc.at, 1_000_000 + 2 * DAY);
    rc.save(d.path()).unwrap();
    assert_eq!(ReleaseCheck::load(d.path()), rc);
    let n = notice("0.2.0", &how(Source::Apt));
    assert_eq!(
        n,
        Note::Release(
            "0.2.0".into(),
            "Updates come with your other system updates: sudo apt update && sudo apt upgrade"
                .into()
        )
    );
}

/// V48 / B55: the real script with stub `pgrep` / `sleep` / `open`.
#[test]
fn v48_watchdog_reopens_only_after_the_installer_ends_and_no_gui_runs() {
    use std::os::unix::fs::PermissionsExt as _;
    let run = |installer_polls: u32, gui: bool| -> Option<String> {
        let d = tempfile::tempdir().unwrap();
        let stub = |name: &str, body: &str| {
            let p = d.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let dir = d.path().display().to_string();
        stub("sleep", ":");
        stub("open", &format!("printf '%s' \"$1\" > '{dir}/opened'"));
        // -f: this app's installer, running for `installer_polls` checks; -x: the GUI.
        stub(
            "pgrep",
            &format!(
                "case \"$1\" in\n -f) n=$(cat '{dir}/n' 2>/dev/null || echo 0); echo $((n + 1)) > '{dir}/n'; [ \"$n\" -lt {installer_polls} ];;\n *) {};;\nesac",
                if gui { "exit 0" } else { "exit 1" }
            ),
        );
        let args = watchdog_args(
            Path::new("/Applications/Tunnelkeeper.app"),
            "space.noomz.tunnelkeeper",
        );
        let st = std::process::Command::new("/bin/sh")
            .args(&args)
            .env("PATH", format!("{dir}:/usr/bin:/bin"))
            .status()
            .unwrap();
        assert!(st.success());
        std::fs::read_to_string(d.path().join("opened")).ok()
    };
    assert_eq!(
        run(3, false).as_deref(),
        Some("/Applications/Tunnelkeeper.app")
    );
    assert_eq!(
        run(0, false).as_deref(),
        Some("/Applications/Tunnelkeeper.app"),
        "installer already gone"
    );
    assert_eq!(run(3, true), None, "Sparkle relaunched the app");
    assert_eq!(
        run(5000, false),
        None,
        "installer still running after 30 min: never opened under it"
    );
    let a = watchdog_args(Path::new("/A b/T.app"), "space.noomz.tunnelkeeper");
    assert_eq!(a[3], "/Autoupdate space\\.noomz\\.tunnelkeeper( |$)");
    assert_eq!(a[4], "/A b/T.app");
}
