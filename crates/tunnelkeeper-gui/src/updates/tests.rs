use std::path::Path;

use super::*;
use crate::model::Note;

fn found(v: &str, user: bool) -> Event {
    Event::Found {
        version: v.into(),
        description: Some("<ul><li>Status window</li><li>OpenSSL &amp; more</li></ul>".into()),
        date: Some("Fri, 18 Dec 2026 10:00:00 +0000".into()),
        user_initiated: user,
        downloaded: false,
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

#[test]
fn already_downloaded_update_goes_through_the_daemon_stop() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Found {
        version: "0.2.0".into(),
        description: None,
        date: None,
        user_initiated: true,
        downloaded: true,
    });
    assert_eq!(
        t.stage(),
        &Stage::Ready {
            version: "0.2.0".into()
        }
    );
    assert_eq!(t.approve(), Approve::Proceed);
}

/// Dismiss at the ready step installs at quit (B12): Later there is Skip.
#[test]
fn later_dismisses_a_find_and_skips_a_ready_update() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(found("0.2.0", true));
    assert_eq!(t.later(), Some(Choice::Dismiss));
    assert_eq!(t.stage(), &Stage::Idle);
    assert_eq!(t.later(), None);

    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    assert_eq!(t.later(), Some(Choice::Skip));
    assert_eq!(Choice::Skip as isize, 0);
    assert_eq!(Choice::Install as isize, 1);
    assert_eq!(Choice::Dismiss as isize, 2);
}

#[test]
fn failed_stop_installs_nothing() {
    let mut t = Tracker::new(Stage::Idle);
    t.on(Event::Ready);
    t.approve();
    t.stop_failed("Could not stop the Daemon.");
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
    t.on(Event::Error("feed \u{202e}down".into()));
    t.on(Event::Dismissed);
    assert_eq!(
        t.stage(),
        &Stage::Failed {
            why: "feed down".into()
        }
    );
    t.on(found("0.2.0", true));
    t.on(Event::Dismissed);
    assert_eq!(t.stage(), &Stage::Idle);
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
    assert_eq!(warning(&[]), None);
    assert_eq!(
        warning(&["office".into()]).unwrap(),
        "1 Tunnel is connected (office). It goes down during the update and reconnects after. If it asks for a code or a sign-in, you will be asked again."
    );
    let w = warning(&["a".into(), "b".into()]).unwrap();
    assert!(
        w.starts_with("2 Tunnels are connected (a, b). They go down"),
        "{w}"
    );
    assert!(
        w.ends_with("If one asks for a code or a sign-in, you will be asked again."),
        "{w}"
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
    let none = |_: &Path| false;
    let dpkg = |p: &Path| p == Path::new("/var/lib/dpkg/info/tunnelkeeper-gui.list");
    assert_eq!(source(dpkg, &[]), Source::Apt);
    assert_eq!(
        source(none, &["tunnelkeeper-gui-bin-0.1.1-1".into()]),
        Source::Aur
    );
    assert_eq!(
        source(none, &["tunnelkeeper-bin-0.1.1-1".into()]),
        Source::Other
    );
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
