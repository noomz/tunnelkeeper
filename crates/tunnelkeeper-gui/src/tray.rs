//! The Tauri side of the view-model: tray icon and menu, notifications, prompt windows.

use std::sync::Mutex;

use std::collections::BTreeSet;
use tauri::image::Image;
use tauri::menu::{
    CheckMenuItem, IconMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu,
};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Manager, Wry, include_image};
use tokio::sync::mpsc;
use tunnelkeeper_api::Mirror;
use tunnelkeeper_api::wire::{PromptId, TunnelId};

use crate::agent::{Cmd, Ui};
#[cfg(target_os = "macos")]
use crate::lifecycle;
use crate::model::{self, Click, Dot, Icon, Link, Note, NoteAction, NoteKind, Row};
use crate::{autostart, windows};

const TRAY: &str = "main";

/// macOS draws template images (alpha only) for the menu bar's own colours; elsewhere coloured ones.
fn image(icon: Icon) -> Image<'static> {
    if cfg!(target_os = "macos") {
        match icon {
            Icon::Idle => include_image!("icons/tray/idle_template.png"),
            Icon::Connecting => include_image!("icons/tray/connecting_template.png"),
            Icon::Up => include_image!("icons/tray/up_template.png"),
            Icon::NeedsInput => include_image!("icons/tray/needs_input_template.png"),
        }
    } else {
        match icon {
            Icon::Idle => include_image!("icons/tray/idle.png"),
            Icon::Connecting => include_image!("icons/tray/connecting.png"),
            Icon::Up => include_image!("icons/tray/up.png"),
            Icon::NeedsInput => include_image!("icons/tray/needs_input.png"),
        }
    }
}

/// Menu row state dots (T55): coloured on both OS, 36 px for the 18 pt menu image height.
fn dot_image(d: Dot) -> Image<'static> {
    match d {
        Dot::Off => include_image!("icons/menu/off.png"),
        Dot::Busy => include_image!("icons/menu/busy.png"),
        Dot::Up => include_image!("icons/menu/up.png"),
        Dot::Failed => include_image!("icons/menu/failed.png"),
        Dot::Input => include_image!("icons/menu/input.png"),
    }
}

/// What the menu was last built from.
type Last = (Link, Option<Mirror>, BTreeSet<TunnelId>);

#[derive(Default)]
pub struct State {
    shown: Mutex<Option<(Icon, Vec<Row>)>>,
    login: Mutex<Option<bool>>,
    /// What the menu was last built from, to rebuild it when only the login row changes.
    last: Mutex<Option<Last>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn build(app: &AppHandle, tx: mpsc::UnboundedSender<Cmd>) -> tauri::Result<()> {
    app.manage(State::default());
    // Before the task starts: its first attach may already notify.
    #[cfg(target_os = "linux")]
    app.manage(tunnelkeeper_platform::linux_notify::Notifier::default());
    listen_to_notifications(app, tx.clone());
    refresh_login(app);
    TrayIconBuilder::with_id(TRAY)
        .icon(image(Icon::Idle))
        .icon_as_template(cfg!(target_os = "macos"))
        .tooltip("Tunnelkeeper")
        .menu(&Menu::new(app)?)
        .on_menu_event(move |app, event| {
            if let Some(c) = Click::parse(event.id.as_ref()) {
                click(app, &tx, c);
            }
        })
        .build(app)?;
    Ok(())
}

fn click(app: &AppHandle, tx: &mpsc::UnboundedSender<Cmd>, c: Click) {
    let send = |cmd| {
        // The task lives as long as the app.
        let _ = tx.send(cmd);
    };
    match c {
        Click::Connect(p) => send(Cmd::Connect(p)),
        Click::Disconnect(t) => send(Cmd::Disconnect(t)),
        Click::Status(p) => send(Cmd::Status(p)),
        Click::DisconnectAll => send(Cmd::DisconnectAll),
        Click::Prompt(p) => send(Cmd::OpenPrompt(PromptId(p))),
        Click::Forget(p) => windows::open_forget(app, &p),
        Click::StartAtLogin => toggle_login(app),
        Click::About => windows::open_about(app),
        Click::Quit => app.exit(0),
        Click::MoveToApplications => windows::open_move(app),
        #[cfg(target_os = "macos")]
        Click::Register => setup(app, |app| lifecycle::state(app).register()),
        #[cfg(target_os = "macos")]
        Click::OpenLoginItems => tunnelkeeper_platform::macos_service::open_login_items_settings(),
        #[cfg(target_os = "macos")]
        Click::InstallCli => setup(app, |app| {
            let note = lifecycle::install_cli(&lifecycle::state(app));
            tell(app, &note);
        }),
        // The menu offers these on macOS only.
        #[cfg(not(target_os = "macos"))]
        Click::Register | Click::OpenLoginItems | Click::InstallCli => {}
    }
}

/// Runs a setup step off the main thread (SMAppService and admin prompts block), then redraws.
#[cfg(target_os = "macos")]
fn setup(app: &AppHandle, f: impl FnOnce(&AppHandle) + Send + 'static) {
    let app = app.clone();
    std::thread::spawn(move || {
        f(&app);
        let last = lock(&app.state::<State>().last).clone();
        if let Some((link, m, answered)) = last {
            show(&app, &link, m.as_ref(), &answered, true);
        }
    });
}

/// macOS menu parts: the guide while no Daemon answers (V28: asked only then), Install CLI.
fn extras(app: &AppHandle, link: &Link) -> model::Extras {
    #[cfg(target_os = "macos")]
    {
        let lc = lifecycle::state(app);
        model::Extras {
            setup: (*link == Link::NoDaemon).then(|| model::guide(&lc.facts())),
            install_cli: lc.bundle().is_some(),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, link);
        model::Extras::default()
    }
}

/// Re-reads the login state, e.g. after the first run turned it on.
pub fn refresh_login(app: &AppHandle) {
    *lock(&app.state::<State>().login) = autostart::is_on();
}

fn toggle_login(app: &AppHandle) {
    let on = autostart::is_on().unwrap_or(false);
    if let Err(e) = autostart::set(!on) {
        notify(
            app,
            &Note::Refused("Start at login".into(), model::clean(&e)),
        );
    }
    refresh_login(app);
    let last = lock(&app.state::<State>().last).clone();
    if let Some((link, m, answered)) = last {
        show(app, &link, m.as_ref(), &answered, true);
    }
}

/// Rebuilds icon and menu if they changed (`force`: a click already flipped a check mark).
fn show(
    app: &AppHandle,
    link: &Link,
    m: Option<&Mirror>,
    answered: &BTreeSet<TunnelId>,
    force: bool,
) {
    let state = app.state::<State>();
    let icon = model::icon(link, m);
    let rows = model::menu(link, m, *lock(&state.login), &extras(app, link), answered);
    let mut shown = lock(&state.shown);
    if !force && shown.as_ref() == Some(&(icon, rows.clone())) {
        return;
    }
    *shown = Some((icon, rows.clone()));
    drop(shown);
    let app2 = app.clone();
    // Menus and tray icons belong to the main thread.
    let r = app.run_on_main_thread(move || {
        let Some(tray) = app2.tray_by_id(TRAY) else {
            return;
        };
        if let Err(e) = apply(&app2, &tray, icon, &rows) {
            eprintln!("tray: {e}");
        }
    });
    if let Err(e) = r {
        eprintln!("tray: {e}");
    }
}

fn apply(app: &AppHandle, tray: &TrayIcon, icon: Icon, rows: &[Row]) -> tauri::Result<()> {
    let menu = Menu::new(app)?;
    for r in rows {
        menu.append(item(app, r)?.as_ref())?;
    }
    tray.set_menu(Some(menu))?;
    if cfg!(target_os = "macos") {
        tray.set_icon_with_as_template(Some(image(icon)), true)
    } else {
        tray.set_icon(Some(image(icon)))
    }
}

/// Menu text: `&` would mark a mnemonic.
fn text(s: &str) -> String {
    s.replace('&', "&&")
}

fn item(app: &AppHandle, row: &Row) -> tauri::Result<Box<dyn IsMenuItem<Wry>>> {
    Ok(match row {
        Row::Text(s) => Box::new(MenuItem::new(app, text(s), false, None::<&str>)?),
        Row::Item(s, c) => Box::new(MenuItem::with_id(app, c.id(), text(s), true, None::<&str>)?),
        // macOS: a coloured dot image. Linux: AppIndicator's dbusmenu exports no picture for
        // these items (muda draws them in a plain GTK item), so the state leads the label.
        Row::Profile(s, d, c) if cfg!(target_os = "macos") => Box::new(IconMenuItem::with_id(
            app,
            c.as_ref().map_or_else(|| "none".into(), Click::id),
            text(s),
            c.is_some(),
            Some(dot_image(*d)),
            None::<&str>,
        )?),
        Row::Profile(s, d, c) => Box::new(MenuItem::with_id(
            app,
            c.as_ref().map_or_else(|| "none".into(), Click::id),
            text(&format!("{}  {s}", model::glyph(*d))),
            c.is_some(),
            None::<&str>,
        )?),
        Row::Check(s, on, c) => Box::new(CheckMenuItem::with_id(
            app,
            c.id(),
            text(s),
            true,
            *on,
            None::<&str>,
        )?),
        Row::Separator => Box::new(PredefinedMenuItem::separator(app)?),
        Row::Sub(s, rows) => {
            let sub = Submenu::new(app, text(s), true)?;
            for r in rows {
                sub.append(item(app, r)?.as_ref())?;
            }
            Box::new(sub)
        }
    })
}

/// Notification buttons per outcome (T55); the category id names the set on macOS.
#[cfg(target_os = "macos")]
fn category(n: &Note) -> Option<&'static str> {
    match (n.kind(), n.actions().is_empty()) {
        (_, true) => None,
        (NoteKind::Failure, false) => Some("failure"),
        (_, false) => Some("progress"),
    }
}

/// A click on a notification, as (action id, Profile); the notification itself = "default".
fn note_click(tx: &mpsc::UnboundedSender<Cmd>, action: &str, profile: String) {
    let action = match action {
        "default" => Some(NoteAction::Show),
        a => NoteAction::parse(a),
    };
    if let Some(a) = action {
        let _ = tx.send(Cmd::NoteAction(profile, a));
    }
}

/// The picture of an outcome, written where the notifier can read it. macOS moves an attachment
/// into its own store, so it gets a fresh file per post; Linux servers read the path lazily, so
/// one stable file per kind.
fn picture(kind: NoteKind) -> Option<std::path::PathBuf> {
    let (name, bytes): (&str, &[u8]) = match kind {
        NoteKind::Plain => return None,
        NoteKind::Progress => ("progress", include_bytes!("../icons/notify/progress.png")),
        NoteKind::Success => ("success", include_bytes!("../icons/notify/success.png")),
        NoteKind::Failure => ("failure", include_bytes!("../icons/notify/failure.png")),
    };
    let dir = picture_dir();
    std::fs::create_dir_all(&dir).ok()?;
    let file = if cfg!(target_os = "macos") {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        dir.join(format!(
            "{name}-{}.png",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    } else {
        dir.join(format!("{name}.png"))
    };
    std::fs::write(&file, bytes).ok()?;
    Some(file)
}

/// This user's own directory: macOS `$TMPDIR` (per user, 0700); Linux `$XDG_RUNTIME_DIR`.
fn picture_dir() -> std::path::PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|d| cfg!(target_os = "linux") && !d.is_empty())
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    base.join("tunnelkeeper-gui").join("notify")
}

#[cfg(target_os = "macos")]
fn listen_to_notifications(_app: &AppHandle, tx: mpsc::UnboundedSender<Cmd>) {
    use tunnelkeeper_platform::macos_notify;
    let set = |n: Note| -> Vec<(&'static str, &'static str)> {
        n.actions().iter().map(|(a, l)| (a.id(), *l)).collect()
    };
    let progress = set(Note::Connecting(String::new()));
    let failure = set(Note::Failed(String::new(), None));
    macos_notify::set_categories(&[("progress", &progress), ("failure", &failure)]);
    macos_notify::on_action(move |action, profile| note_click(&tx, &action, profile));
}

#[cfg(target_os = "linux")]
fn listen_to_notifications(app: &AppHandle, tx: mpsc::UnboundedSender<Cmd>) {
    use tunnelkeeper_platform::linux_notify::Notifier;
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let n = app.state::<Notifier>();
        if let Err(e) = n
            .listen(|action, profile| note_click(&tx, &action, profile))
            .await
        {
            eprintln!("notification clicks: {e}");
        }
    });
}

#[cfg(target_os = "macos")]
fn notify(_app: &AppHandle, n: &Note) {
    use std::sync::atomic::{AtomicU64, Ordering};
    use tunnelkeeper_platform::macos_notify::{Post, notify_with};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = format!("n{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let (title, body, image) = (n.title(), n.body(), picture(n.kind()));
    let post = Post {
        title: &title,
        subtitle: n.subtitle(),
        body: &body,
        image: image.as_deref(),
        category: category(n),
        subject: Some(n.profile()),
    };
    if let Err(e) = notify_with(&id, &post) {
        eprintln!("notification: {e}");
    }
}

#[cfg(target_os = "linux")]
fn notify(app: &AppHandle, n: &Note) {
    use tunnelkeeper_platform::linux_notify::{Notifier, Post};
    let app = app.clone();
    let n = n.clone();
    tauri::async_runtime::spawn(async move {
        let title = n.title();
        // No subtitle field on Linux: it leads the body.
        let body = match n.subtitle() {
            Some(s) => format!("{s}. {}", n.body()),
            None => n.body(),
        };
        let image = picture(n.kind());
        let mut actions: Vec<(&str, &str)> =
            n.actions().iter().map(|(a, l)| (a.id(), *l)).collect();
        if !actions.is_empty() {
            // The notification itself, where the server supports a default action.
            actions.push(("default", "Show"));
        }
        let post = Post {
            title: &title,
            body: &body,
            image: image.as_deref(),
            critical: n.kind() == NoteKind::Failure,
            actions: &actions,
            subject: Some(n.profile()),
        };
        if let Err(e) = app.state::<Notifier>().notify_with(&post).await {
            eprintln!("notification: {e}");
        }
    });
}

/// The result of a click: a notification, or a small window when macOS will not post one
/// (notifications turned off for the app), so the click never looks like it did nothing (T33).
#[cfg(target_os = "macos")]
fn tell(app: &AppHandle, n: &Note) {
    let (app, title, body) = (app.clone(), n.title(), n.body());
    let (t, b) = (title.clone(), body.clone());
    tunnelkeeper_platform::macos_notify::notify_then("result", &title, &body, move |r| match r {
        Ok(()) => eprintln!("notification: posted"),
        Err(e) => {
            eprintln!("notification: {e}; showing a window");
            windows::open_result(&app, t.clone(), b.clone());
        }
    });
}

/// Asks for the notification permission; only works once AppKit runs (T31 spike). Linux needs none.
#[cfg(target_os = "macos")]
pub fn ask_notifications() {
    tunnelkeeper_platform::macos_notify::request_permission(|r| match r {
        Ok(true) => {}
        Ok(false) => eprintln!("notifications: not allowed by the user"),
        Err(e) => eprintln!("notifications: {e}"),
    });
}

/// The task's view of the app.
pub struct TauriUi(pub AppHandle);

impl Ui for TauriUi {
    fn render(&self, link: &Link, mirror: Option<&Mirror>, answered: &BTreeSet<TunnelId>) {
        *lock(&self.0.state::<State>().last) =
            Some((link.clone(), mirror.cloned(), answered.clone()));
        show(&self.0, link, mirror, answered, false);
    }
    fn notify(&self, note: Note) {
        notify(&self.0, &note);
    }
    fn show_prompt(&self, id: &PromptId) {
        windows::open_prompt(&self.0, id);
    }
    fn show_saml(&self, id: &PromptId, title: &str, target: &crate::saml::Target) {
        windows::open_saml(&self.0, id, title, target);
    }
    fn close_prompt(&self, id: &PromptId) {
        windows::close_prompt(&self.0, id);
    }
    fn show_status(&self, profile: &str) {
        windows::open_status(&self.0, profile);
    }
    fn close_status(&self, profile: &str) {
        windows::close_status(&self.0, profile);
    }
}
