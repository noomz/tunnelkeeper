//! Prompt and "forget" windows: small local pages that reach the app only through the commands
//! below, which the app ACL grants per window kind (`capabilities/`; §C.gui, V32).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use tokio::sync::{mpsc, oneshot};
use tunnelkeeper_api::wire::PromptId;

use crate::agent::Cmd;
use crate::form::{Submitted, View};
use crate::settings::{self, Group, ListRow, Offers, Prefs, SavedField};
use crate::status;
use crate::{browser, saml, saml_window};

pub struct Windows {
    tx: mpsc::UnboundedSender<Cmd>,
    /// Window label → what it is about.
    prompts: Mutex<BTreeMap<String, PromptId>>,
    forgets: Mutex<BTreeMap<String, String>>,
    /// Result windows (T33): label → (title, text), for when a notification cannot be posted.
    results: Mutex<BTreeMap<String, (String, String)>>,
    /// Status windows (T55): label → Profile.
    statuses: Mutex<BTreeMap<String, String>>,
    /// Settings (T60): the switches, and where they are kept (None: nowhere, defaults stay).
    prefs: Mutex<Prefs>,
    data_dir: Option<std::path::PathBuf>,
    /// The one imported Profile whose file held credentials, until the user answers
    /// "Connect now to save them?".
    imported: Mutex<Option<(String, Offers)>>,
    /// The Settings section the next window opens at (T61: Updates, on a found update).
    section: Mutex<Option<&'static str>>,
}

impl Windows {
    pub fn new(
        tx: mpsc::UnboundedSender<Cmd>,
        data_dir: Option<std::path::PathBuf>,
        prefs: Prefs,
    ) -> Self {
        Self {
            tx,
            prompts: Mutex::default(),
            forgets: Mutex::default(),
            results: Mutex::default(),
            statuses: Mutex::default(),
            prefs: Mutex::new(prefs),
            data_dir,
            imported: Mutex::default(),
            section: Mutex::default(),
        }
    }
}

/// The Settings switches now (T61: the release check reads them).
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn prefs(app: &AppHandle) -> Prefs {
    *lock(&app.state::<Windows>().prefs)
}

pub fn data_dir(app: &AppHandle) -> Option<std::path::PathBuf> {
    app.state::<Windows>().data_dir.clone()
}

/// A command for the task.
/// As `send`, for callers that may run before setup managed the state (deep links at launch).
pub fn try_send(app: &AppHandle, cmd: Cmd) -> bool {
    app.try_state::<Windows>()
        .is_some_and(|st| st.tx.send(cmd).is_ok())
}

pub fn send(app: &AppHandle, cmd: Cmd) {
    let _ = app.state::<Windows>().tx.send(cmd);
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn label(kind: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("{kind}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Width per page (T47); the height follows the page (`fit_window`).
fn width(page: &str) -> f64 {
    match page {
        "prompt.html" => 440.0,
        "result.html" => 400.0,
        "status.html" => 440.0,
        "browser.html" => 440.0,
        _ => 420.0,
    }
}

/// Longest the page may make its window; taller pages scroll.
const MAX_HEIGHT: f64 = 720.0;
/// Height a window opens at, hidden, before its page has sized it.
const MIN_HEIGHT: f64 = 120.0;

/// Settings (T60): one size for every section, so Linux never has to shrink it (B43); sections
/// scroll inside.
const SETTINGS_SIZE: (f64, f64) = (760.0, 540.0);

fn open(app: &AppHandle, label: String, page: &'static str) {
    open_as(app, label, page, None);
}

/// `fixed`: a window of that size, shown at once, not kept on top (Settings); None: sized by
/// its page (`fit_window`), on top.
fn open_as(app: &AppHandle, label: String, page: &'static str, fixed: Option<(f64, f64)>) {
    let app2 = app.clone();
    let r = app.run_on_main_thread(move || {
        let (w, h) = fixed.unwrap_or((width(page), MIN_HEIGHT));
        let b = WebviewWindowBuilder::new(&app2, &label, WebviewUrl::App(page.into()))
            .title(if fixed.is_some() {
                "Tunnelkeeper Settings"
            } else {
                "Tunnelkeeper"
            })
            // Small on purpose: the first fit only grows it (GTK cannot shrink a fixed window).
            .inner_size(w, h)
            .resizable(false)
            .minimizable(false)
            .maximizable(false)
            // macOS: shown by `fit_window` once the page knows its height, so it never jumps.
            // Linux: shown at once; a hidden WebKitGTK view lays out at a narrower width and
            // measures too tall, and GTK cannot shrink the window again (T47, Ubuntu 24.04 run).
            .visible(fixed.is_some() || cfg!(target_os = "linux"))
            .center()
            .focused(true)
            .always_on_top(fixed.is_none())
            // Local pages only, whatever happens inside one.
            .on_navigation(|u| u.scheme() == "tauri" || u.host_str() == Some("tauri.localhost"));
        #[cfg(target_os = "macos")]
        let b = b
            .incognito(true)
            .title_bar_style(tauri::TitleBarStyle::Transparent)
            .hidden_title(true);
        // Linux (B44): an incognito webview gets a WebKit context of its own, but the runtime
        // registers the `tauri:` / `ipc:` handlers once per data directory and keeps that record
        // for the life of the app, so only the first incognito window could load a page. Local
        // windows share one context instead, under its own data directory: SAML windows
        // (incognito, default directory) can then never take the registration.
        #[cfg(target_os = "linux")]
        let b = b.data_directory(local_data_dir(&app2));
        match b.build() {
            Ok(w) if fixed.is_some() => reveal(&w),
            Ok(w) => show_anyway(w),
            Err(e) => eprintln!("window {label}: {e}"),
        }
    });
    if let Err(e) = r {
        eprintln!("window: {e}");
    }
}

/// Where WebKitGTK keeps the data of the local windows' shared context: the session's runtime
/// directory (tmpfs, this user only, gone at logout), so nothing a page holds outlives the session.
#[cfg(target_os = "linux")]
fn local_data_dir(app: &AppHandle) -> std::path::PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => std::path::PathBuf::from(d).join("tunnelkeeper-gui/webkit"),
        _ => app
            .path()
            .app_cache_dir()
            .unwrap_or_else(|_| std::env::temp_dir().join("tunnelkeeper-gui"))
            .join("webkit"),
    }
}

/// A page that never calls `fit_window` (script error) still shows up, at its first size.
fn show_anyway(w: WebviewWindow) {
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(1500));
        if w.is_visible().is_ok_and(|v| !v) {
            reveal(&w);
        }
    });
}

fn reveal(w: &WebviewWindow) {
    let _ = w.center();
    let _ = w.show();
    let _ = w.set_focus();
}

pub fn open_prompt(app: &AppHandle, id: &PromptId) {
    let st = app.state::<Windows>();
    let mut map = lock(&st.prompts);
    let existing = map.iter().find(|(_, p)| *p == id).map(|(l, _)| l.clone());
    if let Some(w) = existing.as_ref().and_then(|l| app.get_webview_window(l)) {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    if let Some(l) = existing {
        map.remove(&l);
    }
    let l = label("prompt");
    map.insert(l.clone(), id.clone());
    drop(map);
    open(app, l, "prompt.html");
}

/// The built-in SAML window of a prompt (T32). Its `saml-*` label is in the prompt map, so
/// `close_prompt` closes it, but matches no capability: no command reaches it.
pub fn open_saml(app: &AppHandle, id: &PromptId, title: &str, target: &saml::Target) {
    let st = app.state::<Windows>();
    let mut map = lock(&st.prompts);
    let existing = map.iter().find(|(_, p)| *p == id).map(|(l, _)| l.clone());
    if let Some(w) = existing.as_ref().and_then(|l| app.get_webview_window(l)) {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    if let Some(l) = existing {
        map.remove(&l);
    }
    let l = label("saml");
    map.insert(l.clone(), id.clone());
    drop(map);
    saml_window::open(
        app,
        l,
        title.to_owned(),
        id.clone(),
        target.clone(),
        st.tx.clone(),
    );
}

pub fn close_prompt(app: &AppHandle, id: &PromptId) {
    let st = app.state::<Windows>();
    let labels: Vec<String> = {
        let mut map = lock(&st.prompts);
        let l: Vec<String> = map
            .iter()
            .filter(|(_, p)| *p == id)
            .map(|(l, _)| l.clone())
            .collect();
        for x in &l {
            map.remove(x);
        }
        l
    };
    for l in labels {
        if let Some(w) = app.get_webview_window(&l) {
            let _ = w.destroy();
        }
    }
}

/// The browser sign-in window of a prompt (T46): `browser-*` label, in the prompt map (so
/// `close_prompt` closes it too); raised if open.
pub fn open_browser(app: &AppHandle, id: &PromptId) {
    let st = app.state::<Windows>();
    let mut map = lock(&st.prompts);
    let existing = map
        .iter()
        .find(|(l, p)| *p == id && l.starts_with("browser-"))
        .map(|(l, _)| l.clone());
    if let Some(w) = existing.as_ref().and_then(|l| app.get_webview_window(l)) {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    if let Some(l) = existing {
        map.remove(&l);
    }
    let l = label("browser");
    map.insert(l.clone(), id.clone());
    drop(map);
    open(app, l, "browser.html");
}

/// Closes only the browser sign-in window of a prompt; the map entry goes first, so its
/// `Destroyed` reads as the agent's own close, not the user's.
pub fn close_browser(app: &AppHandle, id: &PromptId) {
    let st = app.state::<Windows>();
    let labels: Vec<String> = {
        let mut map = lock(&st.prompts);
        let l: Vec<String> = map
            .iter()
            .filter(|(l, p)| *p == id && l.starts_with("browser-"))
            .map(|(l, _)| l.clone())
            .collect();
        for x in &l {
            map.remove(x);
        }
        l
    };
    for l in labels {
        if let Some(w) = app.get_webview_window(&l) {
            let _ = w.destroy();
        }
    }
}

/// The default browser for a sign-in page (T46); false = the opener could not start.
pub fn open_url(url: &url::Url) -> bool {
    match open_with(OPENER, url.as_str()) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("browser: {OPENER}: {e}");
            false
        }
    }
}

#[tauri::command]
pub async fn browser_view(
    window: WebviewWindow,
    st: State<'_, Windows>,
) -> Result<Option<browser::View>, ()> {
    let Some(id) = prompt_of(&window, &st) else {
        return Ok(None);
    };
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::BrowserView(id, tx));
    Ok(rx.await.ok().flatten())
}

#[tauri::command]
pub fn browser_action(window: WebviewWindow, st: State<'_, Windows>, action: browser::Action) {
    if let Some(id) = prompt_of(&window, &st) {
        let _ = st.tx.send(Cmd::BrowserAction(id, action));
    }
}

/// "Move to Applications" (T33): one window at a time.
pub fn open_move(app: &AppHandle) {
    let open_now = app.webview_windows().keys().any(|l| l.starts_with("move-"));
    if open_now {
        return;
    }
    open(app, label("move"), "move.html");
}

pub fn open_forget(app: &AppHandle, profile: &str) {
    let l = label("forget");
    lock(&app.state::<Windows>().forgets).insert(l.clone(), profile.to_owned());
    open(app, l, "forget.html");
}

/// A closed window's entry is of no more use.
pub fn closed(app: &AppHandle, label: &str) {
    let st = app.state::<Windows>();
    // A browser sign-in window the user closed (the agent's own closes drop the entry first).
    if let Some(id) = lock(&st.prompts).remove(label)
        && label.starts_with("browser-")
    {
        let _ = st.tx.send(Cmd::BrowserClosed(id));
    }
    lock(&st.forgets).remove(label);
    lock(&st.results).remove(label);
    if let Some(profile) = lock(&st.statuses).remove(label) {
        let _ = st.tx.send(Cmd::StatusClosed(profile));
    }
}

/// The status window of a Profile (T55): one per Profile; a second call raises it.
pub fn open_status(app: &AppHandle, profile: &str) {
    let st = app.state::<Windows>();
    let mut map = lock(&st.statuses);
    let existing = map
        .iter()
        .find(|(_, p)| *p == profile)
        .map(|(l, _)| l.clone());
    if let Some(w) = existing.as_ref().and_then(|l| app.get_webview_window(l)) {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    if let Some(l) = existing {
        map.remove(&l);
    }
    let l = label("status");
    map.insert(l.clone(), profile.to_owned());
    drop(map);
    open(app, l, "status.html");
}

pub fn close_status(app: &AppHandle, profile: &str) {
    let st = app.state::<Windows>();
    let labels: Vec<String> = {
        let mut map = lock(&st.statuses);
        let l: Vec<String> = map
            .iter()
            .filter(|(_, p)| *p == profile)
            .map(|(l, _)| l.clone())
            .collect();
        for x in &l {
            map.remove(x);
        }
        l
    };
    for l in labels {
        if let Some(w) = app.get_webview_window(&l) {
            let _ = w.destroy();
        }
    }
}

fn status_of(w: &WebviewWindow, st: &Windows) -> Option<String> {
    lock(&st.statuses).get(w.label()).cloned()
}

/// What the status page draws; None = nothing left (the page closes its window).
#[tauri::command]
pub async fn status_view(
    window: WebviewWindow,
    st: State<'_, Windows>,
) -> Result<Option<status::View>, ()> {
    let Some(profile) = status_of(&window, &st) else {
        return Ok(None);
    };
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::StatusView(profile, tx));
    Ok(rx.await.ok().flatten())
}

#[tauri::command]
pub fn status_action(window: WebviewWindow, st: State<'_, Windows>, action: status::Action) {
    if let Some(profile) = status_of(&window, &st) {
        let _ = st.tx.send(Cmd::StatusAction(profile, action));
    }
}

/// About (T50, §C.lic non-affiliation note): one window; a second click brings it forward.
pub fn open_about(app: &AppHandle) {
    let open_now = app
        .webview_windows()
        .into_iter()
        .find(|(l, _)| l.starts_with("about-"));
    match open_now {
        Some((_, w)) => {
            let _ = w.set_focus();
        }
        None => open(app, label("about"), "about.html"),
    }
}

/// Settings at one section (T61: Updates); an open window switches to it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn open_settings_at(app: &AppHandle, section: &'static str) {
    let open_now = app
        .webview_windows()
        .into_iter()
        .find(|(l, _)| l.starts_with("settings-"));
    if let Some((_, w)) = open_now {
        reveal(&w);
        let _ = w.eval(format!("show({section:?})"));
    } else {
        *lock(&app.state::<Windows>().section) = Some(section);
        open_as(app, label("settings"), "settings.html", Some(SETTINGS_SIZE));
    }
}

/// Settings (T60): one window; a second click brings it forward.
pub fn open_settings(app: &AppHandle) {
    let open_now = app
        .webview_windows()
        .into_iter()
        .find(|(l, _)| l.starts_with("settings-"));
    match open_now {
        Some((_, w)) => reveal(&w),
        None => open_as(app, label("settings"), "settings.html", Some(SETTINGS_SIZE)),
    }
}

/// What the General, Command-line tool and About sections show.
#[derive(serde::Serialize)]
pub struct SettingsView {
    version: String,
    os: &'static str,
    prefs: Prefs,
    /// None: the OS cannot say; the switch is left out.
    start_at_login: Option<bool>,
    /// macOS: the state in words, and whether Install… may run.
    cli: Option<(String, bool)>,
    /// The section to show first, once (T61).
    section: Option<&'static str>,
}

#[tauri::command]
pub async fn settings_view(app: AppHandle, st: State<'_, Windows>) -> Result<SettingsView, ()> {
    let login = tauri::async_runtime::spawn_blocking(crate::autostart::is_on)
        .await
        .ok()
        .flatten();
    #[cfg(target_os = "macos")]
    let cli = Some(crate::lifecycle::cli_status(&crate::lifecycle::state(&app)));
    #[cfg(not(target_os = "macos"))]
    let cli = None;
    Ok(SettingsView {
        version: app.package_info().version.to_string(),
        os: if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        },
        prefs: *lock(&st.prefs),
        start_at_login: login,
        cli,
        section: lock(&st.section).take(),
    })
}

/// A General switch. `start_at_login` is the OS's own; the others are kept in the app data dir.
#[tauri::command]
pub async fn settings_set(st: State<'_, Windows>, key: String, on: bool) -> Result<(), String> {
    if key == "start_at_login" {
        return tauri::async_runtime::spawn_blocking(move || crate::autostart::set(on))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| crate::model::clean(&e));
    }
    let prefs = {
        let mut p = lock(&st.prefs);
        if !p.set(&key, on) {
            return Err("No such setting.".into());
        }
        *p
    };
    let _ = st.tx.send(Cmd::Prefs(prefs));
    match &st.data_dir {
        Some(d) => prefs.save(d),
        None => Err("Not kept after quitting: no app data folder.".into()),
    }
}

/// The Profiles list; None = the Daemon is not reachable.
#[tauri::command]
pub async fn settings_profiles(st: State<'_, Windows>) -> Result<Option<Vec<ListRow>>, ()> {
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::Profiles(tx));
    Ok(rx.await.ok().flatten())
}

/// One Profile's details, read-only (§C.gui Profile details).
#[derive(serde::Serialize)]
pub struct ProfileView {
    groups: Vec<Group>,
    /// Why the stored file is not a valid Profile.
    problems: Vec<String>,
    /// What Delete… must still find (`base_rev`).
    rev: String,
    /// Field names only (I.keychain list); Err: the keychain cannot be read now.
    saved: Result<Vec<SavedField>, String>,
}

#[tauri::command]
pub async fn profile_view(st: State<'_, Windows>, name: String) -> Result<ProfileView, String> {
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::ProfileGet(name.clone(), tx));
    let (toml, rev) = rx.await.map_err(|_| "Not read.".to_owned())??;
    let (groups, problems) = match tunnelkeeper_profile::validate(&toml) {
        Ok(p) => (settings::details(&p), Vec::new()),
        Err(es) => (
            Vec::new(),
            es.iter()
                .map(|e| crate::model::clean(&e.to_string()))
                .collect(),
        ),
    };
    let saved = tauri::async_runtime::spawn_blocking(move || saved_fields(&name))
        .await
        .map_err(|e| e.to_string())?;
    Ok(ProfileView {
        groups,
        problems,
        rev,
        saved,
    })
}

/// The Profile's saved fields in words; Err = plain words, the detail goes to the log.
fn saved_fields(name: &str) -> Result<Vec<SavedField>, String> {
    let Some(store) = tunnelkeeper_keychain::store() else {
        return Err("Saving credentials is switched off.".into());
    };
    store
        .fields(name)
        .map(|l| settings::saved(&l))
        .map_err(|e| {
            eprintln!("settings: {name}: {e}");
            match e {
                tunnelkeeper_keychain::StoreError::Unavailable(_) => {
                    "Your keychain is not available right now.".into()
                }
                tunnelkeeper_keychain::StoreError::Other(_) => {
                    "Your keychain could not be read.".into()
                }
            }
        })
}

/// Connect or Disconnect from the details header.
#[tauri::command]
pub fn profile_action(st: State<'_, Windows>, name: String, action: String) {
    let cmd = match action.as_str() {
        "connect" => Cmd::Connect(name),
        "disconnect" => Cmd::DisconnectProfile(name),
        _ => return,
    };
    let _ = st.tx.send(cmd);
}

/// Forget…: the same confirm window as before (T31).
#[tauri::command]
pub fn profile_forget(app: AppHandle, name: String) {
    open_forget(&app, &name);
}

/// Delete…, confirmed in the page: the rev the user saw, then saved credentials go too.
#[tauri::command]
pub async fn profile_delete(
    st: State<'_, Windows>,
    name: String,
    rev: String,
) -> Result<(), String> {
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::ProfileDelete(name, rev, tx));
    rx.await.map_err(|_| "Not done.".to_owned())?
}

#[derive(serde::Serialize)]
pub struct ImportView {
    added: Vec<String>,
    notes: Vec<String>,
    /// One Profile whose file held credentials: ask "Connect now to save them?".
    ask_connect: Option<String>,
}

/// Import…: the file the user picked, read by the page (no file system access here).
#[tauri::command]
pub async fn profile_import(
    st: State<'_, Windows>,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<ImportView, String> {
    let prep = settings::prepare(&bytes, &file_name)?;
    let mut view = ImportView {
        added: Vec::new(),
        notes: prep.notes,
        ask_connect: None,
    };
    let mut with_offers = Vec::new();
    for r in prep.ready {
        let (tx, rx) = oneshot::channel();
        let _ = st.tx.send(Cmd::ProfilePut(r.name.clone(), r.toml, tx));
        match rx.await.unwrap_or_else(|_| Err("Not done.".into())) {
            Ok(()) => {
                view.added.push(r.name.clone());
                if !r.offers.is_empty() {
                    with_offers.push((r.name, r.offers));
                }
            }
            Err(e) => view.notes.push(format!("{}: not imported: {e}", r.name)),
        }
    }
    if let [(name, _)] = with_offers.as_slice() {
        view.ask_connect = Some(name.clone());
        *lock(&st.imported) = with_offers.pop();
    } else {
        for (name, _) in &with_offers {
            view.notes.push(format!(
                "{name}: the credentials in the file are not saved; Connect asks for them"
            ));
        }
        *lock(&st.imported) = None;
    }
    Ok(view)
}

/// The answer to "Connect now to save them?"; no keeps nothing (values are zeroized on drop).
#[tauri::command]
pub fn import_connect(st: State<'_, Windows>, connect: bool) {
    let Some((name, offers)) = lock(&st.imported).take() else {
        return;
    };
    if connect {
        let _ = st.tx.send(Cmd::ConnectWith(name, offers));
    }
}

/// Command-line tool › Install… (macOS, T33 flow).
#[tauri::command]
pub fn cli_install(app: AppHandle) {
    #[cfg(target_os = "macos")]
    crate::tray::install_cli(&app);
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

/// Shows the result of something the user clicked, when no notification can carry it (T33).
#[cfg(target_os = "macos")]
pub fn open_result(app: &AppHandle, title: String, text: String) {
    let l = label("result");
    lock(&app.state::<Windows>().results).insert(l.clone(), (title, text));
    open(app, l, "result.html");
}

fn prompt_of(w: &WebviewWindow, st: &Windows) -> Option<PromptId> {
    lock(&st.prompts).get(w.label()).cloned()
}

#[tauri::command]
pub async fn prompt_view(
    window: WebviewWindow,
    st: State<'_, Windows>,
) -> Result<Option<View>, ()> {
    let Some(id) = prompt_of(&window, &st) else {
        return Ok(None);
    };
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::View(id, tx));
    Ok(rx.await.ok().flatten())
}

#[tauri::command]
pub async fn prompt_submit(
    window: WebviewWindow,
    st: State<'_, Windows>,
    answer: Submitted,
) -> Result<Vec<String>, ()> {
    let Some(id) = prompt_of(&window, &st) else {
        return Ok(vec!["This prompt is closed.".into()]);
    };
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::Submit(id, answer, tx));
    Ok(rx.await.unwrap_or_else(|_| vec!["Not sent.".into()]))
}

#[tauri::command]
pub fn forget_view(window: WebviewWindow, st: State<'_, Windows>) -> Option<String> {
    lock(&st.forgets).get(window.label()).cloned()
}

#[tauri::command]
pub async fn forget_confirm(
    window: WebviewWindow,
    st: State<'_, Windows>,
) -> Result<Result<usize, String>, ()> {
    let Some(profile) = lock(&st.forgets).get(window.label()).cloned() else {
        return Ok(Err("This window is closed.".into()));
    };
    let (tx, rx) = oneshot::channel();
    let _ = st.tx.send(Cmd::Forget(profile, tx));
    Ok(rx.await.unwrap_or_else(|_| Err("Not done.".into())))
}

/// Copies the app to /Applications and quits; the copy starts once this process is gone.
#[tauri::command]
pub async fn move_confirm(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let app2 = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            crate::lifecycle::move_to_applications(&crate::lifecycle::state(&app2)).map(drop)
        })
        .await
        .map_err(|e| e.to_string())??;
        app.exit(0);
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        Err("macOS only".into())
    }
}

/// The app runs only from /Applications (§C.gui): declining the move quits.
#[tauri::command]
pub fn move_quit(app: AppHandle) {
    app.exit(0);
}

#[tauri::command]
pub fn result_view(window: WebviewWindow, st: State<'_, Windows>) -> Option<(String, String)> {
    lock(&st.results).get(window.label()).cloned()
}

/// The app version, for the About window.
#[tauri::command]
pub fn about_view(app: AppHandle) -> String {
    app.package_info().version.to_string()
}

/// Where "Website" goes: fixed here, never taken from the page.
const SITE: &str = "https://github.com/noomz/tunnelkeeper";

/// The OS opener, at its fixed path. Linux: `xdg-utils`, only recommended by the packages (T51).
const OPENER: &str = if cfg!(target_os = "macos") {
    "/usr/bin/open"
} else {
    "/usr/bin/xdg-open"
};

/// Opens the project site in the user's browser. Err carries the URL, for the page to show when
/// the opener cannot start (Linux without `xdg-utils`).
#[tauri::command]
pub fn about_site() -> Result<(), String> {
    open_with(OPENER, SITE).map_err(|e| {
        eprintln!("about: {OPENER}: {e}");
        SITE.to_owned()
    })
}

/// Starts `opener url`; only a failure to start counts. Never waits on it: `xdg-open` can stay
/// until the browser it started exits (§C.gui), so the child is reaped off the command thread.
fn open_with(opener: &str, url: &str) -> std::io::Result<()> {
    let mut child = std::process::Command::new(opener).arg(url).spawn()?;
    drop(std::thread::spawn(move || child.wait()));
    Ok(())
}

#[tauri::command]
pub fn close_window(window: WebviewWindow) {
    let _ = window.destroy();
}

/// Sizes a local window to its page's height (CSS px) and shows it the first time (T47).
/// Linux: grows only. GTK never shrinks a fixed window, and the window is shown before its page
/// measures (see `open`), so the first fit already has the real width.
#[tauri::command]
pub fn fit_window(window: WebviewWindow, height: f64) {
    if !height.is_finite() {
        return;
    }
    let w = width(
        window
            .url()
            .map(|u| u.path().trim_start_matches('/').to_owned())
            .unwrap_or_default()
            .as_str(),
    );
    let _ = window.set_size(tauri::LogicalSize::new(
        w,
        height.clamp(MIN_HEIGHT, MAX_HEIGHT),
    ));
    if window.is_visible().is_ok_and(|v| !v) {
        reveal(&window);
    }
}

#[cfg(test)]
mod tests {
    use super::{SITE, open_with};
    use std::collections::BTreeMap;

    /// V32: the SAML window (`saml-*`) is reached by no capability: no command, no core or plugin
    /// permission, no remote URL may call in.
    #[test]
    fn saml_window_has_no_bridge() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities");
        for f in std::fs::read_dir(dir).unwrap() {
            let v: serde_json::Value =
                serde_json::from_slice(&std::fs::read(f.unwrap().path()).unwrap()).unwrap();
            assert!(v.get("remote").is_none() && v.get("webviews").is_none());
            for w in v["windows"].as_array().unwrap() {
                let glob = w.as_str().unwrap();
                let prefix = glob.strip_suffix('*').unwrap_or(glob);
                assert!(!"saml-0".starts_with(prefix), "{glob} matches saml windows");
                assert!(!prefix.is_empty(), "{glob} matches every window");
            }
        }
        assert!(super::label("saml").starts_with("saml-"));
    }

    /// Only the prompt, forget, move, result, status, about and settings windows get commands, and only their own; no
    /// core or plugin permission.
    #[test]
    fn commands_are_granted_to_own_windows_only() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities");
        let mut got = BTreeMap::new();
        for f in std::fs::read_dir(dir).unwrap() {
            let v: serde_json::Value =
                serde_json::from_slice(&std::fs::read(f.unwrap().path()).unwrap()).unwrap();
            assert!(v.get("remote").is_none() && v.get("webviews").is_none());
            got.insert(v["windows"].to_string(), v["permissions"].to_string());
        }
        let want = BTreeMap::from([
            (
                r#"["prompt-*"]"#.to_owned(),
                r#"["allow-prompt-view","allow-prompt-submit","allow-close-window","allow-fit-window"]"#.to_owned(),
            ),
            (
                r#"["forget-*"]"#.to_owned(),
                r#"["allow-forget-view","allow-forget-confirm","allow-close-window","allow-fit-window"]"#.to_owned(),
            ),
            (
                r#"["move-*"]"#.to_owned(),
                r#"["allow-move-confirm","allow-move-quit","allow-fit-window"]"#.to_owned(),
            ),
            (
                r#"["result-*"]"#.to_owned(),
                r#"["allow-result-view","allow-close-window","allow-fit-window"]"#.to_owned(),
            ),
            (
                r#"["browser-*"]"#.to_owned(),
                r#"["allow-browser-view","allow-browser-action","allow-close-window","allow-fit-window"]"#.to_owned(),
            ),
            (
                r#"["status-*"]"#.to_owned(),
                r#"["allow-status-view","allow-status-action","allow-close-window","allow-fit-window"]"#.to_owned(),
            ),
            (
                r#"["about-*"]"#.to_owned(),
                r#"["allow-about-view","allow-about-site","allow-close-window","allow-fit-window"]"#.to_owned(),
            ),
            (
                r#"["settings-*"]"#.to_owned(),
                r#"["allow-settings-view","allow-settings-set","allow-settings-profiles","allow-profile-view","allow-profile-action","allow-profile-forget","allow-profile-delete","allow-profile-import","allow-import-connect","allow-updates-view","allow-updates-set","allow-updates-check","allow-updates-install","allow-updates-later","allow-cli-install","allow-about-view","allow-about-site","allow-close-window"]"#.to_owned(),
            ),
        ]);
        assert_eq!(got, want);
    }

    /// Prompt text comes from Gateways: pages never parse it as HTML, and the CSP allows no inline
    /// script.
    /// T51 (a): an opener that cannot start is an error (the page then shows the URL), not a
    /// silent no-op; one that starts is enough, whatever it does next.
    #[test]
    fn about_site_reports_missing_opener() {
        assert!(open_with("/nonexistent/xdg-open", SITE).is_err());
        assert!(open_with("/usr/bin/true", SITE).is_ok());
        let js = include_str!("../ui/about.js");
        assert!(
            js.contains("catch"),
            "about.js shows the URL when about_site fails"
        );
    }

    #[test]
    fn pages_render_text_only() {
        let ui = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let mut pages = 0;
        for f in std::fs::read_dir(ui).unwrap() {
            let path = f.unwrap().path();
            // Pages, scripts and styles; images (the header icon) hold no markup.
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default();
            if !["html", "js", "css"].contains(&ext) {
                continue;
            }
            pages += 1;
            let t = std::fs::read_to_string(&path).unwrap();
            let bad = [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "onclick=",
                // The CSP (default-src 'self') blocks data: URLs, CSS images included.
                "data:",
            ];
            for b in bad {
                assert!(!t.contains(b), "{b}");
            }
        }
        assert!(pages > 0, "no page read");
        // §C.lic: the app carries the non-affiliation note (T50).
        let about = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/about.html"),
        )
        .unwrap();
        for s in [
            "not affiliated",
            "Fortinet",
            "Palo Alto Networks",
            "OpenVPN Inc.",
        ] {
            assert!(about.contains(s), "about.html: {s}");
        }
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let csp = conf["app"]["security"]["csp"].as_str().unwrap();
        assert!(
            csp.starts_with("default-src 'self'") && !csp.contains("unsafe"),
            "{csp}"
        );
    }
}
