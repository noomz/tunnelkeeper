//! Prompt and "forget" windows: small local pages that reach the app only through the commands
//! below, which the app ACL grants to `prompt-*` and `forget-*` windows alone (§C.gui, V32).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use tokio::sync::{mpsc, oneshot};
use tunnelkeeper_api::wire::PromptId;

use crate::agent::Cmd;
use crate::form::{Submitted, View};
use crate::{saml, saml_window};

pub struct Windows {
    tx: mpsc::UnboundedSender<Cmd>,
    /// Window label → what it is about.
    prompts: Mutex<BTreeMap<String, PromptId>>,
    forgets: Mutex<BTreeMap<String, String>>,
    /// Result windows (T33): label → (title, text), for when a notification cannot be posted.
    results: Mutex<BTreeMap<String, (String, String)>>,
}

impl Windows {
    pub fn new(tx: mpsc::UnboundedSender<Cmd>) -> Self {
        Self {
            tx,
            prompts: Mutex::default(),
            forgets: Mutex::default(),
            results: Mutex::default(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn label(kind: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("{kind}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn open(app: &AppHandle, label: String, page: &'static str) {
    let app2 = app.clone();
    let r = app.run_on_main_thread(move || {
        let built = WebviewWindowBuilder::new(&app2, &label, WebviewUrl::App(page.into()))
            .title("Tunnelkeeper")
            .inner_size(420.0, 360.0)
            .center()
            .focused(true)
            .always_on_top(true)
            .incognito(true)
            // Local pages only, whatever happens inside one.
            .on_navigation(|u| u.scheme() == "tauri" || u.host_str() == Some("tauri.localhost"))
            .build();
        match built {
            Ok(w) => {
                let _ = w.set_focus();
            }
            Err(e) => eprintln!("window {label}: {e}"),
        }
    });
    if let Err(e) = r {
        eprintln!("window: {e}");
    }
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
    lock(&st.prompts).remove(label);
    lock(&st.forgets).remove(label);
    lock(&st.results).remove(label);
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

#[tauri::command]
pub fn close_window(window: WebviewWindow) {
    let _ = window.destroy();
}

#[cfg(test)]
mod tests {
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

    /// Only the prompt, forget, move and result windows get commands, and only their own; no core or
    /// plugin permission.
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
                r#"["allow-prompt-view","allow-prompt-submit","allow-close-window"]"#.to_owned(),
            ),
            (
                r#"["forget-*"]"#.to_owned(),
                r#"["allow-forget-view","allow-forget-confirm","allow-close-window"]"#.to_owned(),
            ),
            (
                r#"["move-*"]"#.to_owned(),
                r#"["allow-move-confirm","allow-move-quit"]"#.to_owned(),
            ),
            (
                r#"["result-*"]"#.to_owned(),
                r#"["allow-result-view","allow-close-window"]"#.to_owned(),
            ),
        ]);
        assert_eq!(got, want);
    }

    /// Prompt text comes from Gateways: pages never parse it as HTML, and the CSP allows no inline
    /// script.
    #[test]
    fn pages_render_text_only() {
        let ui = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        for f in std::fs::read_dir(ui).unwrap() {
            let t = std::fs::read_to_string(f.unwrap().path()).unwrap();
            let bad = [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "onclick=",
            ];
            for b in bad {
                assert!(!t.contains(b), "{b}");
            }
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
