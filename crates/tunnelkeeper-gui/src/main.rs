//! Tray/menubar GUI Client.
// V10: unsafe only in `macos_webview` (WebKit hooks of the SAML window, T32).
#![deny(unsafe_code)]

mod agent;
mod autostart;
mod browser;
mod deeplink;
mod form;
#[cfg(any(target_os = "macos", test))]
mod lifecycle;
#[cfg(target_os = "linux")]
mod linux_webview;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_webview;
mod model;
mod probe;
mod saml;
mod saml_window;
mod settings;
mod status;
mod tray;
mod updates;
mod windows;

use std::path::PathBuf;
use std::sync::Arc;

use tauri::{Manager, RunEvent};
use tauri_plugin_deep_link::DeepLinkExt;
use tokio::sync::mpsc;
use tunnelkeeper_api::client::SOCKET_PATH;

/// Overrides the Daemon socket path, as in the CLI. For tests and development.
const SOCKET_ENV: &str = "TUNNELKEEPER_SOCKET";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("probe") {
        std::process::exit(probe::run(&args[1..]));
    }

    tauri::Builder::default()
        // Linux: the OS opens a URL by starting a second process with the URL as argv[1];
        // single-instance hands it to the running GUI (deep-link feature) and the second one exits.
        .plugin(tauri_plugin_single_instance::init(|_app, _argv, _cwd| {}))
        .plugin(tauri_plugin_deep_link::init())
        .setup(|app| {
            let handle = app.handle().clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    deeplink::record(&handle, url.as_str());
                    // V46: the agent binds it to the waiting browser login, or drops it.
                    if let Some(p) = deeplink::callback_payload(url.as_str())
                        && !windows::try_send(&handle, agent::Cmd::Callback(p))
                    {
                        eprintln!("deeplink: callback dropped, GUI not ready");
                    }
                }
            });
            // Linux cold start: the URL came in argv before this handler existed. This GUI has no
            // browser login waiting, so a callback there is dropped (V46), and the process
            // re-execs without argv: the cookie leaves /proc/<pid>/cmdline.
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                let mut callback = false;
                for url in urls {
                    deeplink::record(app.handle(), url.as_str());
                    callback |= deeplink::callback_payload(url.as_str()).is_some();
                }
                #[cfg(target_os = "linux")]
                if callback {
                    eprintln!("deeplink: callback at cold start dropped; re-exec without argv");
                    let e = deeplink::reexec_without_argv();
                    eprintln!("deeplink: re-exec failed: {e}");
                }
                #[cfg(not(target_os = "linux"))]
                let _ = callback;
            }
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            let (tx, rx) = mpsc::unbounded_channel();
            let data_dir = app.path().app_data_dir().ok();
            let prefs = data_dir
                .as_deref()
                .map(settings::Prefs::load)
                .unwrap_or_default();
            // The Profiles that were up before an update (T61): connected once the Daemon answers.
            let reconnect = data_dir.as_deref().map(updates::take).unwrap_or_default();
            if !reconnect.is_empty() {
                let _ = tx.send(agent::Cmd::ReconnectAfter(reconnect));
            }
            let socket = std::env::var_os(SOCKET_ENV)
                .map_or_else(|| PathBuf::from(SOCKET_PATH), PathBuf::from);
            app.manage(windows::Windows::new(tx.clone(), data_dir, prefs));
            if let Ok(dir) = app.path().app_data_dir()
                && let Err(e) = autostart::first_run(&dir)
            {
                eprintln!("start at login: {e}");
            }
            #[cfg(target_os = "macos")]
            {
                let lc = lifecycle::Lifecycle::new(app.path().app_data_dir().ok());
                if lc.misplaced() {
                    windows::open_move(app.handle());
                } else {
                    // SMAppService calls block: off the main thread.
                    let h = app.handle().clone();
                    std::thread::spawn(move || lifecycle::state(&h).start());
                }
                app.manage(lc);
            }
            #[cfg(target_os = "macos")]
            updates::app::start(app.handle(), socket.clone());
            #[cfg(target_os = "linux")]
            updates::linux::spawn(app.handle().clone());
            tray::build(app.handle(), tx.clone())?;
            let ui = tray::TauriUi(app.handle().clone());
            let agent = agent::Agent::new(socket, ui, Arc::new(tunnelkeeper_keychain::store), tx)
                .with_prefs(prefs);
            tauri::async_runtime::spawn(agent.run(rx));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            windows::prompt_view,
            windows::prompt_submit,
            windows::browser_view,
            windows::browser_action,
            windows::forget_view,
            windows::forget_confirm,
            windows::move_confirm,
            windows::move_quit,
            windows::result_view,
            windows::status_view,
            windows::status_action,
            windows::settings_view,
            windows::settings_set,
            windows::settings_profiles,
            windows::profile_view,
            windows::profile_action,
            windows::profile_forget,
            windows::profile_delete,
            windows::profile_import,
            windows::import_connect,
            windows::cli_install,
            windows::about_view,
            windows::about_site,
            windows::close_window,
            windows::fit_window,
            updates::app::updates_view,
            updates::app::updates_set,
            updates::app::updates_check,
            updates::app::updates_install,
            updates::app::updates_later,
        ])
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                windows::closed(window.app_handle(), window.label());
            }
        })
        .build(tauri::generate_context!())
        .expect("tauri runtime failed")
        .run(|app, event| match event {
            #[cfg(target_os = "macos")]
            RunEvent::Ready => tray::ask_notifications(),
            // A menubar app outlives its last window; only Quit ends it.
            // …and an update Sparkle installs (T61).
            RunEvent::ExitRequested {
                code: None, api, ..
            } if !updates::app::exiting() => api.prevent_exit(),
            // Quit: an update armed to install at quit is cancelled first (B12).
            RunEvent::ExitRequested { .. } | RunEvent::Exit => updates::app::before_exit(app),
            _ => {}
        });
}
