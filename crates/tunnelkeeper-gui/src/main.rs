//! Tray/menubar GUI Client.
#![forbid(unsafe_code)]

mod deeplink;
mod probe;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri_plugin_deep_link::DeepLinkExt;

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
                }
            });
            // Linux cold start: the URL came in argv before this handler existed.
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                for url in urls {
                    deeplink::record(app.handle(), url.as_str());
                }
            }
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            let quit = MenuItem::with_id(app, "quit", "Quit Tunnelkeeper", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&quit])?;
            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, event| {
                    if event.id.as_ref() == "quit" {
                        app.exit(0);
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("tauri runtime failed");
}
