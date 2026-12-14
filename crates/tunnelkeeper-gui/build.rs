#![forbid(unsafe_code)]
fn main() {
    // Listing the commands puts them under the app ACL: without a capability no window may call one.
    let commands = tauri_build::AppManifest::new().commands(&[
        "prompt_view",
        "prompt_submit",
        "browser_view",
        "browser_action",
        "forget_view",
        "forget_confirm",
        "move_confirm",
        "move_quit",
        "result_view",
        "status_view",
        "status_action",
        "settings_view",
        "settings_set",
        "settings_profiles",
        "profile_view",
        "profile_action",
        "profile_forget",
        "profile_delete",
        "profile_import",
        "import_connect",
        "cli_install",
        "about_view",
        "about_site",
        "close_window",
        "fit_window",
        "updates_view",
        "updates_set",
        "updates_check",
        "updates_install",
        "updates_later",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands))
        .expect("tauri build failed");
}
