#![forbid(unsafe_code)]
fn main() {
    // Listing the commands puts them under the app ACL: without a capability no window may call one.
    let commands = tauri_build::AppManifest::new().commands(&[
        "prompt_view",
        "prompt_submit",
        "forget_view",
        "forget_confirm",
        "close_window",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands))
        .expect("tauri build failed");
}
