//! T4 spike: drive `SMAppService` from the signed bundle without the menu.
//! `tunnelkeeper-gui probe status | register <daemon|app> | unregister <daemon|app> | open-settings`

#[cfg(target_os = "macos")]
pub fn run(args: &[String]) -> i32 {
    use tunnelkeeper_platform::macos_service::{self as sm, Service};

    const DAEMON: Service<'static> = Service::Daemon {
        plist: "space.noomz.tunnelkeeper.daemon.plist",
    };
    let target = |name: Option<&String>| match name.map(String::as_str) {
        Some("daemon") => Some(DAEMON),
        Some("app") => Some(Service::MainApp),
        _ => None,
    };
    let report = |label: &str, r: Result<(), sm::ServiceError>| match r {
        Ok(()) => {
            println!("{label}: ok");
            0
        }
        Err(e) => {
            println!("{label}: error {e}");
            1
        }
    };

    match (args.first().map(String::as_str), target(args.get(1))) {
        (Some("status"), _) => {
            println!("daemon: {:?}", sm::status(DAEMON));
            println!("app: {:?}", sm::status(Service::MainApp));
            0
        }
        (Some("register"), Some(s)) => report("register", sm::register(s)),
        (Some("unregister"), Some(s)) => report("unregister", sm::unregister(s)),
        (Some("open-settings"), _) => {
            sm::open_login_items_settings();
            0
        }
        _ => {
            eprintln!(
                "usage: tunnelkeeper-gui probe status | register <daemon|app> | unregister <daemon|app> | open-settings"
            );
            2
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub fn run(_args: &[String]) -> i32 {
    eprintln!("probe: macOS only");
    2
}
