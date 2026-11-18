//! Single binary: `daemon run` is the launchd/systemd entry; every other subcommand is a CLI Client of the Daemon API.
#![forbid(unsafe_code)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        // Blocks so launchd/systemd KeepAlive does not respawn it; Daemon logic lands with T9-T12.
        ["daemon", "run"] => loop {
            std::thread::park();
        },
        _ => {
            eprintln!("tunnelkeeper: not implemented yet");
            std::process::exit(2);
        }
    }
}
