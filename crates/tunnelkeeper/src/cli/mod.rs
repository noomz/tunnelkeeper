//! CLI Client of the Daemon API (I.cli, §C.api CLI line).
//!
//! Each command opens its own connection. Output that scripts read (Tunnel
//! id, `status`, `profile show`, `--print`) goes to stdout; progress,
//! prompts and errors go to stderr.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod connect;
mod edit;
mod keychain;
mod profile;
mod reach;
mod status;
mod term;
mod uninstall;

/// Overrides the Daemon socket path. For tests and development; the CLI
/// runs unprivileged, so pointing it elsewhere grants nothing.
const SOCKET_ENV: &str = "TUNNELKEEPER_SOCKET";

#[derive(Parser)]
#[command(
    name = "tunnelkeeper",
    version,
    about = "VPN agent: CLI Client of the tunnelkeeper Daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a Tunnel and answer its prompts. Exits once it is up; Ctrl-C detaches.
    Connect {
        profile: String,
        /// Save what you type in your keychain once the Tunnel is up, without asking.
        #[arg(long, conflicts_with = "no_save")]
        save: bool,
        /// Do not save what you type this time.
        #[arg(long)]
        no_save: bool,
    },
    /// Stop a Tunnel (also cancels one still connecting).
    Disconnect { tunnel: String },
    /// List Tunnels.
    Status {
        /// Print the snapshot's `tunnels` array as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Manage Profiles.
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Remove this user's saved credentials for a Profile from the keychain.
    Forget { profile: String },
    /// macOS: disconnect every Tunnel, then unregister the Daemon. Keeps Profiles and saved credentials.
    Uninstall,
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// List Profiles.
    List,
    /// Print a Profile's TOML.
    Show { name: String },
    /// Add a Profile: a GlobalProtect portal, or a TOML file.
    Add {
        name: String,
        /// Only `globalprotect`; other protocols come from `--file` or `profile import`.
        #[arg(long, requires = "portal", conflicts_with = "file")]
        protocol: Option<String>,
        /// GlobalProtect portal: host or https:// URL.
        #[arg(long, requires = "protocol")]
        portal: Option<String>,
        /// GlobalProtect gateway to pin (else openconnect's first).
        #[arg(long, requires = "protocol")]
        gateway: Option<String>,
        /// Send a HIP report (GlobalProtect).
        #[arg(long, requires = "protocol")]
        hip: bool,
        /// Profile TOML to add as-is.
        #[arg(long, required_unless_present = "protocol")]
        file: Option<PathBuf>,
    },
    /// Edit a Profile in $VISUAL / $EDITOR, checked before it is saved.
    Edit { name: String },
    /// Delete a Profile.
    Delete { name: String },
    /// Check a Profile TOML file without the Daemon.
    Validate { file: PathBuf },
    /// Import .ovpn, FortiClient vpn.plist or FortiClient XML.
    Import {
        file: PathBuf,
        /// Profile name (only when the file holds one connection).
        #[arg(long)]
        name: Option<String>,
        /// Print the TOML only; nothing is sent to the Daemon.
        #[arg(long, conflicts_with_all = ["connect", "no_connect"])]
        print: bool,
        /// Connect right after importing; credentials the file holds are saved once it is up.
        #[arg(long, conflicts_with = "no_connect")]
        connect: bool,
        /// Do not connect (or ask to) after importing.
        #[arg(long)]
        no_connect: bool,
    },
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tunnelkeeper: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(run(cli.command));
    term::restore();
    code
}

/// `--x` / `--no-x` → Some(true) / Some(false); neither → None (ask).
fn flag(yes: bool, no: bool) -> Option<bool> {
    match (yes, no) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    }
}

fn socket() -> PathBuf {
    std::env::var_os(SOCKET_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(tunnelkeeper_api::client::SOCKET_PATH))
}

async fn run(cmd: Cmd) -> ExitCode {
    let socket = socket();
    match cmd {
        Cmd::Connect {
            profile,
            save,
            no_save,
        } => {
            let opts = connect::Options {
                save: flag(save, no_save),
                offers: Vec::new(),
            };
            connect::connect(&socket, profile, opts).await
        }
        Cmd::Forget { profile } => keychain::forget(&profile),
        Cmd::Disconnect { tunnel } => status::disconnect(&socket, tunnel).await,
        Cmd::Status { json } => status::status(&socket, json).await,
        Cmd::Uninstall => uninstall::uninstall(&socket).await,
        Cmd::Profile(p) => match p {
            ProfileCmd::List => profile::list(&socket).await,
            ProfileCmd::Show { name } => profile::show(&socket, name).await,
            ProfileCmd::Delete { name } => profile::delete(&socket, name).await,
            ProfileCmd::Validate { file } => profile::validate_file(&file),
            ProfileCmd::Edit { name } => edit::edit(&socket, name).await,
            ProfileCmd::Import {
                file,
                name,
                print,
                connect,
                no_connect,
            } => profile::import(&socket, &file, name, print, flag(connect, no_connect)).await,
            ProfileCmd::Add {
                name,
                protocol,
                portal,
                gateway,
                hip,
                file,
            } => {
                let toml = match (protocol, file) {
                    (Some(p), _) if p == "globalprotect" => {
                        let Some(portal) = portal else {
                            eprintln!("tunnelkeeper: --portal is required");
                            return ExitCode::from(2);
                        };
                        profile::gp_toml(&portal, gateway.as_deref(), hip)
                    }
                    (Some(p), _) => {
                        eprintln!(
                            "tunnelkeeper: profile add --protocol supports only globalprotect (got {p:?}); use --file or profile import"
                        );
                        return ExitCode::from(2);
                    }
                    (None, Some(file)) => match std::fs::read_to_string(&file) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("tunnelkeeper: {}: {e}", file.display());
                            return ExitCode::FAILURE;
                        }
                    },
                    (None, None) => {
                        eprintln!(
                            "tunnelkeeper: give --protocol globalprotect --portal URL, or --file"
                        );
                        return ExitCode::from(2);
                    }
                };
                profile::add(&socket, name, toml).await
            }
        },
    }
}
