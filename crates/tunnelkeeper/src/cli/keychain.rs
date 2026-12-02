//! The CLI's side of saved credentials (§C.secret, I.keychain): which
//! store, `forget <profile>`, and the yes/no questions around saving.

use std::process::ExitCode;

pub use tunnelkeeper_keychain::{ENV, store};

/// Where items go, for messages.
pub fn name() -> &'static str {
    tunnelkeeper_keychain::STORE_NAME
}

/// `y`/`yes`/empty (the default) → true, `n`/`no` → false.
pub fn yes_no(answer: &str) -> Option<bool> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "" | "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

/// `forget <profile>`: deletes this user's saved items for a Profile.
pub fn forget(profile: &str) -> ExitCode {
    if let Err(e) = tunnelkeeper_profile::validate_name(profile) {
        eprintln!("tunnelkeeper: {profile}: {e}");
        return ExitCode::from(2);
    }
    let Some(store) = store() else {
        eprintln!("tunnelkeeper: saved credentials are switched off ({ENV}=off)");
        return ExitCode::FAILURE;
    };
    match tokio::task::block_in_place(|| store.forget(profile)) {
        Ok(0) => {
            eprintln!("{profile}: nothing saved");
            ExitCode::SUCCESS
        }
        Ok(n) => {
            eprintln!(
                "{profile}: removed {n} saved credential(s) from your {}",
                name()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tunnelkeeper: {profile}: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn yes_no_defaults_to_yes() {
        use super::yes_no;
        for a in ["", " ", "y", "Y", "yes", "YES "] {
            assert_eq!(yes_no(a), Some(true), "{a:?}");
        }
        for a in ["n", "N", "no", " No"] {
            assert_eq!(yes_no(a), Some(false), "{a:?}");
        }
        assert_eq!(yes_no("maybe"), None);
    }
}
