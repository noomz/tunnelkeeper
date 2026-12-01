//! The CLI's side of saved credentials (§C.secret, I.keychain): which
//! store, `forget <profile>`, and the yes/no questions around saving.

use std::process::ExitCode;

use tunnelkeeper_keychain::Store;

/// `off` turns saved credentials off (tests, scripts that must never
/// touch a keychain). Debug builds also take `file:<path>`: a plaintext
/// JSON store for the CLI's own end-to-end tests, never in a release build.
pub const ENV: &str = "TUNNELKEEPER_KEYCHAIN";

/// The store to use, or None when switched off. A value this build does
/// not know (a typo, `file:` in a release build) switches it off too: a
/// run meant for a stand-in store never writes the real keychain.
pub fn store() -> Option<Box<dyn Store>> {
    let Some(v) = std::env::var_os(ENV) else {
        return Some(tunnelkeeper_keychain::user_store());
    };
    let v = v.to_string_lossy();
    if v == "off" {
        return None;
    }
    #[cfg(debug_assertions)]
    if let Some(path) = v.strip_prefix("file:") {
        return Some(Box::new(file_store::FileStore::new(path.into())));
    }
    eprintln!("tunnelkeeper: {ENV}={v:?} is not `off`; saved credentials are switched off");
    None
}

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

#[cfg(debug_assertions)]
mod file_store {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use tunnelkeeper_keychain::{Saved, Store, StoreError};
    use zeroize::Zeroizing;

    /// `{"<profile>/<field>": {"value": "...", "stale": false}}`. Debug
    /// builds only (see [`super::ENV`]); plaintext by design.
    pub struct FileStore {
        path: PathBuf,
    }

    type Items = BTreeMap<String, serde_json::Value>;

    impl FileStore {
        pub fn new(path: PathBuf) -> Self {
            Self { path }
        }

        fn load(&self) -> Result<Items, StoreError> {
            match std::fs::read(&self.path) {
                Ok(b) => serde_json::from_slice(&b).map_err(|e| StoreError::Other(e.to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Items::new()),
                Err(e) => Err(StoreError::Unavailable(e.to_string())),
            }
        }

        fn save(&self, items: &Items) -> Result<(), StoreError> {
            let b =
                serde_json::to_vec_pretty(items).map_err(|e| StoreError::Other(e.to_string()))?;
            std::fs::write(&self.path, b).map_err(|e| StoreError::Other(e.to_string()))
        }
    }

    fn key(p: &str, f: &str) -> String {
        format!("{p}/{f}")
    }

    impl Store for FileStore {
        fn get(&self, profile: &str, field: &str) -> Result<Option<Saved>, StoreError> {
            let items = self.load()?;
            Ok(items.get(&key(profile, field)).map(|v| Saved {
                value: Zeroizing::new(v["value"].as_str().unwrap_or_default().to_owned()),
                stale: v["stale"].as_bool().unwrap_or(false),
            }))
        }

        fn put(&self, profile: &str, field: &str, value: &str) -> Result<(), StoreError> {
            let mut items = self.load()?;
            items.insert(
                key(profile, field),
                serde_json::json!({ "value": value, "stale": false }),
            );
            self.save(&items)
        }

        fn mark_stale(&self, profile: &str, field: &str) -> Result<(), StoreError> {
            let mut items = self.load()?;
            if let Some(v) = items.get_mut(&key(profile, field)) {
                v["stale"] = serde_json::Value::Bool(true);
            }
            self.save(&items)
        }

        fn forget(&self, profile: &str) -> Result<usize, StoreError> {
            let mut items = self.load()?;
            let before = items.len();
            let prefix = format!("{profile}/");
            items.retain(|k, _| !k.starts_with(&prefix));
            self.save(&items)?;
            Ok(before - items.len())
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
