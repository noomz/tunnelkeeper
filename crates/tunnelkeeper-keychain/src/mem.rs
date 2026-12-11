use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::{Listed, Saved, Store, StoreError, listed};

/// In-memory [`Store`] for tests. Clones share items. `fail` makes every
/// call return [`StoreError::Unavailable`].
#[derive(Clone, Default)]
pub struct MemStore {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    items: BTreeMap<(String, String), (Zeroizing<String>, bool)>,
    fail: bool,
    puts: usize,
}

impl MemStore {
    pub fn set_unavailable(&self, fail: bool) {
        self.inner.lock().unwrap().fail = fail;
    }

    /// Current items as (profile, field, value, stale).
    pub fn items(&self) -> Vec<(String, String, String, bool)> {
        let g = self.inner.lock().unwrap();
        g.items
            .iter()
            .map(|((p, f), (v, s))| (p.clone(), f.clone(), v.to_string(), *s))
            .collect()
    }

    /// Number of successful `put` calls.
    pub fn puts(&self) -> usize {
        self.inner.lock().unwrap().puts
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> Result<T, StoreError> {
        let mut g = self.inner.lock().unwrap();
        if g.fail {
            return Err(StoreError::Unavailable("fake".into()));
        }
        Ok(f(&mut g))
    }
}

fn key(p: &str, f: &str) -> (String, String) {
    (p.to_owned(), f.to_owned())
}

impl Store for MemStore {
    fn get(&self, profile: &str, field: &str) -> Result<Option<Saved>, StoreError> {
        self.with(|g| {
            g.items.get(&key(profile, field)).map(|(v, s)| Saved {
                value: v.clone(),
                stale: *s,
            })
        })
    }

    fn put(&self, profile: &str, field: &str, value: &str) -> Result<(), StoreError> {
        self.with(|g| {
            g.items.insert(
                key(profile, field),
                (Zeroizing::new(value.to_owned()), false),
            );
            g.puts += 1;
        })
    }

    fn mark_stale(&self, profile: &str, field: &str) -> Result<(), StoreError> {
        self.with(|g| {
            if let Some(item) = g.items.get_mut(&key(profile, field)) {
                item.1 = true;
            }
        })
    }

    fn forget(&self, profile: &str) -> Result<usize, StoreError> {
        self.with(|g| {
            let before = g.items.len();
            g.items.retain(|(p, _), _| p != profile);
            before - g.items.len()
        })
    }

    fn fields(&self, profile: &str) -> Result<Vec<Listed>, StoreError> {
        self.with(|g| {
            listed(
                g.items
                    .iter()
                    .filter(|((p, _), _)| p == profile)
                    .map(|((_, f), (_, s))| (f.clone(), *s)),
            )
        })
    }
}
