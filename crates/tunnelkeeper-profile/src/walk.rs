//! Reads a TOML table key by key, so that every key nobody read is reported
//! as unknown and every error carries its path.

use std::collections::BTreeSet;
use std::fmt;
use std::ops::RangeInclusive;

use toml::{Table, Value};

/// One validation error: where (`ipsec.ike_proposals[1]`,
/// `openvpn.config:7`) and what. Displays as `path: msg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    pub path: String,
    pub msg: String,
}

impl Invalid {
    pub(crate) fn new(path: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            msg: msg.into(),
        }
    }
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.msg)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Errors(pub Vec<Invalid>);

impl Errors {
    pub fn add(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.0.push(Invalid::new(path, msg));
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub(crate) fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}

pub(crate) fn expected(what: &str, found: &Value) -> String {
    format!("expected {what}, found {}", found.type_str())
}

/// One table being read. Each getter marks its key as read; `finish`
/// reports the keys left over.
pub(crate) struct Fields<'a> {
    path: String,
    table: &'a Table,
    seen: BTreeSet<String>,
}

impl<'a> Fields<'a> {
    pub fn new(path: &str, table: &'a Table) -> Self {
        Self {
            path: path.to_owned(),
            table,
            seen: BTreeSet::new(),
        }
    }

    pub fn path(&self, key: &str) -> String {
        join(&self.path, key)
    }

    pub fn raw(&mut self, key: &str) -> Option<&'a Value> {
        let value = self.table.get(key)?;
        self.seen.insert(key.to_owned());
        Some(value)
    }

    pub fn str(&mut self, key: &str, errs: &mut Errors) -> Option<&'a str> {
        match self.raw(key)? {
            Value::String(s) => Some(s),
            v => {
                errs.add(self.path(key), expected("a string", v));
                None
            }
        }
    }

    pub fn required_str(&mut self, key: &str, errs: &mut Errors) -> Option<&'a str> {
        if !self.table.contains_key(key) {
            errs.add(self.path(key), "required");
            return None;
        }
        self.str(key, errs)
    }

    pub fn bool(&mut self, key: &str, errs: &mut Errors) -> Option<bool> {
        match self.raw(key)? {
            Value::Boolean(b) => Some(*b),
            v => {
                errs.add(self.path(key), expected("true or false", v));
                None
            }
        }
    }

    pub fn int(&mut self, key: &str, range: RangeInclusive<i64>, errs: &mut Errors) -> Option<i64> {
        match self.raw(key)? {
            Value::Integer(n) if range.contains(n) => Some(*n),
            Value::Integer(_) => {
                let msg = format!("must be from {} to {}", range.start(), range.end());
                errs.add(self.path(key), msg);
                None
            }
            v => {
                errs.add(self.path(key), expected("an integer", v));
                None
            }
        }
    }

    /// Each item with its own path (`key[i]`). Non-string items are errors.
    pub fn str_list(&mut self, key: &str, errs: &mut Errors) -> Option<Vec<(String, &'a str)>> {
        let path = self.path(key);
        match self.raw(key)? {
            Value::Array(items) => Some(
                items
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| match v {
                        Value::String(s) => Some((format!("{path}[{i}]"), s.as_str())),
                        v => {
                            errs.add(format!("{path}[{i}]"), expected("a string", v));
                            None
                        }
                    })
                    .collect(),
            ),
            v => {
                errs.add(path, expected("a list of strings", v));
                None
            }
        }
    }

    pub fn table(&mut self, key: &str, errs: &mut Errors) -> Option<&'a Table> {
        match self.raw(key)? {
            Value::Table(t) => Some(t),
            v => {
                errs.add(self.path(key), expected("a table", v));
                None
            }
        }
    }

    pub fn finish(self, errs: &mut Errors) {
        for key in self.table.keys().filter(|k| !self.seen.contains(*k)) {
            errs.add(join(&self.path, key), unknown_key(key));
        }
    }
}

/// Why a key is refused. Secrets, usernames, paths and raw options get a
/// reason (§C.profile "Forbidden in Profile"); anything else is unknown.
fn unknown_key(key: &str) -> &'static str {
    let k = key.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| k.contains(w));
    if matches!(k.as_str(), "username" | "user" | "login") {
        "not allowed: a username lives in the user's keychain or comes from the prompt"
    } else if has(&[
        "password", "passwd", "secret", "psk", "token", "cookie", "otp",
    ]) || matches!(k.as_str(), "key" | "cert" | "private_key" | "pkcs12")
    {
        "not allowed: secrets live in the user's keychain or come from the prompt"
    } else if k.ends_with("_file") || k.ends_with("_path") || matches!(k.as_str(), "file" | "path")
    {
        "not allowed: a Profile names no file paths"
    } else if has(&["args", "options", "extra", "passthrough", "raw"]) {
        "not allowed: a Profile passes no raw Engine options"
    } else {
        "unknown key"
    }
}
