//! macOS backend: generic-password items in the user's legacy login
//! keychain (no data-protection keychain, §C.secret), each with an ACL that
//! trusts the CLI and the GUI binary of the same bundle (I.keychain).
//!
//! The only module of this crate allowed `unsafe` (V10): Security framework
//! calls behind the safe [`Keychain`] API. The ACL calls are deprecated
//! with the file keychain; Apple offers no replacement for it.
#![allow(deprecated)]

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};

use objc2_core_foundation::{
    CFArray, CFBoolean, CFData, CFDictionary, CFRetained, CFString, CFType,
};
use objc2_security::{
    SecAccess, SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
    SecTrustedApplication, kSecAttrAccess, kSecAttrAccount, kSecAttrComment, kSecAttrLabel,
    kSecAttrService, kSecClass, kSecClassGenericPassword, kSecMatchLimit, kSecMatchLimitAll,
    kSecMatchLimitOne, kSecReturnAttributes, kSecReturnData, kSecValueData,
};
use zeroize::Zeroizing;

use crate::{Listed, Saved, Store, StoreError, listed, service};

/// Marks an item the Gateway rejected (I.keychain).
const STALE: &str = "stale";

const ITEM_NOT_FOUND: i32 = -25300;
/// Statuses that mean "no keychain to use right now", not a broken item:
/// user cancelled, auth failed, no such / no default keychain, not
/// available, interaction not allowed (e.g. over SSH).
const UNAVAILABLE: &[i32] = &[-128, -25293, -25294, -25291, -25307, -25308];

/// The user's login keychain. Calls block and may show a system dialog
/// (unlock prompt).
pub struct Keychain {
    /// Binaries the item ACL trusts.
    trusted: Vec<PathBuf>,
}

impl Keychain {
    pub fn new() -> Self {
        Self {
            trusted: trusted_binaries(),
        }
    }
}

impl Default for Keychain {
    fn default() -> Self {
        Self::new()
    }
}

/// This binary (resolved, as the CLI is reached through a symlink) and its
/// bundle sibling when present: `Contents/MacOS/tunnelkeeper` ↔
/// `Contents/MacOS/tunnelkeeper-gui` (§C.pkg).
fn trusted_binaries() -> Vec<PathBuf> {
    let Ok(me) = std::env::current_exe().and_then(std::fs::canonicalize) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(other) = sibling(&me).filter(|p| p.is_file()) {
        out.push(other);
    }
    out.insert(0, me);
    out
}

/// The other binary of the pair, by name.
pub(crate) fn sibling(me: &Path) -> Option<PathBuf> {
    let other = match me.file_name()?.as_bytes() {
        b"tunnelkeeper" => "tunnelkeeper-gui",
        b"tunnelkeeper-gui" => "tunnelkeeper",
        _ => return None,
    };
    Some(me.with_file_name(other))
}

type Dict = CFRetained<CFDictionary<CFString, CFType>>;

fn dict(pairs: &[(&CFString, &CFType)]) -> Dict {
    let keys: Vec<&CFString> = pairs.iter().map(|(k, _)| *k).collect();
    let values: Vec<&CFType> = pairs.iter().map(|(_, v)| *v).collect();
    CFDictionary::from_slices(&keys, &values)
}

fn check(status: i32, what: &str) -> Result<(), StoreError> {
    match status {
        0 => Ok(()),
        s if UNAVAILABLE.contains(&s) => {
            Err(StoreError::Unavailable(format!("{what}: OSStatus {s}")))
        }
        s => Err(StoreError::Other(format!("{what}: OSStatus {s}"))),
    }
}

/// Item class + service (+ account).
fn query(profile: &str, field: Option<&str>, extra: &[(&CFString, &CFType)]) -> Dict {
    let svc = CFString::from_str(&service(profile));
    let acct = field.map(CFString::from_str);
    // SAFETY: Security framework constants, valid for the process lifetime.
    let (class, gp, k_svc, k_acct) = unsafe {
        (
            kSecClass,
            kSecClassGenericPassword,
            kSecAttrService,
            kSecAttrAccount,
        )
    };
    let mut pairs: Vec<(&CFString, &CFType)> = vec![(class, gp), (k_svc, &svc)];
    if let Some(a) = &acct {
        pairs.push((k_acct, a));
    }
    pairs.extend_from_slice(extra);
    dict(&pairs)
}

/// SecItemCopyMatching; None when nothing matches.
fn copy_matching(q: &Dict) -> Result<Option<CFRetained<CFType>>, StoreError> {
    let mut out: *const CFType = ptr::null();
    // SAFETY: `q` is a CFDictionary of CFString keys; `out` is a valid
    // out-pointer.
    let status = unsafe { SecItemCopyMatching(q.as_opaque(), &mut out) };
    if status == ITEM_NOT_FOUND {
        return Ok(None);
    }
    check(status, "read")?;
    // SAFETY: a Copy function hands back a +1 reference we now own.
    Ok(NonNull::new(out.cast_mut()).map(|p| unsafe { CFRetained::from_raw(p) }))
}

fn delete(profile: &str, field: &str) -> Result<bool, StoreError> {
    let q = query(profile, Some(field), &[]);
    // SAFETY: `q` is a CFDictionary of CFString keys.
    let status = unsafe { SecItemDelete(q.as_opaque()) };
    if status == ITEM_NOT_FOUND {
        return Ok(false);
    }
    check(status, "delete")?;
    Ok(true)
}

/// ACL for a new item: the trusted binaries may read it without asking;
/// any other app needs the user's consent.
fn access(trusted: &[PathBuf], label: &str) -> Result<CFRetained<SecAccess>, StoreError> {
    let mut apps: Vec<CFRetained<SecTrustedApplication>> = Vec::new();
    for path in trusted {
        let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
            continue;
        };
        let mut app: *mut SecTrustedApplication = ptr::null_mut();
        // SAFETY: `c` is a NUL-terminated path; `app` a valid out-pointer.
        let status =
            unsafe { SecTrustedApplication::create_from_path(c.as_ptr(), NonNull::from(&mut app)) };
        if status == 0
            && let Some(p) = NonNull::new(app)
        {
            // SAFETY: a Create function hands back a +1 reference.
            apps.push(unsafe { CFRetained::from_raw(p) });
        }
    }
    let list = CFArray::from_retained_objects(&apps);
    let mut acc: *mut SecAccess = ptr::null_mut();
    // SAFETY: `list` is a CFArray of SecTrustedApplication; an empty or
    // missing list trusts only the caller. `acc` is a valid out-pointer.
    let status = unsafe {
        SecAccess::create(
            &CFString::from_str(label),
            (!apps.is_empty()).then(|| list.as_opaque()),
            NonNull::from(&mut acc),
        )
    };
    check(status, "access")?;
    let p = NonNull::new(acc).ok_or_else(|| StoreError::Other("access: null".into()))?;
    // SAFETY: a Create function hands back a +1 reference.
    Ok(unsafe { CFRetained::from_raw(p) })
}

fn string_of(d: &CFDictionary<CFString, CFType>, key: &CFString) -> Option<String> {
    d.get(key)?
        .downcast::<CFString>()
        .ok()
        .map(|s| s.to_string())
}

impl Store for Keychain {
    fn get(&self, profile: &str, field: &str) -> Result<Option<Saved>, StoreError> {
        let yes = CFBoolean::new(true);
        // SAFETY: Security framework constants.
        let (rd, ra, lim, one) = unsafe {
            (
                kSecReturnData,
                kSecReturnAttributes,
                kSecMatchLimit,
                kSecMatchLimitOne,
            )
        };
        let q = query(profile, Some(field), &[(rd, yes), (ra, yes), (lim, one)]);
        let Some(found) = copy_matching(&q)? else {
            return Ok(None);
        };
        let d = found
            .downcast::<CFDictionary>()
            .map_err(|_| StoreError::Other("read: not a dictionary".into()))?;
        // SAFETY: SecItemCopyMatching with kSecReturnAttributes returns a
        // dictionary keyed by CFString attribute names.
        let d: &CFDictionary<CFString, CFType> = unsafe { d.cast_unchecked() };
        // SAFETY: Security framework constants.
        let (k_data, k_comment) = unsafe { (kSecValueData, kSecAttrComment) };
        let data = d
            .get(k_data)
            .and_then(|v| v.downcast::<CFData>().ok())
            .ok_or_else(|| StoreError::Other("read: no data".into()))?;
        // SAFETY: `data` is ours and not mutated while borrowed.
        let bytes = unsafe { data.as_bytes_unchecked() };
        let value =
            std::str::from_utf8(bytes).map_err(|_| StoreError::Other("read: not UTF-8".into()))?;
        Ok(Some(Saved {
            value: Zeroizing::new(value.to_owned()),
            stale: string_of(d, k_comment).as_deref() == Some(STALE),
        }))
    }

    fn put(&self, profile: &str, field: &str, value: &str) -> Result<(), StoreError> {
        // Delete + add, never update: the new item gets a fresh ACL (a GUI
        // installed since is trusted) and no stale mark.
        delete(profile, field)?;
        let label = format!("tunnelkeeper: {profile} ({field})");
        let acl = access(&self.trusted, &label)?;
        let data = CFData::from_bytes(value.as_bytes());
        let lbl = CFString::from_str(&label);
        // SAFETY: Security framework constants.
        let (k_data, k_access, k_label) = unsafe { (kSecValueData, kSecAttrAccess, kSecAttrLabel) };
        let q = query(
            profile,
            Some(field),
            &[(k_data, &data), (k_access, &acl), (k_label, &lbl)],
        );
        // SAFETY: `q` is a CFDictionary of CFString keys; no result wanted.
        check(
            unsafe { SecItemAdd(q.as_opaque(), ptr::null_mut()) },
            "save",
        )
    }

    fn mark_stale(&self, profile: &str, field: &str) -> Result<(), StoreError> {
        let q = query(profile, Some(field), &[]);
        let stale = CFString::from_str(STALE);
        // SAFETY: Security framework constant.
        let set = dict(&[(unsafe { kSecAttrComment }, &stale)]);
        // SAFETY: both are CFDictionaries of CFString keys.
        let status = unsafe { SecItemUpdate(q.as_opaque(), set.as_opaque()) };
        if status == ITEM_NOT_FOUND {
            return Ok(());
        }
        check(status, "mark stale")
    }

    fn forget(&self, profile: &str) -> Result<usize, StoreError> {
        let mut n = 0;
        for (acct, _) in list(profile)? {
            if delete(profile, &acct)? {
                n += 1;
            }
        }
        Ok(n)
    }

    fn fields(&self, profile: &str) -> Result<Vec<Listed>, StoreError> {
        Ok(listed(list(profile)?))
    }
}

/// (account, stale) of every item of a Profile: attributes only, no
/// kSecReturnData, so no value is read and no access prompt shows.
fn list(profile: &str) -> Result<Vec<(String, bool)>, StoreError> {
    let yes = CFBoolean::new(true);
    // SAFETY: Security framework constants.
    let (ra, lim, all, k_acct, k_comment) = unsafe {
        (
            kSecReturnAttributes,
            kSecMatchLimit,
            kSecMatchLimitAll,
            kSecAttrAccount,
            kSecAttrComment,
        )
    };
    let q = query(profile, None, &[(ra, yes), (lim, all)]);
    let Some(found) = copy_matching(&q)? else {
        return Ok(Vec::new());
    };
    let list = found
        .downcast::<CFArray>()
        .map_err(|_| StoreError::Other("list: not an array".into()))?;
    // SAFETY: kSecMatchLimitAll + kSecReturnAttributes returns an array
    // of attribute dictionaries.
    let list: &CFArray<CFDictionary<CFString, CFType>> = unsafe { list.cast_unchecked() };
    Ok(list
        .to_vec()
        .iter()
        .filter_map(|d| {
            let acct = string_of(d, k_acct)?;
            Some((acct, string_of(d, k_comment).as_deref() == Some(STALE)))
        })
        .collect())
}

#[cfg(test)]
mod tests;
