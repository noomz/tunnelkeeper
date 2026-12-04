//! The GUI bundle on disk (T33, §C.gui): where a translocated app really lives, and moving files
//! to the Trash. Foundation + Security only; no AppKit (this crate links into the root Daemon).

use std::ffi::{CStr, c_void};
use std::path::{Path, PathBuf};

use objc2::rc::Retained;
use objc2_foundation::{NSFileManager, NSString, NSURL};

/// Path part App Translocation runs a quarantined app from.
const TRANSLOCATED: &str = "/AppTranslocation/";

type CreateOriginal =
    unsafe extern "C" fn(url: *const c_void, error: *mut *const c_void) -> *const c_void;

fn file_url(p: &Path) -> Retained<NSURL> {
    NSURL::fileURLWithPath(&NSString::from_str(&p.to_string_lossy()))
}

/// The bundle's original path when macOS runs it translocated; None when it is not, or when the
/// lookup is not available. `SecTranslocateCreateOriginalPathForURL` is exported by Security but
/// not in its public headers, so it is looked up at run time.
pub fn original_path(bundle: &Path) -> Option<PathBuf> {
    if !bundle.to_string_lossy().contains(TRANSLOCATED) {
        return None;
    }
    let name = c"SecTranslocateCreateOriginalPathForURL";
    // SAFETY: dlsym with RTLD_DEFAULT and a NUL-terminated name; Security is already loaded.
    let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, CStr::as_ptr(name)) };
    if sym.is_null() {
        return None;
    }
    // SAFETY: the symbol has this C signature (Security/SecTranslocate.h, macOS 10.12+).
    let create: CreateOriginal = unsafe { std::mem::transmute::<*mut c_void, CreateOriginal>(sym) };
    let url = file_url(bundle);
    // SAFETY: NSURL is toll-free bridged with CFURL; a null error out-pointer is allowed.
    let out = unsafe { create(Retained::as_ptr(&url).cast(), std::ptr::null_mut()) };
    if out.is_null() {
        return None;
    }
    // SAFETY: a "Create" function returns +1; Retained takes that reference over.
    let original = unsafe { Retained::from_raw(out.cast_mut().cast::<NSURL>()) }?;
    original.path().map(|p| PathBuf::from(p.to_string()))
}

/// Moves `path` to the user's Trash.
pub fn trash(path: &Path) -> Result<(), String> {
    NSFileManager::defaultManager()
        .trashItemAtURL_resultingItemURL_error(&file_url(path), None)
        .map_err(|e| e.localizedDescription().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_translocated_has_no_original() {
        assert_eq!(
            original_path(Path::new("/Applications/Tunnelkeeper.app")),
            None
        );
    }

    #[test]
    fn trash_reports_a_missing_file() {
        // Error path only: a passing case would fill the user's Trash on every run.
        let e = trash(Path::new("/nonexistent/tunnelkeeper-trash-test")).unwrap_err();
        assert!(!e.is_empty());
    }
}
