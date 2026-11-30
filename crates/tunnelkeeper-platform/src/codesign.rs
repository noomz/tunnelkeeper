//! macOS code signatures for the Engine check (V12, §C.arch T22): the
//! Daemon's own signer, and an Engine's signer after a strict validity check.
//! The Daemon compares identifier and leaf certificate; this module only reads.

use std::path::Path;
use std::ptr::{self, NonNull};

use objc2_core_foundation::{CFArray, CFDictionary, CFRetained, CFString, CFType, CFURL};
use objc2_security::{
    SecCSFlags, SecCertificate, SecCode, SecStaticCode, kSecCSCheckAllArchitectures,
    kSecCSSigningInformation, kSecCSStrictValidate, kSecCodeInfoCertificates,
    kSecCodeInfoIdentifier,
};

/// Who signed a piece of code. Ad-hoc and linker signatures carry an
/// identifier but no certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub identifier: Option<String>,
    /// DER of the leaf certificate.
    pub leaf: Option<Vec<u8>>,
}

/// A Security framework call failed with `status` (`OSStatus`; e.g.
/// -67062 `errSecCSUnsigned`, -67030 `errSecCSSignatureFailed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodesignError {
    pub call: &'static str,
    pub status: i32,
}

impl std::fmt::Display for CodesignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: OSStatus {}", self.call, self.status)
    }
}

impl std::error::Error for CodesignError {}

fn ok(call: &'static str, status: i32) -> Result<(), CodesignError> {
    if status == 0 {
        Ok(())
    } else {
        Err(CodesignError { call, status })
    }
}

/// The signer of the running process.
pub fn own_signer() -> Result<Signer, CodesignError> {
    let mut code: *mut SecCode = ptr::null_mut();
    // SAFETY: `code` is a valid out pointer; on success it holds a +1 reference.
    ok("SecCodeCopySelf", unsafe {
        SecCode::copy_self(SecCSFlags::DefaultFlags, NonNull::from(&mut code))
    })?;
    let code = NonNull::new(code).ok_or(CodesignError {
        call: "SecCodeCopySelf",
        status: -1,
    })?;
    // SAFETY: +1 reference from a Copy call, released on drop.
    let code = unsafe { CFRetained::from_raw(code) };
    let mut static_code: *const SecStaticCode = ptr::null();
    // SAFETY: valid SecCode and out pointer; on success a +1 reference.
    ok("SecCodeCopyStaticCode", unsafe {
        code.copy_static_code(SecCSFlags::DefaultFlags, NonNull::from(&mut static_code))
    })?;
    let static_code = retain_static(static_code, "SecCodeCopyStaticCode")?;
    signer(&static_code)
}

/// Strict validity check of the code at `path` (all architectures), then
/// its signer. Unsigned or tampered code is an error.
pub fn verified_signer(path: &Path) -> Result<Signer, CodesignError> {
    let url = CFURL::from_file_path(path).ok_or(CodesignError {
        call: "CFURLCreateFromFileSystemRepresentation",
        status: -1,
    })?;
    let mut static_code: *const SecStaticCode = ptr::null();
    // SAFETY: valid CFURL and out pointer; on success a +1 reference.
    ok("SecStaticCodeCreateWithPath", unsafe {
        SecStaticCode::create_with_path(
            &url,
            SecCSFlags::DefaultFlags,
            NonNull::from(&mut static_code),
        )
    })?;
    let static_code = retain_static(static_code, "SecStaticCodeCreateWithPath")?;
    let flags = SecCSFlags(kSecCSStrictValidate | kSecCSCheckAllArchitectures);
    // SAFETY: valid SecStaticCode; no requirement.
    ok("SecStaticCodeCheckValidity", unsafe {
        static_code.check_validity(flags, None)
    })?;
    signer(&static_code)
}

fn retain_static(
    raw: *const SecStaticCode,
    call: &'static str,
) -> Result<CFRetained<SecStaticCode>, CodesignError> {
    let raw = NonNull::new(raw.cast_mut()).ok_or(CodesignError { call, status: -1 })?;
    // SAFETY: +1 reference from a Create/Copy call, released on drop.
    Ok(unsafe { CFRetained::from_raw(raw) })
}

fn signer(code: &SecStaticCode) -> Result<Signer, CodesignError> {
    let mut info: *const CFDictionary = ptr::null();
    // SAFETY: valid SecStaticCode and out pointer; on success a +1 reference.
    ok("SecCodeCopySigningInformation", unsafe {
        SecCode::copy_signing_information(
            code,
            SecCSFlags(kSecCSSigningInformation),
            NonNull::from(&mut info),
        )
    })?;
    let info = NonNull::new(info.cast_mut()).ok_or(CodesignError {
        call: "SecCodeCopySigningInformation",
        status: -1,
    })?;
    // SAFETY: +1 reference; the info dictionary has CFString keys.
    let info: CFRetained<CFDictionary<CFString, CFType>> =
        unsafe { CFRetained::cast_unchecked(CFRetained::from_raw(info)) };
    // SAFETY: framework constants, valid for the process lifetime.
    let (id_key, certs_key) = unsafe { (kSecCodeInfoIdentifier, kSecCodeInfoCertificates) };
    let identifier = info
        .get(id_key)
        .and_then(|v| v.downcast::<CFString>().ok())
        .map(|s| s.to_string());
    let leaf = info
        .get(certs_key)
        .and_then(|v| v.downcast::<CFArray>().ok())
        .and_then(|certs| {
            // SAFETY: kSecCodeInfoCertificates holds SecCertificateRefs.
            let certs: &CFArray<CFType> = unsafe { certs.cast_unchecked() };
            certs.get(0)
        })
        .and_then(|c| c.downcast::<SecCertificate>().ok())
        // SAFETY: valid SecCertificate.
        .map(|c| unsafe { c.data() }.to_vec());
    Ok(Signer { identifier, leaf })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_binary_has_identifier_and_leaf() {
        let s = verified_signer(Path::new("/bin/sleep")).unwrap();
        assert_eq!(s.identifier.as_deref(), Some("com.apple.sleep"));
        assert!(s.leaf.is_some_and(|der| der.len() > 100));
    }

    #[test]
    fn missing_file_is_an_error() {
        assert!(verified_signer(Path::new("/nonexistent/tk-engine")).is_err());
    }

    #[test]
    fn test_binary_has_no_leaf() {
        // cargo test binaries are linker-signed (ad-hoc): no certificate.
        assert_eq!(own_signer().unwrap().leaf, None);
    }
}
