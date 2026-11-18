//! `SMAppService` for the GUI bundle: the root LaunchDaemon and the main app as a login item (§C.arch, §C.gui).

use objc2::rc::Retained;
use objc2_foundation::NSString;
use objc2_service_management::{SMAppService, SMAppServiceStatus};

/// Which bundle service to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service<'a> {
    /// A LaunchDaemon plist in `Contents/Library/LaunchDaemons/`, by file name.
    Daemon { plist: &'a str },
    /// The calling app itself, launched at login.
    MainApp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
    Unknown(isize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError {
    pub code: isize,
    pub message: String,
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (code {})", self.message, self.code)
    }
}

impl std::error::Error for ServiceError {}

fn handle(service: Service<'_>) -> Retained<SMAppService> {
    // SAFETY: class constructors with a valid NSString; no preconditions beyond a code-signed bundle,
    // which register/status report as errors rather than UB.
    unsafe {
        match service {
            Service::Daemon { plist } => {
                SMAppService::daemonServiceWithPlistName(&NSString::from_str(plist))
            }
            Service::MainApp => SMAppService::mainAppService(),
        }
    }
}

fn to_error(err: Retained<objc2_foundation::NSError>) -> ServiceError {
    ServiceError {
        code: err.code(),
        message: err.localizedDescription().to_string(),
    }
}

pub fn status(service: Service<'_>) -> Status {
    // SAFETY: plain property read on a valid SMAppService.
    match unsafe { handle(service).status() } {
        SMAppServiceStatus::NotRegistered => Status::NotRegistered,
        SMAppServiceStatus::Enabled => Status::Enabled,
        SMAppServiceStatus::RequiresApproval => Status::RequiresApproval,
        SMAppServiceStatus::NotFound => Status::NotFound,
        other => Status::Unknown(other.0),
    }
}

pub fn register(service: Service<'_>) -> Result<(), ServiceError> {
    // SAFETY: synchronous call on a valid SMAppService; failure comes back as NSError.
    unsafe { handle(service).registerAndReturnError() }.map_err(to_error)
}

pub fn unregister(service: Service<'_>) -> Result<(), ServiceError> {
    // SAFETY: synchronous call on a valid SMAppService; failure comes back as NSError.
    unsafe { handle(service).unregisterAndReturnError() }.map_err(to_error)
}

/// Opens System Settings → Login Items, where the user approves the Daemon.
pub fn open_login_items_settings() {
    // SAFETY: class method with no arguments.
    unsafe { SMAppService::openSystemSettingsLoginItems() }
}
