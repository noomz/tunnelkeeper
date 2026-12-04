//! Desktop notifications from the GUI bundle: `UNUserNotificationCenter` (§C.gui T31).

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent,
    UNNotificationRequest, UNNotificationSetting, UNNotificationSettings, UNUserNotificationCenter,
};

/// Only a process inside an app bundle may ask for the notification centre: outside one
/// `currentNotificationCenter` raises an Objective-C exception.
fn in_bundle() -> bool {
    NSBundle::mainBundle().bundleIdentifier().is_some()
}

const NO_BUNDLE: &str = "notifications need the app bundle";

/// Asks the user for permission once; later calls return the earlier choice. `done` gets whether
/// notifications are allowed, on another thread.
pub fn request_permission(done: impl Fn(Result<bool, String>) + Send + 'static) {
    if !in_bundle() {
        done(Err(NO_BUNDLE.into()));
        return;
    }
    let handler = RcBlock::new(move |granted: Bool, error: *mut NSError| {
        // SAFETY: the callback gets a valid NSError or nil.
        match unsafe { error.as_ref() } {
            Some(e) => done(Err(e.localizedDescription().to_string())),
            None => done(Ok(granted.as_bool())),
        }
    });
    let center = UNUserNotificationCenter::currentNotificationCenter();
    center
        .requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &handler);
}

/// Posts one notification; a second one with the same `id` replaces it.
pub fn notify(id: &str, title: &str, body: &str) -> Result<(), String> {
    post(id, title, body, None)
}

/// As [`notify`], and `done` learns, on another thread, whether the user will see it. Turned
/// off in System Settings, macOS still accepts a post without error (T33 run), so the app's
/// settings decide: authorized and alerts on, else Err and nothing is posted. For results the
/// user waits for (T33).
pub fn notify_then(
    id: &str,
    title: &str,
    body: &str,
    done: impl Fn(Result<(), String>) + Send + Sync + 'static,
) {
    if !in_bundle() {
        done(Err(NO_BUNDLE.into()));
        return;
    }
    let (id, title, body) = (id.to_owned(), title.to_owned(), body.to_owned());
    let done = std::sync::Arc::new(done);
    let settings = RcBlock::new(move |s: std::ptr::NonNull<UNNotificationSettings>| {
        // SAFETY: the callback gets a valid settings object.
        let s = unsafe { s.as_ref() };
        let status = s.authorizationStatus();
        let authorized = [
            UNAuthorizationStatus::Authorized,
            UNAuthorizationStatus::Provisional,
            UNAuthorizationStatus::Ephemeral,
        ]
        .contains(&status);
        if !authorized || s.alertSetting() != UNNotificationSetting::Enabled {
            done(Err("notifications are turned off for Tunnelkeeper".into()));
            return;
        }
        let later = done.clone();
        let handler = RcBlock::new(move |error: *mut NSError| {
            // SAFETY: the callback gets a valid NSError or nil.
            match unsafe { error.as_ref() } {
                Some(e) => later(Err(e.localizedDescription().to_string())),
                None => later(Ok(())),
            }
        });
        if let Err(e) = post(&id, &title, &body, Some(&handler)) {
            done(Err(e));
        }
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .getNotificationSettingsWithCompletionHandler(&settings);
}

fn post(
    id: &str,
    title: &str,
    body: &str,
    handler: Option<&block2::DynBlock<dyn Fn(*mut NSError)>>,
) -> Result<(), String> {
    if !in_bundle() {
        return Err(NO_BUNDLE.into());
    }
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(body));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(id),
        &content,
        None,
    );
    UNUserNotificationCenter::currentNotificationCenter()
        .addNotificationRequest_withCompletionHandler(&request, handler);
    Ok(())
}
