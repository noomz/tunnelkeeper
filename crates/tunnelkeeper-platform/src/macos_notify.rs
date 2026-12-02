//! Desktop notifications from the GUI bundle: `UNUserNotificationCenter` (§C.gui T31).

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotificationRequest,
    UNUserNotificationCenter,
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
        .addNotificationRequest_withCompletionHandler(&request, None);
    Ok(())
}
