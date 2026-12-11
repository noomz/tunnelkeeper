//! Desktop notifications from the GUI bundle: `UNUserNotificationCenter` (§C.gui T31, T55).

use std::path::Path;
use std::sync::OnceLock;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AllocAnyThread, define_class, msg_send};
use objc2_foundation::{NSArray, NSBundle, NSError, NSSet, NSString, NSURL};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent, UNNotification,
    UNNotificationAction, UNNotificationActionOptions, UNNotificationAttachment,
    UNNotificationCategory, UNNotificationCategoryOptions, UNNotificationDefaultActionIdentifier,
    UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationResponse,
    UNNotificationSetting, UNNotificationSettings, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};

/// One notification as the GUI wants it shown.
#[derive(Debug, Clone, Copy, Default)]
pub struct Post<'a> {
    pub title: &'a str,
    pub subtitle: Option<&'a str>,
    pub body: &'a str,
    /// A PNG shown as the attachment thumbnail. macOS moves the file into its own store, so
    /// pass a fresh copy each time.
    pub image: Option<&'a Path>,
    /// A category set with [`set_categories`]: its buttons.
    pub category: Option<&'a str>,
    /// Comes back with a click (`on_action`).
    pub subject: Option<&'a str>,
}

/// A click: the action id (`"default"` for the notification itself) and the post's subject.
type ActionFn = dyn Fn(String, String) + Send + Sync;
static ON_ACTION: OnceLock<Box<ActionFn>> = OnceLock::new();

/// The request id is `<id>:<subject>`, so a click needs no user-info dictionary.
const SUBJECT_SEP: char = ':';

define_class!(
    // SAFETY: NSObject has no subclassing requirements; no ivars, no Drop.
    #[unsafe(super(NSObject))]
    #[name = "TKNotificationDelegate"]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        /// Banner and list even while the app is frontmost (a window of ours has focus).
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            _n: &UNNotification,
            done: &block2::DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            done.call((
                UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List,
            ));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(
            &self,
            _center: &UNUserNotificationCenter,
            response: &UNNotificationResponse,
            done: &block2::DynBlock<dyn Fn()>,
        ) {
            let id = response.notification().request().identifier().to_string();
            let action = response.actionIdentifier();
            // SAFETY: an extern static NSString of the framework.
            let default = unsafe { UNNotificationDefaultActionIdentifier };
            let action = if action.isEqualToString(default) {
                "default".to_owned()
            } else {
                action.to_string()
            };
            if let (Some((_, subject)), Some(f)) = (id.split_once(SUBJECT_SEP), ON_ACTION.get()) {
                f(action, subject.to_owned());
            }
            done.call(());
        }
    }
);

/// Becomes the notification centre's delegate: clicks reach `f`, on another thread. Call once,
/// after the app finished launching (as for the permission); later calls change nothing.
pub fn on_action(f: impl Fn(String, String) + Send + Sync + 'static) {
    if !in_bundle() || ON_ACTION.set(Box::new(f)).is_err() {
        return;
    }
    // SAFETY: plain alloc + init of an NSObject subclass without ivars.
    let d: Retained<Delegate> = unsafe { msg_send![Delegate::alloc(), init] };
    UNUserNotificationCenter::currentNotificationCenter()
        .setDelegate(Some(ProtocolObject::from_ref(&*d)));
    // The centre holds its delegate weakly: this one lives as long as the process.
    std::mem::forget(d);
}

/// Registers the button sets: (category id, [(action id, title)]).
pub fn set_categories(categories: &[(&str, &[(&str, &str)])]) {
    if !in_bundle() {
        return;
    }
    let cats: Vec<Retained<UNNotificationCategory>> = categories
        .iter()
        .map(|(id, actions)| {
            let actions: Vec<Retained<UNNotificationAction>> = actions
                .iter()
                .map(|(a, title)| {
                    UNNotificationAction::actionWithIdentifier_title_options(
                        &NSString::from_str(a),
                        &NSString::from_str(title),
                        // Brings the app forward: buttons open a window.
                        UNNotificationActionOptions::Foreground,
                    )
                })
                .collect();
            UNNotificationCategory::categoryWithIdentifier_actions_intentIdentifiers_options(
                &NSString::from_str(id),
                &NSArray::from_retained_slice(&actions),
                &NSArray::new(),
                UNNotificationCategoryOptions::empty(),
            )
        })
        .collect();
    UNUserNotificationCenter::currentNotificationCenter()
        .setNotificationCategories(&NSSet::from_retained_slice(&cats));
}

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
    post(
        id,
        &Post {
            title,
            body,
            ..Post::default()
        },
        None,
    )
}

/// As [`notify`], with subtitle, picture and buttons (T55).
pub fn notify_with(id: &str, p: &Post<'_>) -> Result<(), String> {
    post(id, p, None)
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
        let p = Post {
            title: &title,
            body: &body,
            ..Post::default()
        };
        if let Err(e) = post(&id, &p, Some(&handler)) {
            done(Err(e));
        }
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .getNotificationSettingsWithCompletionHandler(&settings);
}

fn post(
    id: &str,
    p: &Post<'_>,
    handler: Option<&block2::DynBlock<dyn Fn(*mut NSError)>>,
) -> Result<(), String> {
    if !in_bundle() {
        return Err(NO_BUNDLE.into());
    }
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(p.title));
    content.setBody(&NSString::from_str(p.body));
    if let Some(s) = p.subtitle {
        content.setSubtitle(&NSString::from_str(s));
    }
    if let Some(c) = p.category {
        content.setCategoryIdentifier(&NSString::from_str(c));
    }
    if let Some(path) = p.image.and_then(Path::to_str) {
        let url = NSURL::fileURLWithPath(&NSString::from_str(path));
        // SAFETY: no options dictionary.
        match unsafe {
            UNNotificationAttachment::attachmentWithIdentifier_URL_options_error(
                &NSString::from_str("picture"),
                &url,
                None,
            )
        } {
            Ok(a) => content.setAttachments(&NSArray::from_retained_slice(&[a])),
            // The text still goes out.
            Err(e) => eprintln!("notification picture: {}", e.localizedDescription()),
        }
    }
    let id = match p.subject {
        Some(s) => format!("{id}{SUBJECT_SEP}{s}"),
        None => id.to_owned(),
    };
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(&id),
        &content,
        None,
    );
    UNUserNotificationCenter::currentNotificationCenter()
        .addNotificationRequest_withCompletionHandler(&request, handler);
    Ok(())
}
