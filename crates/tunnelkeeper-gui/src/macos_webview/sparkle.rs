//! Sparkle 2 (T61, §C.gui Auto-update): loaded at run time from `Contents/Frameworks` (a build
//! without the framework has no updater) and driven by our own user driver. Every question
//! Sparkle asks becomes an [`Event`] for Settings › Updates; only the user's click answers it
//! ([`reply`]). Everything here runs on the main thread (Sparkle's user driver is a UI actor).

use std::cell::RefCell;

use block2::{DynBlock, RcBlock};
use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject, AnyProtocol, NSObject, NSObjectProtocol};
use objc2::{
    ClassType, DefinedClass, MainThreadMarker, MainThreadOnly, Message, define_class, msg_send,
};
use objc2_foundation::{NSBundle, NSDate, NSError, NSString};

use crate::updates::{self, Choice, Event, Got};

type OnEvent = Box<dyn Fn(Event)>;
/// Sparkle's reply block for a `SPUUserUpdateChoice`.
type Reply = RcBlock<dyn Fn(isize)>;

const NO_SPARKLE: &str = "This copy of Tunnelkeeper was built without the updater.";
const NO_FEED: &str = "This copy of Tunnelkeeper has no valid update feed.";
const NO_START: &str = "This copy of Tunnelkeeper could not start its updater.";
const SPARKLE_DOMAIN: &str = "SUSparkleErrorDomain";

/// `NSFileWriteNoPermissionError`.
const COCOA_NO_WRITE: isize = 513;
/// Sparkle nests the cause two deep (`SPUInstallerDriver`); a bound all the same.
const CHAIN_MAX: usize = 6;

/// The error and its underlying errors, outermost first; Sparkle's text goes to the log only
/// (T66).
fn chain_of(e: &NSError) -> Vec<updates::Cause> {
    let mut out = Vec::new();
    let mut log = format!("updates: {}", e.localizedDescription());
    let mut cur: Option<Retained<NSError>> = Some(e.retain());
    while let Some(err) = cur.take() {
        if out.len() == CHAIN_MAX {
            break;
        }
        let domain = err.domain().to_string();
        let code = err.code();
        log.push_str(&format!(" [{domain} {code}]"));
        out.push(match domain.as_str() {
            SPARKLE_DOMAIN => updates::Cause::Sparkle(code),
            "NSCocoaErrorDomain" if code == COCOA_NO_WRITE => updates::Cause::NoWrite,
            _ => updates::Cause::Other,
        });
        let info: Retained<AnyObject> = unsafe { msg_send![&*err, userInfo] };
        let key = NSString::from_str("NSUnderlyingError");
        let next: Option<Retained<AnyObject>> = unsafe { msg_send![&*info, objectForKey: &*key] };
        cur = next.and_then(|o| o.downcast::<NSError>().ok());
    }
    eprintln!("{log}");
    out
}

pub struct Ivars {
    on_event: OnEvent,
    /// The question Sparkle waits on (update found, or ready to install).
    pending: RefCell<Option<Reply>>,
}

impl Ivars {
    fn ask(&self, reply: &DynBlock<dyn Fn(isize)>) {
        *self.pending.borrow_mut() = Some(reply.copy());
    }
}

fn text(s: Option<Retained<NSString>>) -> Option<String> {
    s.map(|s| s.to_string()).filter(|s| !s.is_empty())
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Ivars]
    struct Driver;

    unsafe impl NSObjectProtocol for Driver {}

    impl Driver {
        /// Asked only when Info.plist leaves the choice open: checks on (§C.gui), no profile.
        #[unsafe(method(showUpdatePermissionRequest:reply:))]
        fn permission(&self, _request: &AnyObject, reply: &DynBlock<dyn Fn(*mut AnyObject)>) {
            let Some(cls) = AnyClass::get(c"SUUpdatePermissionResponse") else {
                return;
            };
            let r: Allocated<AnyObject> = unsafe { msg_send![cls, alloc] };
            let r: Retained<AnyObject> =
                unsafe { msg_send![r, initWithAutomaticUpdateChecks: true, sendSystemProfile: false] };
            reply.call((Retained::as_ptr(&r).cast_mut(),));
        }

        #[unsafe(method(showUserInitiatedUpdateCheckWithCancellation:))]
        fn user_check(&self, _cancel: &DynBlock<dyn Fn()>) {
            (self.ivars().on_event)(Event::Checking);
        }

        #[unsafe(method(showUpdateFoundWithAppcastItem:state:reply:))]
        fn found(&self, item: &AnyObject, state: &AnyObject, reply: &DynBlock<dyn Fn(isize)>) {
            self.ivars().ask(reply);
            let version = text(unsafe { msg_send![item, displayVersionString] })
                .or_else(|| text(unsafe { msg_send![item, versionString] }))
                .unwrap_or_default();
            let stage: isize = unsafe { msg_send![state, stage] };
            let user_initiated: bool = unsafe { msg_send![state, userInitiated] };
            (self.ivars().on_event)(Event::Found {
                version,
                description: text(unsafe { msg_send![item, itemDescription] }),
                date: text(unsafe { msg_send![item, dateString] }),
                user_initiated,
                got: Got::of(stage),
            });
        }

        // Notes come from the item's description; a release-notes link is not followed.
        #[unsafe(method(showUpdateReleaseNotesWithDownloadData:))]
        fn notes(&self, _data: &AnyObject) {}

        #[unsafe(method(showUpdateReleaseNotesFailedToDownloadWithError:))]
        fn notes_failed(&self, _error: &NSError) {}

        #[unsafe(method(showUpdateNotFoundWithError:acknowledgement:))]
        fn not_found(&self, _error: &NSError, ack: &DynBlock<dyn Fn()>) {
            (self.ivars().on_event)(Event::NotFound);
            ack.call(());
        }

        #[unsafe(method(showUpdaterError:acknowledgement:))]
        fn error(&self, error: &NSError, ack: &DynBlock<dyn Fn()>) {
            self.ivars().pending.borrow_mut().take();
            (self.ivars().on_event)(Event::Error {
                chain: chain_of(error),
            });
            ack.call(());
        }

        #[unsafe(method(showDownloadInitiatedWithCancellation:))]
        fn download(&self, _cancel: &DynBlock<dyn Fn()>) {
            (self.ivars().on_event)(Event::Downloading);
        }

        #[unsafe(method(showDownloadDidReceiveExpectedContentLength:))]
        fn expected(&self, n: u64) {
            (self.ivars().on_event)(Event::Expected(n));
        }

        #[unsafe(method(showDownloadDidReceiveDataOfLength:))]
        fn received(&self, n: u64) {
            (self.ivars().on_event)(Event::Received(n));
        }

        #[unsafe(method(showDownloadDidStartExtractingUpdate))]
        fn extracting(&self) {
            (self.ivars().on_event)(Event::Extracting);
        }

        #[unsafe(method(showExtractionReceivedProgress:))]
        fn extraction(&self, _progress: f64) {}

        #[unsafe(method(showReadyToInstallAndRelaunch:))]
        fn ready(&self, reply: &DynBlock<dyn Fn(isize)>) {
            self.ivars().ask(reply);
            (self.ivars().on_event)(Event::Ready);
        }

        #[unsafe(method(showInstallingUpdateWithApplicationTerminated:retryTerminatingApplication:))]
        fn installing(&self, terminated: bool, _retry: &DynBlock<dyn Fn()>) {
            (self.ivars().on_event)(Event::Installing { terminated });
        }

        #[unsafe(method(showUpdateInstalledAndRelaunched:acknowledgement:))]
        fn installed(&self, _relaunched: bool, ack: &DynBlock<dyn Fn()>) {
            ack.call(());
            (self.ivars().on_event)(Event::Dismissed);
        }

        #[unsafe(method(dismissUpdateInstallation))]
        fn dismiss(&self) {
            self.ivars().pending.borrow_mut().take();
            (self.ivars().on_event)(Event::Dismissed);
        }

        #[unsafe(method(showUpdateInFocus))]
        fn in_focus(&self) {
            (self.ivars().on_event)(Event::InFocus);
        }
    }
);

struct Shim {
    updater: Retained<AnyObject>,
    driver: Retained<Driver>,
}

thread_local! {
    static SHIM: RefCell<Option<Shim>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&Shim) -> R) -> Option<R> {
    SHIM.with(|s| s.borrow().as_ref().map(f))
}

fn info(b: &NSBundle, key: &str) -> Option<String> {
    let v = b.objectForInfoDictionaryKey(&NSString::from_str(key))?;
    v.downcast::<NSString>().ok().map(|s| s.to_string())
}

/// Starts the updater. Err: why there is none (for the page). `local_http`: test builds only.
pub fn start(local_http: bool, on_event: OnEvent) -> Result<(), String> {
    let mtm = MainThreadMarker::new().ok_or("updater: not on the main thread")?;
    let main = NSBundle::mainBundle();
    let feed = info(&main, "SUFeedURL");
    let key = info(&main, "SUPublicEDKey");
    let fw = main.privateFrameworksPath().ok_or(NO_SPARKLE)?;
    let bundle = NSBundle::bundleWithPath(&NSString::from_str(&format!("{fw}/Sparkle.framework")))
        .ok_or(NO_SPARKLE)?;
    if !feed.is_some_and(|f| updates::feed_ok(&f, local_http))
        || !key.is_some_and(|k| updates::key_ok(&k))
    {
        return Err(NO_FEED.into());
    }
    if !unsafe { bundle.load() } {
        return Err(NO_SPARKLE.into());
    }
    let cls = AnyClass::get(c"SPUUpdater").ok_or(NO_SPARKLE)?;
    if let Some(p) = AnyProtocol::get(c"SPUUserDriver") {
        // Declares what the methods above already implement.
        unsafe {
            objc2::ffi::class_addProtocol(
                (Driver::class() as *const AnyClass).cast_mut(),
                std::ptr::from_ref(p),
            );
        }
    }
    let driver = Driver::alloc(mtm).set_ivars(Ivars {
        on_event,
        pending: RefCell::new(None),
    });
    let driver: Retained<Driver> = unsafe { msg_send![super(driver), init] };
    let up: Allocated<AnyObject> = unsafe { msg_send![cls, alloc] };
    let up: Option<Retained<AnyObject>> = unsafe {
        msg_send![
            up,
            initWithHostBundle: &*main,
            applicationBundle: &*main,
            userDriver: &*driver,
            delegate: None::<&AnyObject>
        ]
    };
    let up = up.ok_or("Sparkle did not start.")?;
    // Downloads wait for the user's click too (SUAllowsAutomaticUpdates is off as well).
    let _: () = unsafe { msg_send![&*up, setAutomaticallyDownloadsUpdates: false] };
    let r: Result<(), Retained<NSError>> = unsafe { msg_send![&*up, startUpdater: _] };
    r.map_err(|e| {
        chain_of(&e);
        NO_START.to_owned()
    })?;
    SHIM.with(|s| {
        *s.borrow_mut() = Some(Shim {
            updater: up,
            driver,
        });
    });
    Ok(())
}

/// Check Now.
pub fn check_now() {
    with(|s| {
        let _: () = unsafe { msg_send![&*s.updater, checkForUpdates] };
    });
}

pub fn set_auto(on: bool) {
    with(|s| {
        let _: () = unsafe { msg_send![&*s.updater, setAutomaticallyChecksForUpdates: on] };
    });
}

/// (automatic checks on, last check as Unix seconds).
pub fn settings() -> Option<(bool, Option<f64>)> {
    with(|s| {
        let auto: bool = unsafe { msg_send![&*s.updater, automaticallyChecksForUpdates] };
        let last: Option<Retained<NSDate>> = unsafe { msg_send![&*s.updater, lastUpdateCheckDate] };
        (auto, last.map(|d| d.timeIntervalSince1970()))
    })
}

/// Answers Sparkle's open question; none open = nothing.
pub fn reply(choice: Choice) {
    // Taken first: the answer can call straight back into the driver.
    let pending = with(|s| s.driver.ivars().pending.borrow_mut().take()).flatten();
    if let Some(b) = pending {
        b.call((choice as isize,));
    }
}
