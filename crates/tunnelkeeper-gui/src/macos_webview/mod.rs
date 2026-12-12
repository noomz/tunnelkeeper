//! macOS hooks of the SAML window (§C.gui T32), and the Sparkle shim (`sparkle`, T61). The GUI's
//! only unsafe code (V10).
//!
//! wry owns the WKWebView's navigation delegate and its response handler sees no headers, so a
//! forwarding delegate takes its place: it reads the main-frame response headers, then hands every
//! call on to wry's delegate (`respondsToSelector:` + `forwardingTargetForSelector:`), so wry's
//! navigation policy, page-load events and downloads keep working. The web view keeps the
//! forwarder alive (associated object): WebKit holds its delegate weakly.

pub mod sparkle;

use std::cell::Cell;
use std::ffi::c_void;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol, ProtocolObject, Sel};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_foundation::{NSError, NSHTTPURLResponse, NSString, NSURLResponse};
use objc2_web_kit::{
    WKContentWorld, WKNavigationDelegate, WKNavigationResponse, WKNavigationResponsePolicy,
    WKWebView,
};
use tauri::webview::PlatformWebview;

type OnResponse = Box<dyn Fn(String, Vec<(String, String)>)>;

pub struct Ivars {
    inner: Retained<ProtocolObject<dyn WKNavigationDelegate>>,
    on_response: OnResponse,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Ivars]
    struct Forwarder;

    impl Forwarder {
        #[unsafe(method(respondsToSelector:))]
        fn responds_to(&self, sel: Sel) -> bool {
            let own: bool = unsafe { msg_send![super(self), respondsToSelector: sel] };
            own || self.ivars().inner.respondsToSelector(sel)
        }

        #[unsafe(method(forwardingTargetForSelector:))]
        fn forwarding_target(&self, _sel: Sel) -> *mut AnyObject {
            Retained::as_ptr(&self.ivars().inner).cast::<AnyObject>().cast_mut()
        }
    }

    unsafe impl NSObjectProtocol for Forwarder {}

    unsafe impl WKNavigationDelegate for Forwarder {
        #[unsafe(method(webView:decidePolicyForNavigationResponse:decisionHandler:))]
        fn decide_response(
            &self,
            web_view: &WKWebView,
            response: &WKNavigationResponse,
            handler: &block2::DynBlock<dyn Fn(WKNavigationResponsePolicy)>,
        ) {
            if unsafe { response.isForMainFrame() } {
                let r = unsafe { response.response() };
                if let Some((url, headers)) = headers_of(&r) {
                    (self.ivars().on_response)(url, headers);
                }
            }
            let inner = &self.ivars().inner;
            if inner.respondsToSelector(sel!(webView:decidePolicyForNavigationResponse:decisionHandler:)) {
                unsafe {
                    inner.webView_decidePolicyForNavigationResponse_decisionHandler(
                        web_view, response, handler,
                    );
                }
            } else {
                handler.call((WKNavigationResponsePolicy::Allow,));
            }
        }
    }
);

fn headers_of(r: &NSURLResponse) -> Option<(String, Vec<(String, String)>)> {
    let http = r.downcast_ref::<NSHTTPURLResponse>()?;
    let url = r.URL()?.absoluteString()?.to_string();
    let dict = http.allHeaderFields();
    let mut out = Vec::new();
    for k in dict.allKeys().iter() {
        let (Some(name), Some(v)) = (
            k.downcast_ref::<NSString>(),
            dict.objectForKey(&k)
                .and_then(|v| v.downcast::<NSString>().ok()),
        ) else {
            continue;
        };
        out.push((name.to_string(), v.to_string()));
    }
    Some((url, out))
}

/// The live WKWebView of `with_webview` (called on the main thread by Tauri).
fn web_view(pv: &PlatformWebview) -> Option<(&WKWebView, MainThreadMarker)> {
    let mtm = MainThreadMarker::new()?;
    let ptr = pv.inner().cast::<WKWebView>();
    // SAFETY: Tauri passes the window's WKWebView, alive for this call, on the main thread.
    unsafe { ptr.as_ref() }.map(|w| (w, mtm))
}

pub fn install(pv: &PlatformWebview, on_response: OnResponse) {
    let Some((wv, mtm)) = web_view(pv) else {
        eprintln!("saml: no web view");
        return;
    };
    let Some(inner) = (unsafe { wv.navigationDelegate() }) else {
        eprintln!("saml: web view has no navigation delegate");
        return;
    };
    let fwd = Forwarder::alloc(mtm).set_ivars(Ivars { inner, on_response });
    let fwd: Retained<Forwarder> = unsafe { msg_send![super(fwd), init] };
    static KEY: u8 = 0;
    unsafe {
        objc2::ffi::objc_setAssociatedObject(
            (wv as *const WKWebView).cast_mut().cast::<AnyObject>(),
            (&raw const KEY).cast::<c_void>(),
            Retained::as_ptr(&fwd).cast_mut().cast::<AnyObject>(),
            objc2::ffi::OBJC_ASSOCIATION_RETAIN_NONATOMIC,
        );
        wv.setNavigationDelegate(Some(ProtocolObject::from_ref(&*fwd)));
    }
}

/// The page's HTML, read in a content world of its own (page scripts can't see or change it).
pub fn page_html(pv: &PlatformWebview, done: Box<dyn FnOnce(Option<String>)>) {
    let Some((wv, mtm)) = web_view(pv) else {
        done(None);
        return;
    };
    let done = Cell::new(Some(done));
    let block = RcBlock::new(move |result: *mut AnyObject, _err: *mut NSError| {
        // SAFETY: WebKit passes the script's result (or nil) for the duration of the call.
        let html = unsafe { result.as_ref() }
            .and_then(|o| o.downcast_ref::<NSString>())
            .map(NSString::to_string);
        if let Some(f) = done.take() {
            f(html);
        }
    });
    let js = NSString::from_str("document.documentElement.outerHTML");
    unsafe {
        let world = WKContentWorld::defaultClientWorld(mtm);
        wv.evaluateJavaScript_inFrame_inContentWorld_completionHandler(
            &js,
            None,
            &world,
            Some(&block),
        );
    }
}
