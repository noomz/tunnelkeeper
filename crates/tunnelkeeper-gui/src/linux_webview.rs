//! Linux hooks of the SAML window (§C.gui T32): safe webkit2gtk calls. wry's `decide-policy`
//! handler returns false for responses, so this one runs after it and sees them.

use tauri::webview::PlatformWebview;
use webkit2gtk::glib::prelude::Cast;
use webkit2gtk::{
    PolicyDecisionType, ResponsePolicyDecision, ResponsePolicyDecisionExt, URIResponseExt,
    WebViewExt,
};

type OnResponse = Box<dyn Fn(String, Vec<(String, String)>)>;

pub fn install(pv: &PlatformWebview, on_response: OnResponse) {
    pv.inner().connect_decide_policy(move |_, decision, kind| {
        if kind == PolicyDecisionType::Response
            && let Some(d) = decision.downcast_ref::<ResponsePolicyDecision>()
            && d.is_main_frame_main_resource()
            && let Some(r) = d.response()
            && let Some(uri) = r.uri()
        {
            let mut headers = Vec::new();
            if let Some(h) = r.http_headers() {
                h.foreach(|k, v| headers.push((k.to_owned(), v.to_owned())));
            }
            on_response(uri.to_string(), headers);
        }
        // Not handled: wry and WebKit decide.
        false
    });
}

/// The page's HTML, read in a script world of its own (page scripts can't see or change it).
pub fn page_html(pv: &PlatformWebview, done: Box<dyn FnOnce(Option<String>)>) {
    use javascriptcore::ValueExt;
    pv.inner().evaluate_javascript(
        "document.documentElement.outerHTML",
        Some("tunnelkeeper"),
        None,
        None::<&webkit2gtk::gio::Cancellable>,
        move |r| done(r.ok().map(|v| v.to_str().to_string())),
    );
}
