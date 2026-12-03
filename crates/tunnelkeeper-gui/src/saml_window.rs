//! The built-in SAML window (§C.gui T32, V32): the prompt's IdP pages in a Tauri webview that
//! is incognito (fresh non-persistent store), reachable by no command (its label `saml-*` matches
//! no capability), and loads https only. The result (GP headers, GP HTML comment, GP callback,
//! Forti `SVPNCOOKIE`) is taken only from the prompt's `saml_server` origin and goes to the agent,
//! which answers the Daemon. Values are never logged.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tauri::webview::{NewWindowResponse, PageLoadEvent};
use tauri::{AppHandle, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use tokio::sync::{mpsc, oneshot};
use tunnelkeeper_api::wire::{AnswerValues, PromptId};
use url::Url;
use zeroize::Zeroizing;

use crate::agent::Cmd;
use crate::saml::{self, Cookie, Nav, Target};

#[cfg(target_os = "linux")]
use crate::linux_webview as hooks;
#[cfg(target_os = "macos")]
use crate::macos_webview as hooks;

/// One login: what the window's handlers share.
struct Login {
    id: PromptId,
    target: Target,
    tx: mpsc::UnboundedSender<Cmd>,
    /// The main-frame page last loaded (the callback's origin check).
    page: Mutex<Option<Url>>,
    /// A result is on its way to the Daemon; later ones are dropped.
    sent: AtomicBool,
    /// Set once built: popups load here instead (`popup`).
    window: OnceLock<WebviewWindow>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Login {
    fn found(self: &Arc<Self>, values: AnswerValues, from: &'static str) {
        if self.sent.swap(true, Ordering::SeqCst) {
            return;
        }
        eprintln!("saml: result from {from}");
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(Cmd::SamlResult(self.id.clone(), values, tx))
            .is_err()
        {
            return;
        }
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            // Accepted → the agent closes the window. Refused → a later result may try again.
            let errors = rx.await.unwrap_or_else(|_| vec!["not sent".into()]);
            if !errors.is_empty() {
                eprintln!("saml: answer not taken: {}", errors.join("; "));
                me.sent.store(false, Ordering::SeqCst);
            }
        });
    }

    fn navigation(self: &Arc<Self>, u: &Url) -> bool {
        match saml::navigation(u) {
            Nav::Load => true,
            Nav::Block => {
                eprintln!("saml: blocked a {} navigation", u.scheme());
                false
            }
            Nav::GpCallback(payload) => {
                let page = lock(&self.page).clone();
                if !self.target.gp || !saml::callback_allowed(&self.target.server, page.as_ref()) {
                    eprintln!(
                        "saml: callback refused, not from the Gateway page (len={})",
                        payload.len()
                    );
                } else if let Some(r) = saml::gp_from_callback(&payload) {
                    self.found(r.answer(), "callback");
                } else {
                    eprintln!("saml: callback not understood (len={})", payload.len());
                }
                false
            }
        }
    }

    /// `window.open` / `target=_blank`: never a new window (it would escape this policy and the
    /// incognito store); an allowed URL loads in this window instead.
    fn popup(self: &Arc<Self>, u: &Url) {
        if self.navigation(u)
            && let Some(w) = self.window.get()
            && let Err(e) = w.navigate(u.clone())
        {
            eprintln!("saml: popup not opened here: {e}");
        }
    }

    fn response(self: &Arc<Self>, url: &str, headers: &[(String, String)]) {
        if !self.target.gp {
            return;
        }
        if let Ok(u) = Url::parse(url)
            && let Some(r) = saml::gp_from_headers(&self.target.server, &u, headers)
        {
            self.found(r.answer(), "headers");
        }
    }

    /// A page of the `saml_server` origin finished loading: look for the result.
    fn finished(self: &Arc<Self>, w: &WebviewWindow, url: Url) {
        if self.sent.load(Ordering::SeqCst) {
            return;
        }
        if self.target.gp {
            let me = self.clone();
            let _ = w.with_webview(move |pv| {
                hooks::page_html(
                    &pv,
                    Box::new(move |html| {
                        let html = html.map(Zeroizing::new);
                        eprintln!(
                            "saml: page read, len={}",
                            html.as_ref().map_or(0, |h| h.len())
                        );
                        if let Some(r) = html
                            .as_deref()
                            .and_then(|h| saml::gp_from_html(&me.target.server, &url, h))
                        {
                            me.found(r.answer(), "page");
                        }
                    }),
                );
            });
        } else {
            // cookies_for_url waits on the main thread: never call it from a handler there.
            let (me, w) = (self.clone(), w.clone());
            tauri::async_runtime::spawn(async move {
                let Ok(u) = Url::parse(&me.target.server.url()) else {
                    return;
                };
                let host = me.target.server.url();
                let jar: Vec<Cookie> = match w.cookies_for_url(u) {
                    Ok(c) => c
                        .iter()
                        .map(|c| Cookie {
                            name: c.name().to_owned(),
                            value: Zeroizing::new(c.value().to_owned()),
                            // Host-only cookie: the URL asked for is its host.
                            domain: c.domain().map_or_else(|| host_of(&host), str::to_owned),
                        })
                        .collect(),
                    Err(e) => {
                        eprintln!("saml: cookies: {e}");
                        return;
                    }
                };
                if let Some(a) = saml::forti_from_cookies(&me.target.server, &jar) {
                    me.found(a, "cookie");
                }
            });
        }
    }
}

fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Builds the window on the main thread; `label` is `saml-*`.
pub fn open(
    app: &AppHandle,
    label: String,
    title: String,
    id: PromptId,
    target: Target,
    tx: mpsc::UnboundedSender<Cmd>,
) {
    debug_assert!(label.starts_with("saml-"));
    let login = Arc::new(Login {
        id,
        target,
        tx,
        page: Mutex::new(None),
        sent: AtomicBool::new(false),
        window: OnceLock::new(),
    });
    let app2 = app.clone();
    let r = app.run_on_main_thread(move || {
        let (nav, load, pop) = (login.clone(), login.clone(), login.clone());
        // about:blank first: hooks go in before the first IdP byte loads, then navigate.
        let Ok(blank) = Url::parse("about:blank") else {
            return;
        };
        let built = WebviewWindowBuilder::new(&app2, &label, WebviewUrl::External(blank))
            .title(title)
            .inner_size(520.0, 720.0)
            .center()
            .focused(true)
            // Fresh non-persistent data store per login (V32).
            .incognito(true)
            .on_navigation(move |u| nav.navigation(u))
            .on_new_window(move |u, _| {
                pop.popup(&u);
                NewWindowResponse::Deny
            })
            .on_page_load(move |w, p| {
                let url = p.url().clone();
                *lock(&load.page) = Some(url.clone());
                if p.event() == PageLoadEvent::Finished && load.target.server.matches(&url) {
                    load.finished(&w, url);
                }
            })
            .build();
        let w = match built {
            Ok(w) => w,
            Err(e) => {
                eprintln!("window {label}: {e}");
                return;
            }
        };
        let _ = login.window.set(w.clone());
        let hook = login.clone();
        let _ = w.with_webview(move |pv| {
            hooks::install(
                &pv,
                Box::new(move |url: String, headers: Vec<(String, String)>| {
                    hook.response(&url, &headers);
                }),
            );
        });
        // Queued after the hooks on the same main-thread channel (calling it inside the
        // with_webview closure never loads the page).
        if let Err(e) = w.navigate(login.target.login_url.clone()) {
            eprintln!("saml: cannot open the login page: {e}");
        }
        let _ = w.set_focus();
    });
    if let Err(e) = r {
        eprintln!("window: {e}");
    }
}
