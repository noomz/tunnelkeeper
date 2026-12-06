"use strict";
// Shared by every local window (T47): Linux look, and the window sized to its content.
if (/Linux/.test(navigator.userAgent)) document.documentElement.classList.add("linux");

// The window opens hidden; once the page has its content it calls fitWindow, which sizes the
// window to the page and shows it. Later changes (errors, a .p12 password row) refit. Layouts from
// before that first call are not sent: they would size the window for an empty page.
window.fitWindow = (() => {
  let last = 0;
  let ready = false;
  const fit = () => {
    const h = Math.ceil(document.body.getBoundingClientRect().height);
    if (h === last) return;
    last = h;
    window.__TAURI__.core.invoke("fit_window", { height: h }).catch(() => {});
  };
  new ResizeObserver(() => { if (ready) fit(); }).observe(document.body);
  return () => { ready = true; fit(); };
})();
