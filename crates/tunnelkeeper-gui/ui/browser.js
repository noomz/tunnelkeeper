"use strict";
// Browser sign-in window (T46): how a SAML login in the default browser stands. Text only.
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
let view = null;
let deadline = 0;
let fitted = false;

function act(action) {
  invoke("browser_action", { action }).catch(() => {});
}

function show(id, on) {
  $(id).hidden = !on;
}

function draw(v) {
  const changed = !view || view.state !== v.state || view.url !== v.url;
  view = v;
  deadline = Date.now() + v.expires_in_s * 1000;
  if (!changed) return;
  $("title").textContent = v.title;
  const s = v.state;
  show("wait", s === "starting" || s === "waiting");
  $("wait-text").replaceChildren();
  if (s === "starting") {
    $("wait-text").textContent = "Opening your browser…";
  } else if (s === "waiting") {
    const host = document.createElement("span");
    host.className = "host";
    host.textContent = v.host;
    $("wait-text").append("Your browser opened the sign-in page of ", host,
      ". Finish signing in there. This window closes by itself.");
  }
  const callout = {
    failed: ["error", "Sign-in in the browser did not finish: the Gateway said it failed."],
    key_mismatch: ["error", "The server's key does not match the key saved in this Profile. Tunnelkeeper sent nothing to it."],
    no_opener: ["warn", "No browser could be opened."],
  }[s];
  show("callout", !!callout);
  if (callout) {
    $("callout").className = "callout " + callout[0];
    $("callout").textContent = callout[1];
  }
  show("help", s === "no_opener");
  $("help").textContent = "Open this address in your browser and sign in. This window closes by itself.";
  show("url", s === "no_opener" && !!v.url);
  $("url").textContent = v.url || "";
  show("fine", s === "key_mismatch");
  $("fine").textContent = "If the Gateway got a new key, update “Server key” in the Profile. If not, someone may be in between: do not sign in.";
  show("instead", s !== "key_mismatch");
  $("instead-lead").textContent = s === "waiting" || s === "starting" ? "Trouble in the browser? " : "";
  show("cancel", s !== "key_mismatch");
  show("expires", s !== "key_mismatch");
  const ok = { starting: null, waiting: "Open browser again", failed: "Try again", no_opener: "Copy address", key_mismatch: "Close" }[s];
  show("ok", !!ok);
  $("ok").textContent = ok || "";
  if (fitted) window.fitWindow();
}

function copy() {
  const r = document.createRange();
  r.selectNodeContents($("url"));
  const sel = window.getSelection();
  sel.removeAllRanges();
  sel.addRange(r);
  const done = document.execCommand("copy");
  $("ok").textContent = done ? "Copied" : "Select and copy";
}

$("ok").addEventListener("click", () => {
  if (!view) return;
  if (view.state === "no_opener") copy();
  else if (view.state === "key_mismatch") { act("not_now"); invoke("close_window"); }
  else act("again");
});
$("cancel").addEventListener("click", () => { act("not_now"); invoke("close_window"); });
$("window").addEventListener("click", () => act("window"));
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") { act("not_now"); invoke("close_window"); }
});

async function poll() {
  const v = await invoke("browser_view").catch(() => null);
  if (!v) { await invoke("close_window"); return; }
  draw(v);
  if (!fitted) { fitted = true; window.fitWindow(); }
}

setInterval(() => {
  const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
  const m = Math.floor(left / 60), s = String(left % 60).padStart(2, "0");
  $("expires").textContent = deadline ? "Expires in " + m + ":" + s : "";
}, 1000);
setInterval(poll, 500);
poll();
