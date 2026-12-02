"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

async function load() {
  const profile = await invoke("forget_view");
  if (!profile) { await invoke("close_window"); return; }
  $("text").textContent = "Remove the credentials saved for " + profile + " from your keychain? This cannot be undone.";
}

$("ok").addEventListener("click", async () => {
  $("ok").disabled = true;
  const r = await invoke("forget_confirm");
  $("ok").hidden = true;
  $("cancel").textContent = "Close";
  $("text").textContent = "Ok" in r ? (r.Ok ? "Removed " + r.Ok + " saved value(s)." : "Nothing was saved.") : "Not removed: " + r.Err;
});
$("cancel").addEventListener("click", () => invoke("close_window"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") invoke("close_window"); });
load();
