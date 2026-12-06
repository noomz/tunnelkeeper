"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

async function load() {
  const profile = await invoke("forget_view");
  if (!profile) { await invoke("close_window"); return; }
  $("sub").textContent = profile;
  $("text").textContent = "What is saved for " + profile + " is removed from your keychain. You will be asked for it at the next connect. This cannot be undone.";
  window.fitWindow();
}

$("ok").addEventListener("click", async () => {
  $("ok").disabled = true;
  const r = await invoke("forget_confirm");
  $("ok").hidden = true;
  $("cancel").textContent = "Close";
  $("cancel").classList.add("primary");
  if ("Ok" in r) {
    $("title").textContent = r.Ok ? "Saved credentials removed" : "Nothing was saved";
    $("text").textContent = r.Ok ? "Removed " + r.Ok + (r.Ok === 1 ? " saved value." : " saved values.") : "There was nothing to remove.";
  } else {
    $("title").textContent = "Not removed";
    $("text").textContent = r.Err;
  }
});
$("cancel").addEventListener("click", () => invoke("close_window"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") invoke("close_window"); });
load();
