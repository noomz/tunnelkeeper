"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

async function load() {
  $("sub").textContent = "Version " + (await invoke("about_view"));
  window.fitWindow();
}

// No opener (Linux without xdg-utils): show the address instead of doing nothing.
$("site").addEventListener("click", () => invoke("about_site").catch((url) => {
  $("url").textContent = url;
  $("nosite").hidden = false;
}));
$("close").addEventListener("click", () => invoke("close_window"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") invoke("close_window"); });
load();
