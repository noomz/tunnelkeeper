"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

async function load() {
  $("sub").textContent = "Version " + (await invoke("about_view"));
  window.fitWindow();
}

$("site").addEventListener("click", () => invoke("about_site"));
$("close").addEventListener("click", () => invoke("close_window"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") invoke("close_window"); });
load();
