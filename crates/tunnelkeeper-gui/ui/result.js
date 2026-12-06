"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

async function load() {
  const r = await invoke("result_view");
  if (!r) { await invoke("close_window"); return; }
  $("title").textContent = r[0];
  $("text").textContent = r[1];
  window.fitWindow();
}

$("close").addEventListener("click", () => invoke("close_window"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape" || e.key === "Enter") invoke("close_window"); });
load();
