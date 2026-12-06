"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

$("ok").addEventListener("click", async () => {
  $("ok").disabled = true;
  $("quit").disabled = true;
  const spin = document.createElement("span");
  spin.className = "spinner";
  $("text").replaceChildren(spin, "Moving…");
  try {
    await invoke("move_confirm");
  } catch (e) {
    $("text").textContent = e ? "Not moved: " + e : "Not moved: cancelled.";
    $("ok").disabled = false;
    $("quit").disabled = false;
  }
});
$("quit").addEventListener("click", () => invoke("move_quit"));
window.fitWindow();
