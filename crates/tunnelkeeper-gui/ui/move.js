"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

$("ok").addEventListener("click", async () => {
  $("ok").disabled = true;
  $("quit").disabled = true;
  $("text").textContent = "Moving…";
  try {
    await invoke("move_confirm");
  } catch (e) {
    $("text").textContent = e ? "Not moved: " + e : "Not moved: cancelled.";
    $("ok").disabled = false;
    $("quit").disabled = false;
  }
});
$("quit").addEventListener("click", () => invoke("move_quit"));
