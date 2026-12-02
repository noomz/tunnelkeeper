"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const el = (tag, text) => { const e = document.createElement(tag); if (text) e.textContent = text; return e; };
let deadline = 0;
let inputs = [];

function showErrors(list) {
  $("errors").replaceChildren(...list.map((t) => el("li", t)));
}

function field(f) {
  const label = el("label");
  label.append(el("span", f.label + (f.pkcs12 ? " (PEM or .p12)" : f.blob ? " (PEM file)" : "")));
  const input = el("input");
  input.type = f.blob ? "file" : f.secret ? "password" : "text";
  input.autocomplete = "off";
  input.spellcheck = false;
  if (f.pkcs12) input.addEventListener("change", () => {
    const name = input.files[0] ? input.files[0].name.toLowerCase() : "";
    $("p12").hidden = !(name.endsWith(".p12") || name.endsWith(".pfx"));
  });
  label.append(input);
  inputs.push({ f, input });
  return label;
}

async function load() {
  const v = await invoke("prompt_view");
  if (!v) { await invoke("close_window"); return; }
  inputs = [];
  $("title").textContent = v.title;
  $("login").textContent = v.login_url || "";
  $("login").hidden = !v.login_url;
  $("refused").textContent = v.refused || "";
  $("refused").hidden = !v.refused;
  $("saved").textContent = v.saved.length ? "Saved: " + v.saved.join(", ") : "";
  $("fields").replaceChildren(...(v.refused ? [] : v.fields.map(field)));
  $("p12").hidden = true;
  $("save-row").hidden = !v.offer_save;
  $("ok").hidden = !!v.refused;
  deadline = Date.now() + v.expires_in_s * 1000;
  showErrors(v.errors);
  const first = document.querySelector("#fields input");
  if (first) first.focus();
}

async function submit(event) {
  event.preventDefault();
  $("ok").disabled = true;
  try {
    const answer = { values: {}, files: {}, save: !$("save-row").hidden && $("save").checked };
    for (const { f, input } of inputs) {
      if (!f.blob) answer.values[f.name] = input.value;
      else if (input.files[0]) answer.files[f.name] = Array.from(new Uint8Array(await input.files[0].arrayBuffer()));
    }
    if (!$("p12").hidden) answer.p12_password = $("p12-password").value;
    const errors = await invoke("prompt_submit", { answer });
    if (errors.length) {
      // A refused answer may ask for more fields than before; then start over.
      const v = await invoke("prompt_view");
      if (!v) { await invoke("close_window"); return; }
      const names = (fields) => fields.map((f) => f.name).join();
      if (names(v.fields) !== names(inputs.map((i) => i.f))) await load();
      showErrors(errors);
    }
  } catch (e) {
    showErrors(["Not sent."]);
  } finally {
    $("ok").disabled = false;
  }
}

setInterval(() => {
  const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
  $("expires").textContent = deadline ? left + " s left" : "";
}, 1000);
$("form").addEventListener("submit", submit);
$("cancel").addEventListener("click", () => invoke("close_window"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") invoke("close_window"); });
load();
