"use strict";
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const el = (tag, text) => { const e = document.createElement(tag); if (text) e.textContent = text; return e; };
let deadline = 0;
let inputs = [];

function showErrors(list) {
  $("error-list").replaceChildren(...list.map((t) => el("li", t)));
  $("errors").hidden = !list.length;
}

// "a", "a and b", "a, b and c"
function listed(xs) {
  return xs.length < 2 ? xs.join("") : xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1];
}

// Mid-sentence: "Password" → "password"; a label with more capitals ("PIN") stays.
function inSentence(s) {
  return s.slice(1) === s.slice(1).toLowerCase() ? s[0].toLowerCase() + s.slice(1) : s;
}

function sentence(s) {
  return s ? s[0].toUpperCase() + s.slice(1) : s;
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
  $("subtitle").textContent = v.subtitle;
  $("login").textContent = v.login_url || "";
  $("login").hidden = !v.login_url;
  $("login-help").hidden = !v.login_url;
  $("refused").textContent = v.refused || "";
  $("refused").hidden = !v.refused;
  $("saved").textContent = v.saved.length ? sentence(listed(v.saved.map(inSentence))) + " saved in keychain" : "";
  $("fields").replaceChildren(...(v.refused ? [] : v.fields.map(field)));
  $("p12").hidden = true;
  $("save-row").hidden = !v.offer_save;
  $("ok").hidden = !!v.refused;
  $("ok").textContent = v.kind === "notice" ? "Continue" : "Connect";
  $("cancel").textContent = v.refused ? "Close" : "Not now";
  $("cancel").classList.toggle("primary", !!v.refused);
  deadline = Date.now() + v.expires_in_s * 1000;
  showErrors(v.errors);
  const first = document.querySelector("#fields input");
  if (first) first.focus();
  window.fitWindow();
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
  const m = Math.floor(left / 60), s = String(left % 60).padStart(2, "0");
  $("expires").textContent = deadline ? "Expires in " + m + ":" + s : "";
}, 1000);
$("form").addEventListener("submit", submit);
$("cancel").addEventListener("click", () => invoke("close_window"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") invoke("close_window"); });
load();
