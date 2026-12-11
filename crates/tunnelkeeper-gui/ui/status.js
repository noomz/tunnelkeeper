"use strict";
// Status window (T55): draws what `status_view` returns; text only, never markup.
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

let view = null;
let elapsedAt = 0;
let closing = null;
let fitted = false;

function clock(s) {
  const two = (n) => String(n).padStart(2, "0");
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h ? h + ":" + two(m) + ":" + two(s % 60) : m + ":" + two(s % 60);
}

function act(action) {
  invoke("status_action", { action }).catch(() => {});
}

function step(s) {
  const li = document.createElement("li");
  li.className = s.state;
  const dot = document.createElement("i");
  const text = document.createElement("div");
  const label = document.createElement("span");
  label.textContent = s.label;
  text.append(label);
  if (s.sub) {
    const sub = document.createElement("small");
    sub.textContent = s.sub;
    text.append(sub);
  }
  li.append(dot, text);
  return li;
}

function button(b) {
  const el = document.createElement("button");
  el.type = "button";
  el.textContent = b.label;
  if (b.primary) el.className = "primary";
  el.addEventListener("click", () => act(b.action));
  return el;
}

function draw(v) {
  view = v;
  $("root").className = "s-" + v.stage;
  $("profile").textContent = v.profile;
  $("sub").textContent = v.sub;
  $("sub").className = "sub " + v.tone;
  $("steps").replaceChildren(...v.steps.map(step));
  $("note").textContent = v.note;
  $("note").className = (v.note_error ? "callout error" : "fine") + " slot";
  const labels = v.buttons.map((b) => b.label).join("|");
  if ($("buttons").dataset.labels !== labels) {
    $("buttons").dataset.labels = labels;
    $("buttons").replaceChildren(...v.buttons.map(button));
  }
  elapsedAt = Date.now();
  tickClock();
  if (v.close_after_ms != null && closing === null) {
    closing = setTimeout(() => act("close"), v.close_after_ms);
  }
}

function tickClock() {
  if (!view || view.elapsed_s == null) {
    $("elapsed").textContent = "";
    return;
  }
  $("elapsed").textContent = clock(view.elapsed_s + Math.floor((Date.now() - elapsedAt) / 1000));
}

async function poll() {
  const v = await invoke("status_view").catch(() => null);
  if (!v) {
    await invoke("close_window");
    return;
  }
  draw(v);
  if (!fitted) {
    fitted = true;
    window.fitWindow();
  }
}

document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !view) return;
  act(view.buttons.some((b) => b.action === "hide") ? "hide" : "close");
});
setInterval(poll, 500);
setInterval(tickClock, 250);
poll();
