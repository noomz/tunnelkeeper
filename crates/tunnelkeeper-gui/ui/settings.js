"use strict";
// Settings window (T60): draws what the app commands return; text only, never markup.
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const IMPORT_MAX = 1024 * 1024;

let general = null;
let rows = null;
let selected = null;
let detail = null;
let section = "general";
let drawn = false;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// ---- sections ----

function show(sec) {
  section = sec;
  for (const a of $("side").querySelectorAll("a")) a.classList.toggle("on", a.dataset.sec === sec);
  for (const m of document.querySelectorAll("main.sec")) m.hidden = m.id !== sec;
  if (sec === "profiles") pollProfiles();
  if (sec === "cli" || sec === "general" || sec === "updates") loadGeneral();
  if (sec === "updates") loadUpdates();
}

for (const a of $("side").querySelectorAll("a")) {
  a.addEventListener("click", (e) => { e.preventDefault(); show(a.dataset.sec); });
}

// ---- General, Command-line tool, About ----

async function loadGeneral() {
  general = await invoke("settings_view").catch(() => null);
  if (!general) return;
  $("ver").textContent = "Version " + general.version;
  const mac = general.os === "macos";
  for (const e of document.querySelectorAll(".mac-only")) e.hidden = !mac;
  $("login-row").hidden = general.start_at_login == null;
  for (const box of document.querySelectorAll("input.sw[data-key]")) {
    const k = box.dataset.key;
    box.checked = k === "start_at_login" ? !!general.start_at_login : !!general.prefs[k];
  }
  if (general.cli) {
    $("cli-state").textContent = general.cli[0];
    $("cli-install").disabled = !general.cli[1];
  }
  // A found update opens the window at Updates (T61); asked once.
  if (general.section) show(general.section);
}

for (const box of document.querySelectorAll("input.sw[data-key]")) {
  box.addEventListener("change", async () => {
    $("general-error").textContent = "";
    try {
      await invoke("settings_set", { key: box.dataset.key, on: box.checked });
    } catch (e) {
      $("general-error").textContent = "Not saved: " + e;
    }
    loadGeneral();
  });
}

$("cli-install").addEventListener("click", async () => {
  $("cli-install").disabled = true;
  await invoke("cli_install").catch(() => {});
  // The install runs on; its result comes as a notification. Re-read the state a few times.
  for (const ms of [1500, 4000, 10000]) setTimeout(loadGeneral, ms);
});

$("site").addEventListener("click", () => {
  invoke("about_site").catch((url) => {
    $("url").textContent = url;
    $("nosite").hidden = false;
  });
});

// ---- Updates (T61) ----

const DAY_FMT = { day: "numeric", month: "short", year: "numeric" };

function checkedAt(secs) {
  if (secs == null) return "Not checked yet";
  const d = new Date(secs * 1000);
  const t = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const day = d.toDateString() === new Date().toDateString() ? "today" : d.toLocaleDateString([], DAY_FMT);
  return "Checked " + day + " at " + t;
}

function released(s) {
  const d = s ? new Date(s) : null;
  return d && !isNaN(d) ? " · released " + d.toLocaleDateString([], DAY_FMT) : "";
}

function drawCard(badge, title, sub) {
  $("up-badge").src = badge;
  $("up-title").textContent = title;
  $("up-sub").textContent = sub;
}

function drawMacUpdates(v) {
  const s = v.stage;
  const have = "Tunnelkeeper " + v.version;
  const last = checkedAt(v.last_check);
  let notes = [];
  let ask = false;
  let busy = true;
  let err = "";
  switch (s.kind) {
    case "off": drawCard("badge-ok.png", have, s.why); break;
    case "idle": drawCard("badge-ok.png", have, last); busy = false; break;
    case "checking": drawCard("badge-ok.png", have, "Checking for updates…"); break;
    case "up_to_date": drawCard("badge-ok.png", have + " is up to date", last); busy = false; break;
    case "available":
      drawCard("badge-new.png", "Tunnelkeeper " + s.version + " is available", "You have " + v.version + released(s.date));
      notes = s.notes;
      ask = true;
      break;
    case "ready":
      drawCard("badge-new.png", "Tunnelkeeper " + s.version + " is ready to install", "You have " + v.version);
      ask = true;
      break;
    case "downloading":
      drawCard("badge-new.png", "Downloading the update…", s.total ? Math.min(100, Math.round((s.got * 100) / s.total)) + " %" : "");
      break;
    case "extracting": drawCard("badge-new.png", "Preparing the update…", ""); break;
    case "stopping": drawCard("badge-new.png", "Stopping the Daemon…", "Connected Tunnels go down now and reconnect after the update."); break;
    case "installing": drawCard("badge-new.png", "Installing the update…", "Tunnelkeeper opens again when it is done."); break;
    case "failed": drawCard("badge-ok.png", have, last); err = s.why; busy = false; break;
  }
  $("up-notes-box").hidden = notes.length === 0;
  $("up-notes").replaceChildren(...notes.map((n) => el("li", "", n)));
  $("up-warn").textContent = ask && v.warning ? v.warning : "";
  $("up-error").textContent = err;
  $("up-ask").hidden = !ask;
  $("up-install").disabled = false;
  $("up-later").disabled = false;
  $("up-check").hidden = false;
  $("up-check").disabled = busy || ask;
  // While an update is offered, the page is about it alone (mockup).
  $("up-mac").hidden = s.kind === "off" || ask;
  $("up-auto").checked = !!v.auto;
  $("up-auto").disabled = v.auto == null;
}

function drawLinuxUpdates(v) {
  const h = v.how;
  if (v.latest) drawCard("badge-new.png", "Tunnelkeeper " + v.latest + " is out", "You have " + v.version + ". " + h.from);
  else drawCard("badge-ok.png", "Tunnelkeeper " + v.version, h.from);
  $("up-lead").textContent = h.lead;
  $("up-cmd").textContent = h.command;
  $("up-cmd").hidden = !h.command;
  $("up-linux").hidden = false;
}

async function loadUpdates() {
  const v = await invoke("updates_view").catch(() => null);
  if (!v) return;
  if (v.os === "macos") drawMacUpdates(v);
  else drawLinuxUpdates(v);
}

$("up-check").addEventListener("click", () => {
  $("up-check").disabled = true;
  invoke("updates_check").catch(() => {});
  setTimeout(loadUpdates, 300);
});
$("up-install").addEventListener("click", () => {
  $("up-install").disabled = true;
  $("up-later").disabled = true;
  invoke("updates_install").catch(() => {});
  setTimeout(loadUpdates, 300);
});
$("up-later").addEventListener("click", () => {
  invoke("updates_later").catch(() => {});
  setTimeout(loadUpdates, 300);
});
$("up-auto").addEventListener("change", () => {
  invoke("updates_set", { on: $("up-auto").checked }).catch(() => {});
  setTimeout(loadUpdates, 300);
});

// ---- Profiles ----

function row(r) {
  const li = el("li", r.name === selected ? "on" : "");
  const dot = el("i", "sd " + r.dot);
  const text = el("div");
  text.append(el("b", "", r.name), el("small", "", r.state || r.protocol || ""));
  li.append(dot, text);
  li.addEventListener("click", () => select(r.name));
  return li;
}

function drawList() {
  if (rows === null) {
    $("plist").replaceChildren();
    $("plist-empty").hidden = false;
    $("plist-empty").textContent = "The Daemon is not reachable, so Profiles cannot be shown.";
    $("import").disabled = true;
    $("detail").hidden = true;
    return;
  }
  $("import").disabled = false;
  $("plist-empty").hidden = rows.length > 0;
  $("plist-empty").textContent = "No Profiles yet. Import a file from your VPN provider (.ovpn, FortiClient export).";
  $("plist").replaceChildren(...rows.map(row));
  if (!$("imported").hidden) return;
  if (selected === null || !rows.some((r) => r.name === selected)) {
    if (selected !== null) detail = null;
    selected = rows.length ? rows[0].name : null;
    if (selected) loadDetail();
  }
  drawHead();
}

function current() {
  return rows && rows.find((r) => r.name === selected);
}

let headFor = null;
// This GUI's Connect / Disconnect click (B51, B52): {name, action, between}. The button stays
// disabled while it still offers the clicked action (the list polls every second); when it
// comes back offering the opposite action, it waits SETTLE_MS more, so a repeated click never
// undoes a fast connect. Back to the same action after an in-between state = attempt over.
// A refusal leaves the action as it was: ACT_WAIT_MS ends the wait then.
let acted = null;
let actTimer = null;
const ACT_WAIT_MS = 3000;
let settle = null; // {name, until}
const SETTLE_MS = 1000;

function held(r) {
  if (settle && settle.name === r.name && Date.now() < settle.until) return true;
  return !!acted && acted.name === r.name && r.action === acted.action;
}

function followAction(r) {
  if (!acted || !r || r.name !== acted.name) return;
  if (!r.action) {
    acted.between = true;
  } else if (r.action !== acted.action) {
    settle = { name: r.name, until: Date.now() + SETTLE_MS };
    setTimeout(drawHead, SETTLE_MS);
    acted = null;
  } else if (acted.between) {
    acted = null;
  }
}

function drawHead() {
  const r = current();
  const key = r ? r.name + "|" + r.dot : null;
  if (key !== headFor) {
    // A new Profile or a new state: an old Delete error no longer applies.
    headFor = key;
    $("pdelete-error").textContent = "";
  }
  followAction(r);
  $("detail").hidden = !r;
  $("nodetail").hidden = !!r || !rows || rows.length === 0;
  if (!r) return;
  $("pname").textContent = r.name;
  $("pstate").textContent = r.state || (r.valid ? "Not connected" : "");
  $("pstate").className = "sub" + (r.dot === "up" ? " ok" : r.dot === "failed" ? " bad" : "");
  $("paction").hidden = !r.action;
  if (r.action) $("paction").textContent = r.action === "connect" ? "Connect" : "Disconnect";
  $("paction").disabled = held(r);
  $("pedit").textContent = "tunnelkeeper profile edit " + r.name;
}

function select(name) {
  if (name === selected) return;
  selected = name;
  detail = null;
  hideConfirm();
  $("pdet").scrollTop = 0;
  drawList();
  loadDetail();
}

async function loadDetail() {
  const name = selected;
  if (!name) return;
  let v;
  try {
    v = await invoke("profile_view", { name });
  } catch (e) {
    if (name !== selected) return;
    detail = null;
    $("pgroups").replaceChildren(el("p", "callout error", String(e)));
    return;
  }
  if (name !== selected) return;
  detail = v;
  drawDetail();
}

function group(g) {
  const box = el("div");
  box.append(el("h3", "", g.title));
  const kv = el("div", "group kv2");
  for (const line of g.rows) {
    const d = el("div");
    d.append(el("span", "", line.label), el("b", "", line.value));
    kv.append(d);
  }
  box.append(kv);
  return box;
}

function drawDetail() {
  if (!detail) return;
  $("pproblems").hidden = detail.problems.length === 0;
  $("pproblems-list").replaceChildren(...detail.problems.map((p) => el("li", "", p)));
  $("pgroups").replaceChildren(...detail.groups.map(group));
  const s = detail.saved;
  if ("Err" in s) {
    $("psaved").replaceChildren(el("span", "stale", s.Err));
    $("pforget").disabled = true;
  } else if (s.Ok.length === 0) {
    $("psaved").textContent = "Nothing saved";
    $("pforget").disabled = true;
  } else {
    const parts = s.Ok.map((f, i) => {
      const t = (i ? ", " : "") + f.name;
      return f.stale ? el("span", "stale", t + " (rejected last time)") : document.createTextNode(t);
    });
    $("psaved").replaceChildren(...parts);
    $("pforget").disabled = false;
  }
}

$("paction").addEventListener("click", () => {
  const r = current();
  if (!r || !r.action || held(r)) return;
  const mine = { name: r.name, action: r.action, between: false };
  acted = mine;
  $("paction").disabled = true;
  clearTimeout(actTimer);
  actTimer = setTimeout(() => {
    if (acted === mine && !mine.between) acted = null;
    drawHead();
  }, ACT_WAIT_MS);
  invoke("profile_action", { name: r.name, action: r.action }).catch(() => {
    if (acted === mine) acted = null;
    drawHead();
  });
});
$("pforget").addEventListener("click", () => {
  if (selected) invoke("profile_forget", { name: selected }).catch(() => {});
});

function hideConfirm() {
  $("pconfirm").hidden = true;
  $("pdelete").disabled = false;
  $("pdelete-error").textContent = "";
}

$("pdelete").addEventListener("click", () => {
  if (!selected || !detail) return;
  $("pconfirm-text").textContent = "Delete " + selected + "? Its Profile file is removed, and what is saved for it is removed from your keychain. This cannot be undone.";
  $("pconfirm").hidden = false;
  $("pdelete-error").textContent = "";
  $("pdelete").disabled = true;
  $("pconfirm-yes").focus();
});
$("pconfirm-no").addEventListener("click", hideConfirm);
$("pconfirm-yes").addEventListener("click", async () => {
  const name = selected;
  $("pconfirm-yes").disabled = true;
  try {
    await invoke("profile_delete", { name, rev: detail.rev });
    hideConfirm();
    selected = null;
    detail = null;
  } catch (e) {
    $("pconfirm").hidden = true;
    $("pdelete").disabled = false;
    $("pdelete-error").textContent = "Not deleted. " + e;
  }
  $("pconfirm-yes").disabled = false;
  pollProfiles();
});

// Import…: the page reads the file the user picked; the app parses it as the CLI does.
$("import").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async () => {
  const f = $("file").files[0];
  $("file").value = "";
  if (!f) return;
  let v;
  if (f.size > IMPORT_MAX) {
    v = { added: [], notes: ["This file is too large to be a VPN profile."], ask_connect: null };
  } else {
    const bytes = Array.from(new Uint8Array(await f.arrayBuffer()));
    v = await invoke("profile_import", { fileName: f.name, bytes }).catch((e) => ({ added: [], notes: [String(e)], ask_connect: null }));
  }
  showImported(f.name, v);
});

function showImported(file, v) {
  $("detail").hidden = true;
  $("nodetail").hidden = true;
  $("imported").hidden = false;
  $("imp-title").textContent = v.added.length
    ? (v.added.length === 1 ? "Imported 1 Profile" : "Imported " + v.added.length + " Profiles")
    : "Nothing imported from " + file;
  $("imp-added").replaceChildren(...v.added.map((n) => el("li", "", n)));
  $("imp-notes-box").hidden = v.notes.length === 0;
  $("imp-notes").replaceChildren(...v.notes.map((n) => el("li", "", n)));
  $("imp-ask").hidden = !v.ask_connect;
  $("imp-done-row").hidden = !!v.ask_connect;
  if (v.ask_connect) {
    $("imp-ask-text").textContent = "The file also holds credentials for " + v.ask_connect + ". Connect now to save them?";
    $("imp-yes").dataset.name = v.ask_connect;
    $("imp-yes").focus();
  }
  if (v.added.length) selected = v.added[0];
  hideConfirm();
  $("pdet").scrollTop = 0;
  pollProfiles();
}

function closeImported(connect) {
  if (!$("imp-ask").hidden) invoke("import_connect", { connect }).catch(() => {});
  $("imported").hidden = true;
  detail = null;
  drawList();
  loadDetail();
}
$("imp-yes").addEventListener("click", () => closeImported(true));
$("imp-no").addEventListener("click", () => closeImported(false));
$("imp-done").addEventListener("click", () => closeImported(false));

async function pollProfiles() {
  const before = JSON.stringify(rows);
  rows = await invoke("settings_profiles").catch(() => null);
  if (!drawn || JSON.stringify(rows) !== before) {
    drawn = true;
    drawList();
  }
}

// Saved credentials change in the Forget window, Profiles in the CLI: re-read on focus.
window.addEventListener("focus", () => {
  if (section === "profiles") loadDetail();
  loadGeneral();
});
document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === "w") invoke("close_window");
  if (e.key === "Escape" && $("pconfirm").hidden && $("imported").hidden) invoke("close_window");
});
setInterval(() => { if (section === "profiles") pollProfiles(); }, 1000);
setInterval(() => { if (section === "updates") loadUpdates(); }, 1000);
setInterval(() => { if (section === "profiles" && $("imported").hidden) loadDetail(); }, 5000);
loadGeneral();
pollProfiles();
