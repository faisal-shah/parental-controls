"use strict";
// The parent's page. Talks to server.py.

const $ = id => document.getElementById(id);
const BACK = '<svg class="x" viewBox="0 0 24 24"><path d="M15 5l-7 7 7 7"/></svg>';
const X = '<svg class="x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg>';
const CLOCK = '<svg viewBox="0 0 24 24"><circle cx="12" cy="13" r="8"/><path d="M12 8.5V13l3 2M9 2.5h6"/></svg>';
let state = null, open = null, toastTimer = 0, drawn = "", version = null, apart = 0;  // of the app that this page came with; and minutes between its clock and this one

// A device's mode is the id of its profile.
const profileOf = id => state.profiles.find(p => p.id === id);
const nameOf = id => profileOf(id).name;
const modes = () => state.profiles.map(p => p.id);
const tintOf = id => tint(profileOf(id));
const otherThan = id => [state.default, ...modes()].find(m => m !== id);

// What is set for a device: its profile, and whether it may use the internet. Each has a
// timer and schedules of its own. `plan` is where a device has them, `house` where all have.
const TRACKS = {
  profile: {ids: modes, name: nameOf, tint: tintOf, other: otherThan, plan: d => d, house: () => state.schedule},
  internet: {ids: () => ["off", "on"], name: m => `Internet ${m}`, tint: m => `--c:var(--${m});--t:#fff;--s:color-mix(in srgb,var(--${m}) 80%,#000)`,
    other: m => m === "on" ? "off" : "on", plan: d => d.internet, house: () => state.internet_schedule},
};

async function send(path, body, seconds = 20) {
  let reply;
  try {
    reply = await fetch(`/api/${path}`, {signal: AbortSignal.timeout(seconds * 1000), ...body && {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)}});
  } catch (error) {
    throw Object.assign(new Error(error.name === "TimeoutError" ? `The app did not answer within ${seconds} seconds. Its machine may be busy.`
      : "Cannot reach the app. Check that this device is on the home Wi-Fi. If it is, the router may be off or starting."), {status: 0});
  }
  const data = await reply.json().catch(() => null);
  if (!reply.ok) throw Object.assign(new Error(data?.error || `The app sent something unexpected (${reply.status}). Open this page again.`), {status: reply.status});
  if (!data) throw Object.assign(new Error("The app's answer did not arrive whole. Look whether it did it, or try again."), {status: 0});
  return data;
}

// A button whose tap asks the app for something shows its new state at once and that
// it is at work until the answer is there, and ignores more taps.
let tapped = null, working = 0;
document.addEventListener("click", e => {
  tapped = e.target.closest("button");
  if (tapped?.classList.contains("busy")) {
    tapped = null;
    e.preventDefault();
    e.stopImmediatePropagation();
  }
  setTimeout(() => { tapped = null; });
}, true);

// Show what a tapped switch will be; a list shows what was chosen by itself. Returns how
// to take that back.
function foresee(control) {
  if (control.matches("select")) return () => { control.value = [...control.options].find(o => o.defaultSelected).value; };
  if (control.getAttribute("role") !== "switch" || control.closest("dialog")) return () => {};
  const before = control.getAttribute("aria-checked");
  control.setAttribute("aria-checked", before !== "true");
  return () => control.setAttribute("aria-checked", before);
}

async function api(path, body) {
  const button = tapped;
  if (!button) return send(path, body);
  tapped = null;
  working++;
  const takeBack = foresee(button), list = button.matches("select"), look = (list ? button.parentNode : button).classList;
  look.add("busy");
  if (list) button.disabled = true;
  button.setAttribute("aria-busy", "true");
  const late = setTimeout(() => toast("Still working on it"), 2500);
  try {
    return await send(path, body);
  } catch (error) {
    takeBack();
    throw error;
  } finally {
    clearTimeout(late);
    working--;
    look.remove("busy");
    button.removeAttribute("aria-busy");
    if (list) {
      button.disabled = false;
      if (document.activeElement === document.body) refocus(button);  // which disabling took away
    }
  }
}

// The other pages. Each has an address of its own, after #, so that the phone's Back leaves
// it. More can follow a slash: which device, and what of it. An address is never rewritten in
// place: "Desktop site" in Android's Chrome would go back to what it was before.

const PAGES = {};  // address -> {box, load}: the element, and what fills it
let shownAt = null;
const page = () => PAGES[location.hash.slice(1).split("/")[0]];

function route() {
  if (!state) return;
  const to = page(), boxes = [$("home"), ...Object.values(PAGES).map(p => p.box)], shown = to ? to.box : $("home");
  if (!shown.hidden && location.hash === shownAt) return;
  if ($("sheet").open && open?.dirty?.()) {  // the phone's Back, with something not saved. `open` itself goes a moment after the sheet
    history.forward();
    return leave();
  }
  if ($("sheet").open) closeSheet();
  boxes.forEach(box => { box.hidden = box !== shown; });
  shownAt = location.hash;
  scrollTo(0, 0);
  to?.load();
}
window.addEventListener("hashchange", route);
function goTo(address) {
  location.hash = address;
  history.replaceState({inside: true}, "");  // there is a page of this app to go back to
}
function goBack() {
  if (history.state?.inside) history.back();
  else location.hash = "";
}

// Words

function clockTime(seconds) {
  const when = new Date(seconds * 1000), today = new Date();
  const time = when.toLocaleTimeString([], {hour: "numeric", minute: "2-digit"});
  return when.toDateString() === today.toDateString() ? time
    : `${when.toLocaleDateString([], {weekday: "short"})} ${time}`;
}
const whenText = d => `Until ${clockTime(d.next.at)}, then ${nameOf(d.next.mode)}`;
const onlineText = ({mode, next}) => `${mode === "on" ? "On" : "Off"}${next ? ` until ${clockTime(next.at)}` : ""}`;
function amount(n, units) {
  let i = 0;
  while (n >= 999.5 && i < units.length - 1) { n /= 1000; i++; }
  return `${n >= 99.5 || !i ? Math.round(n) : n.toPrecision(2)} ${units[i]}`;
}
const bytes = n => amount(n, ["bytes", "kB", "MB", "GB", "TB"]);
const speed = n => amount(8 * n, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]);
const dayTime = minutes => new Date(2000, 0, 1, 0, minutes).toLocaleTimeString([], {hour: "numeric", minute: "2-digit"});
const nowMinutes = () => new Date().getHours() * 60 + new Date().getMinutes();

// Choosing a profile, from the list that the phone or browser shows for it: there may be
// many. `blank` stands for none of them, and can be chosen only if it is `free`.
function chooser(id, label, current, {ids = modes(), name = nameOf, blank = "", free = false, set = "", style = ""} = {}) {
  const option = (value, text, more = "") => `<option value="${esc(value)}" ${value === (current || "") ? "selected" : ""} ${more}>${esc(text)}</option>`;
  return `<span class="choose ${style && "tint"}" style="${style}"><select id="${id}" aria-label="${esc(label)}" ${set && `data-set="${set}"`}>${blank && option("", blank, free ? "" : "disabled")}${
    ids.map(m => option(m, name(m))).join("")}</select></span>`;
}
// Drawing the page again would close such a list while someone reads it.
let reading = false;
const SHOWS_OPEN = CSS.supports("selector(select:open)");
const choosing = () => reading && (!SHOWS_OPEN || Boolean(document.querySelector("select:open")));
for (const how of ["focusin", "pointerdown", "keydown"])  // one that has the focus already can be opened again
  document.addEventListener(how, e => { reading = e.target.matches("select"); });
document.addEventListener("focusout", () => { reading = false; });
// What had the focus gets it again. No person opens the list by this.
const refocus = el => { el?.focus({preventScroll: true}); reading = false; };
document.addEventListener("change", e => {
  if (!e.target.matches("select[data-set]")) return;
  reading = false;
  tapped = e.target;
  setMode(e.target.dataset.set, e.target.value);
  tapped = null;
});

// A day as zones {from, to, mode}. The last may run past midnight; mode null
// means nothing is scheduled then.
function zones(changes) {
  if (!changes.length) return [{from: 0, to: 0, mode: null, whole: true}];
  return changes.map((c, i) => ({from: c.at, to: changes[(i + 1) % changes.length].at, mode: c.mode, whole: changes.length === 1}));
}
const inZone = (z, minute) => z.whole || (minute - z.from + 1440) % 1440 < (z.to - z.from + 1440) % 1440;
const span = z => z.whole ? 1440 : (z.to - z.from + 1440) % 1440;
// A zone over midnight is two pieces of the bar.
const pieces = z => z.whole ? [[0, 1440]] : z.to > z.from || z.to === 0 ? [[z.from, z.to || 1440]] : [[z.from, 1440], [0, z.to]];
const share = minutes => `${(minutes / 14.4).toFixed(2)}%`;
const strip = (changes, tintOf = TRACKS.profile.tint) => `<span class="strip">${zones(changes).flatMap(z => pieces(z).map(([a, b]) =>
  `<i class="${z.mode ? "tint" : "blank"}" style="${z.mode ? tintOf(z.mode) : ""};left:${share(a)};width:${share(b - a)}"></i>`)).join("")}<u style="left:${share(nowMinutes())}"></u></span>`;

// `at` tells apart the same switch on two pages.
const onlineToggle = (d, at = "") => toggle(`${at}net-${d.mac}`, d.internet.mode === "on", "Internet", onlineText(d.internet), `data-net="${d.mac}" aria-label="Internet for ${esc(d.name)}"`);

// How a device is connected: by Wi-Fi, by one of the router's ports, or not known.
const LINKS = {
  wifi: '<path d="M2.5 9.5a14 14 0 0 1 19 0M5.8 13a9.3 9.3 0 0 1 12.4 0M9 16.4a4.6 4.6 0 0 1 6 0"/><circle cx="12" cy="19.6" r=".7"/>',
  cable: '<path d="M3.5 5h17v10.5H17V19H7v-3.5H3.5zM7.6 5v4M10.5 5v4M13.5 5v4M16.4 5v4"/>',
  unknown: '<path d="M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M3 12h18M12 3c-5 5-5 13 0 18M12 3c5 5 5 13 0 18"/>'};
const linkOf = link => !link ? "unknown" : link === "wifi" ? link : "cable";
const linkText = link => !link ? "" : link === "wifi" ? "Wi-Fi" : /^\d+$/.test(link) ? `Cable, port ${link}` : `Cable, ${link}`;
// Of one that is set up. The router hears nothing of a device that sleeps, so it may not know yet; and what it knew may be out of its port.
const linkOfDevice = d => !d.link ? "Asleep or away" : d.linked ? linkText(d.link) : `Not connected. Last: ${linkText(d.link)}`;
const linkArt = (link, extra = "", more = "") => `<svg class="art net ${extra}" viewBox="0 0 24 24" aria-hidden="true">${LINKS[linkOf(link)]}${more}</svg>`;
const CROSS = '<path class="gap" d="M4 3l16 18"/><path d="M4 3l16 18"/>';

// The colour of a card is that of the internet, and follows the switch: see app.css. The
// profile has its own colour on a part of it.
function card(d) {
  const small = d.mac === "others" ? "Devices you have not set up" : [linkOfDevice(d), d.use.today && `${bytes(d.use.today)} today`].filter(Boolean).join(" · ");
  return `<article class="device" data-mode="${d.mode}">${linkArt(d.link, "on")}${linkArt(d.link, "off", CROSS)}
    <button class="name" id="name-${d.mac}" data-one="${d.mac}"><span><b>${esc(d.name)}</b>${small && `<small>${small}</small>`}</span></button>
    ${onlineToggle(d)}
    <div class="on-it tint" style="${tintOf(d.mode)}">${art(profileOf(d.mode))}${chooser(`mode-${d.mac}`, `Profile of ${d.name}`, d.mode, {set: d.mac})}
    ${d.next ? `<button class="when" id="when-${d.mac}" data-timer="${d.mac}">${CLOCK}<span>${esc(whenText(d))}</span></button>` : ""}</div>
  </article>`;
}

// All your devices together. "Everything else" is none of them. The switch is on while one is.
const common = devices => new Set(devices.map(d => d.mode)).size === 1 ? devices[0].mode : "";
const chooserAll = (at = "") => chooser(`${at}mode-all`, "Profile of all your devices", common(state.devices), {set: "all", blank: common(state.devices) ? "" : "Different profiles"});
function onlineAll(at = "") {
  const off = state.devices.filter(d => d.internet.mode === "off").length;
  return toggle(`${at}net-all`, off < state.devices.length, "Internet", !off ? "On" : off === state.devices.length ? "Off" : `Off for ${off} of ${state.devices.length}`,
    'data-net="all" aria-label="Internet for all your devices"');
}

const toggle = (id, on, text, more = "", extra = "") => `<button class="toggle" id="${id}" role="switch" aria-checked="${on}" ${extra}><span>${text}${more && `<small>${esc(more)}</small>`}</span><i></i></button>`;

function protectionText({on, until}) {
  if (on) return "For every device";
  return until ? `Off for every device until ${timeOf(until)}` : "Off for every device";
}

const adguardAddress = () => state.adguard.startsWith(":") ? `http://${location.hostname}${state.adguard}/` : state.adguard;

function draw() {
  drawBell();
  const {devices, others, strangers} = state;
  const seen = d => ({...d, use: bytes(d.use.today)});  // the speed changes all the time, and is not on this page
  const key = JSON.stringify([state.installed, state.profiles, devices.map(seen), seen(others), strangers, state.schedules_on, state.protection?.on, state.protection?.until && Math.floor(state.protection.until / 60), Math.floor(nowMinutes() / 10)]);
  if (key === drawn || choosing()) return;
  drawn = key;
  const focus = document.activeElement?.id;
  $("all").innerHTML = `<button class="name" id="name-all" data-one="all"><span><b>All your devices</b></span></button>
    ${devices.length < 2 ? "" : chooserAll() + onlineAll()}
    <div class="house">${toggle("schedules", state.schedules_on, "Schedules")}
      ${state.protection ? toggle("protection", state.protection.on, "AdGuard protection", protectionText(state.protection)) : ""}</div>`;
  $("devices").innerHTML = (devices.length ? devices.map(card).join("") : `<div class="empty"><h2>No devices yet</h2>
      <p>Give each device a name, and switch it on its own.</p>
      <button class="main" data-add>Add the first device</button></div>`) + card(others);
  $("strangers").innerHTML = strangers.length ? `<h2>Not set up yet</h2>
    <p class="soft">These are on the network and follow Everything else.</p>
    <ul class="rows">${strangers.map(d => `<li>${linkArt(d.link)}<div><b>${esc(d.name || "Unnamed device")}</b><small>${[linkText(d.link), d.ip].filter(Boolean).map(esc).join(" · ")}</small></div>
      <button class="plain" data-stranger="${esc(d.mac)}">Set up</button></li>`).join("")}</ul>` : "";
  const {installed} = state;
  $("about").hidden = !installed;
  if (installed) $("about").innerHTML = `Version ${installed.number}${installed.newer ? ". <b>Update available</b>" : ""}`;
  if (focus && document.activeElement === document.body) refocus($(focus));
}

function show(next) {
  // The app was updated: open the page again, unless something is being edited.
  version ??= next.version;
  if (next.version !== version && !open && !choosing()) return location.reload();
  if (next !== state) apart = Math.abs(next.clock - nowMinutes());
  const first = !state;
  state = next;
  $("loading").hidden = true;
  $("login").hidden = true;
  $("app").hidden = false;
  follow(state.router);
  drawStatus();
  if (working) return;  // drawing would undo what another button shows until it has its answer. The last one draws
  draw();
  if (first) route();
  open?.update?.();
  page()?.update?.();
}

function toast(text, label, action) {
  clearTimeout(toastTimer);
  const box = $("toast");
  if ($("sheet").open) $("sheet").append(box);  // an open sheet covers all that is outside it
  box.innerHTML = `<span>${esc(text)}</span>${label ? `<button>${esc(label)}</button>` : ""}`;
  if (label) box.querySelector("button").onclick = () => { box.innerHTML = ""; action(); };
  else box.style.paddingRight = "20px";
  if (label) box.style.paddingRight = "";
  toastTimer = setTimeout(() => { box.innerHTML = ""; }, label ? 7000 : 4500);
}

// An error stays until it is read. `again` repeats what failed, where that may help.
function failed(error, again) {
  if (error.status === 401 && !$("app").hidden) return askLogin();
  const retry = again && (!error.status || error.status >= 500);
  toast(error.message, retry ? "Try again" : "OK", retry ? again : () => {});
  clearTimeout(toastTimer);
  toastTimer = 0;
}

let acts = 0;  // a refresh that was asked for before an action is out of date after it
let closings = 0, late = false;  // an answer that comes late must not close a sheet that was opened since

async function act(path, body, done, before = closings) {
  acts++;
  try {
    const now = await api(path, body);
    acts++;
    if (toastTimer) $("toast").innerHTML = "";  // its Undo is for what was done before this
    show(now);
    late = closings !== before;
    done?.();
    if (job) refresh();
    return true;
  } catch (error) {
    if (state) show(state);  // with what others brought in the meantime
    failed(error, () => act(path, body, done, before));
    return false;
  } finally {
    late = false;
  }
}

const find = mac => mac === "others" ? state.others : state.devices.find(d => d.mac === mac);
const those = mac => mac === "all" ? state.devices : [find(mac)];
const whose = mac => mac === "all" ? "All your devices" : find(mac).name;

function setMode(mac, mode, track = "profile", more = {}, done = () => {}, before = those(mac)) {
  const {plan, name} = TRACKS[track];
  const undo = before.map(d => ({mac: d.mac, mode: plan(d).mode, until: plan(d).until, then: plan(d).then}));
  if (!more.minutes && before.every(d => plan(d).mode === mode && !plan(d).until)) return done();
  act("modes", {track, changes: before.map(d => ({mac: d.mac, mode, ...more}))}, () => {
    done();
    toast(`${whose(mac)}: ${name(mode)}${more.minutes ? ` until ${clockTime(Date.now() / 1000 + 60 * more.minutes)}` : ""}`, "Undo", () => act("modes", {track, changes: undo}));
  });
}

// All at once cuts off this phone too, so it takes a second tap. If some are off already,
// the others can be switched either way.
function offlineSheet() {
  const {devices} = state, off = devices.filter(d => d.internet.mode === "off"), on = devices.filter(d => !off.includes(d));
  const picks = [[30, "30 min"], [60, "1 hour"], [120, "2 hours"], [180, "3 hours"]], names = them => esc(them.map(d => d.name).join(", "));
  sheet("Internet off for all your devices?", `<p class="warn">This cuts off <b>${names(on)}</b>. If you are using one of them now, that is cut off too, but it still reaches this app at home.</p>
    ${off.length ? `<p>Off already: ${names(off)}.</p>` : ""}
    <div class="actions"><button class="main" data-off="">Turn off</button>
      <button class="plain" data-close>Cancel</button>
      ${off.length ? '<button class="plain" data-all-on>Turn on for all instead</button>' : ""}</div>
    <div class="field"><b>Or turn it off only for a time</b><div class="chips">${picks.map(([m, text]) => `<button data-off="${m}">${text}</button>`).join("")}</div>
      <p class="soft">Then it comes back by itself${off.length ? ", but what is off for longer stays off" : ""}.</p></div>`);
  $("sheet-body").querySelectorAll("[data-off]").forEach(b => { b.onclick = () => {
    const minutes = +b.dataset.off, end = seconds() + 60 * minutes;
    if (!minutes) return setMode("all", "off", "internet", {}, closeSheet);
    const longer = d => d.internet.mode === "off" && !(d.internet.next?.at < end);
    setMode("all", "off", "internet", {minutes, then: "on"}, closeSheet, those("all").filter(d => !longer(d)));
  }; });
  const all = $("sheet-body").querySelector("[data-all-on]");
  if (all) all.onclick = () => setMode("all", "on", "internet", {}, closeSheet);
}

function setOnline(mac) {
  if (mac === "all" && state.devices.some(d => d.internet.mode === "on")) return offlineSheet();
  setMode(mac, those(mac)[0].internet.mode === "on" ? "off" : "on", "internet");
}

// Sheets. `dirty` says whether something in it would be lost, and `back` makes it one
// step of a longer one.

function sheet(title, html, extra = {}) {
  open = extra;
  $("sheet-body").innerHTML = `<div class="top">${extra.back ? `<button class="round" data-back-to aria-label="Back">${BACK}</button>` : ""}<h2 id="sheet-title">${esc(title)}</h2>
    ${extra.back ? "" : `<button class="round" data-close aria-label="Close">${X}</button>`}</div>${html}`;
  if (extra.back) $("sheet-body").querySelector("[data-back-to]").onclick = extra.back;
  if (!$("sheet").open) {
    // A message from before cannot be tapped under the sheet. An error stays until it is read.
    if (toastTimer) $("toast").innerHTML = "";
    else $("sheet").append($("toast"));
    $("sheet").showModal();
  }
  $("sheet").scrollTop = 0;
}
const closeSheet = () => { if (!late) $("sheet").close(); };
$("sheet").addEventListener("close", () => { closings++; document.body.append($("toast")); const was = open; open = null; was?.closed?.(); });
function leave() {
  if (!open?.dirty?.()) return closeSheet();
  toast("This is not saved yet", "Discard it", closeSheet);
}
$("sheet").addEventListener("click", e => {
  if (e.target === $("sheet") || e.target.closest("[data-close]")) leave();
});
$("sheet").addEventListener("cancel", e => { if (open?.dirty?.()) { e.preventDefault(); leave(); } });

// Picking a time: hours, minutes and, where the device uses it, AM or PM.

const HALVES = Boolean(new Intl.DateTimeFormat([], {hour: "numeric"}).resolvedOptions().hour12);

function timePad(at) {
  const hour = Math.floor(at / 60), minute = at % 60;
  const key = (what, value, text, on) => `<button type="button" data-${what}="${value}" aria-pressed="${on}" class="${on ? "on" : ""}">${text}</button>`;
  const hours = HALVES ? Array.from({length: 12}, (_, i) => key("hour", (i + 1) % 12, i + 1, (i + 1) % 12 === hour % 12))
    : Array.from({length: 24}, (_, i) => key("hour", i, i, i === hour));
  return `<div class="pad"><b>Hour</b><div class="keys">${hours.join("")}</div>
    <b>Minutes</b><div class="keys">${Array.from({length: 12}, (_, i) => key("minute", i * 5, String(i * 5).padStart(2, "0"), i * 5 === minute)).join("")}</div>
    ${HALVES ? `<div class="keys half">${key("half", 0, "AM", hour < 12)}${key("half", 720, "PM", hour >= 12)}</div>` : ""}</div>`;
}
// The time after a tap in the pad, or null if the tap was elsewhere.
function padTime(target, at) {
  const {hour, minute, half} = target.closest(".pad button")?.dataset || {};
  if (hour) return +hour * 60 + (HALVES && at >= 720 ? 720 : 0) + at % 60;
  if (minute) return at - at % 60 + +minute;
  return half ? at % 720 + +half : null;
}
const timeButton = (id, label, at, open) => `<div class="field"><span>${label}</span><button type="button" class="time ${open ? "on" : ""}" id="${id}"
  aria-label="${label}" aria-expanded="${Boolean(open)}">${at === null ? "Pick a time" : dayTime(at)}</button></div>`;

function timerSheet(device, track = "profile") {
  const {ids, name, other, plan} = TRACKS[track], now = plan(device), online = track === "internet";
  // The internet is mostly wanted off for a while, or on for a while when it is off.
  let mode = online && !now.until ? other(now.mode) : now.mode, minutes = null, at = null, open = false, then = now.then || other(mode);
  const picks = [[30, "30 min"], [60, "1 hour"], [120, "2 hours"], [180, "3 hours"]];
  const render = () => {
    const top = $("sheet").scrollTop;
    sheet(`${name(mode)} for a while`, `<p>A timer for ${esc(device.name)}, just this once. It does not change the schedule.</p>
      ${online ? `<div class="pick" style="--n:2" role="group" aria-label="What for a while">${ids().map(m =>
        `<button data-way="${m}" class="${m === mode ? "on" : ""}" aria-pressed="${m === mode}">${m === "off" ? "Off, then on" : "On, then off"}</button>`).join("")}</div>` : ""}
      <div class="field"><b>For how long?</b><div class="chips">
        ${picks.map(([m, text]) => `<button data-m="${m}" class="${minutes === m ? "on" : ""}">${text}</button>`).join("")}</div></div>
      ${timeButton("at", "Or until", at, open)}${open ? timePad(at) : ""}
      ${online ? "" : `<div class="field"><b>Then switch to</b>${chooser("then", "Then switch to", then, {ids: ids().filter(m => m !== mode)})}</div>`}
      ${now.day.length ? '<p class="soft">If a scheduled change comes first, it ends the timer.</p>' : ""}
      <div class="actions"><button class="main" id="start">Start the timer</button>
        ${now.until ? '<button class="plain" id="forever">Remove the timer</button>' : ""}</div>`);
    $("sheet").scrollTop = top;
    $("sheet-body").querySelectorAll("[data-m]").forEach(b => { b.onclick = () => { minutes = +b.dataset.m; at = null; open = false; render(); }; });
    $("sheet-body").querySelectorAll("[data-way]").forEach(b => { b.onclick = () => { mode = b.dataset.way; then = other(mode); render(); }; });
    if ($("then")) $("then").onchange = e => { then = e.target.value; };
    $("at").onclick = () => {
      open = !open;
      minutes = null;
      at ??= (Math.floor(nowMinutes() / 60) + 1) % 24 * 60;
      render();
    };
    if (open) $("sheet-body").querySelector(".pad").onclick = e => {
      at = padTime(e.target, at) ?? at;
      render();
    };
    $("start").onclick = () => {
      const change = {mac: device.mac, mode, then};
      if (minutes) change.minutes = minutes;
      else if (at !== null) {
        const end = new Date();
        end.setHours(0, at, 0, 0);
        if (end <= new Date()) end.setDate(end.getDate() + 1);
        change.until = Math.floor(end / 1000);
      } else return toast("Pick how long, or an end time");
      act("modes", {track, changes: [change]}, closeSheet);
    };
    if ($("forever")) $("forever").onclick = () => act("modes", {track, changes: [{mac: device.mac, mode: now.mode}]}, closeSheet);
  };
  render();
}

function protectionSheet() {
  const picks = [[10, "10 min"], [30, "30 min"], [60, "1 hour"], [180, "3 hours"]];
  sheet("Turn off AdGuard protection?", `<p>AdGuard then blocks nothing on any device, whatever its profile. It is the same switch as on AdGuard's own page.</p>
    <p class="soft">For one device, change its profile instead.</p>
    <div class="field"><b>Turn it off for</b><div class="chips">${picks.map(([m, text]) => `<button data-off="${m}">${text}</button>`).join("")}</div></div>
    <div class="actions"><button class="plain danger" data-off="">Until I turn it on again</button></div>`);
  $("sheet-body").querySelectorAll("[data-off]").forEach(b => { b.onclick = () =>
    act("protection", {on: false, minutes: b.dataset.off ? +b.dataset.off : null}, () => { closeSheet(); toast(`AdGuard protection: ${protectionText(state.protection)}`); }); });
}

const privateMac = mac => "26ae".includes(mac[1]);

function sure(button, text, action) {
  if (button.dataset.sure) return action();
  button.dataset.sure = 1;
  const before = button.textContent;
  button.textContent = text;
  setTimeout(() => { if (button.isConnected) { delete button.dataset.sure; button.textContent = before; } }, 5000);
}

function deviceSheet(device) {
  const known = find(device.mac);
  sheet(known ? device.name : "Set up this device", `<form id="device" class="actions">
    <div class="field"><label for="device-name">Name</label>
      <input id="device-name" maxlength="40" autocomplete="off" placeholder="Such as Blue iPad" value="${esc(device.name)}" required></div>
    ${known ? "" : `<div class="field"><b>Start on</b>${chooser("start-on", "Start on", state.default)}</div>`}
    <dl class="facts">${known || device.link ? `<dt>Connection</dt><dd>${esc(known ? linkOfDevice(known) : linkText(device.link))}</dd>` : ""}<dt>Address</dt><dd>${esc(device.ip || "Not on the network now")}</dd>
      <dt>Hardware address</dt><dd>${esc(device.mac)}</dd></dl>
    ${privateMac(device.mac) ? '<p class="soft">This device uses a private Wi-Fi address. On an iPhone or iPad, keep it on Fixed for this network, or it will need setting up again.</p>' : ""}
    <button class="main">Save</button>
    ${known ? '<button type="button" class="plain danger" id="drop">Remove</button>' : ""}</form>`);
  $("device").onsubmit = e => {
    e.preventDefault();
    const name = $("device-name").value;
    act("devices/put", known ? {mac: device.mac, name} : {mac: device.mac, name, mode: $("start-on").value},
      () => { closeSheet(); toast(known ? "Saved" : `${name} is set up`); });
  };
  if ($("drop")) $("drop").onclick = e => sure(e.target, "It then follows Everything else. Tap again to remove",
    () => act("devices/remove", {mac: device.mac}, () => { closeSheet(); if (page() === PAGES.device && where().who === device.mac) goBack(); }));
}

const KEYS = {  // what can be changed: which one proves who asks, what the new one must be, and what to know
  app: {title: "Change PIN", now: "PIN now", fresh: "New PIN, 6 digits", again: "New PIN again", fits: /^[0-9]{6}$/, wrong: "The new PIN needs 6 digits",
    note: "Every other phone and browser is then logged out of this app.", done: "PIN changed", path: "password"},
  adguard: {title: "Change AdGuard's password", now: "PIN of this app", fresh: "New password, at least 6 characters", again: "New password again", fits: /^.{6,}$/, wrong: "The new password needs at least 6 characters",
    note: "For AdGuard's own pages. The user name there is admin. New websites do not open for some seconds while it changes.", done: "AdGuard's password changed", path: "other-password"},
  router: {title: "Change the router's password", now: "The router's password now", fresh: "New password, at least 8 characters", again: "New password again", fits: /^.{8,}$/, wrong: "The new password needs at least 8 characters",
    note: "For the router's own pages. The user name there is root. Write it down: this app cannot show it.", done: "The router's password changed", path: "other-password"},
};

function passwordSheet(of) {
  const key = KEYS[of], pin = 'inputmode="numeric" maxlength="6"';
  const field = (id, label, use, digits) => `<div class="field"><label for="${id}">${label}</label>
    <input id="${id}" type="password" ${digits ? pin : 'maxlength="72"'} autocomplete="${use}" required></div>`;
  sheet(key.title, `<form id="passwords" class="actions" novalidate>
    ${field("old-password", key.now, of === "app" ? "current-password" : "off", of !== "router")}
    ${field("new-password", key.fresh, "new-password", of === "app")}
    ${field("same-password", key.again, "new-password", of === "app")}
    <p class="error" id="password-error" role="alert"></p>
    <button class="main">${key.title}</button>
    <p class="soft">${key.note}</p></form>`);
  $("passwords").onsubmit = async e => {
    e.preventDefault();
    const [password, wanted, again] = ["old-password", "new-password", "same-password"].map(id => $(id).value);
    const say = text => { if ($("password-error")) $("password-error").textContent = text; else toast(text); };
    say("");
    if (!password) return say(of === "router" ? "Type the password the router has now" : "Type the PIN you use now");
    if (!key.fits.test(wanted)) return say(key.wrong);
    if (wanted !== again) return say("The two new ones are not the same");
    const before = closings;
    try {
      await api(key.path, {of, password, new: wanted});
      if (closings === before) closeSheet();
      toast(key.done);
    } catch (error) {
      if (error.status === 401) askLogin();
      else say(error.message);
    }
  };
}

async function pairSheet() {
  const was = open;
  if (!await act("pairing/start", {}) || open !== was) return;  // something else was opened meanwhile
  const stop = () => { if (state?.pairing) api("pairing/stop", {}).catch(() => {}); };
  let shown = "";
  const update = () => {
    const p = state.pairing, now = p ? (p.mac ? "found" : p.code) : "over";
    if (now === shown) return;
    shown = now;
    if (now === "found") {
      const device = {mac: p.mac, name: find(p.mac)?.name || p.host_name, ip: p.ip, link: p.link};
      open = null;
      return deviceSheet(device);
    }
    if (now === "over") return sheet("The code has run out", '<button class="main" id="again">Get a new code</button>',
      {update, closed: stop}), $("again").onclick = () => pairSheet();
    sheet("Add a device", `<p>Connect the device to this router's Wi-Fi and point its camera at this:</p>
        ${qr(`${state.setup_url}#${p.code}`)}
        <p>No camera? Open this address on it</p>
        <p class="site">${esc(state.setup_url)}</p><p>and type this code:</p>
        <div class="code" aria-label="${p.code.split("").join(" ")}">${p.code.split("").map(d => `<span>${d}</span>`).join("")}</div>
        <p class="soft">If its browser asks to find nearby devices, tap Allow.</p>
        <p class="wait soft">Waiting for the device</p>`, {update, closed: stop});
  };
  update();
}

// Events, login, refresh

document.addEventListener("click", e => {
  const b = e.target.closest("button");
  if (!b || b.closest("dialog")) return;
  const {edit, timer, plan, stranger, one, net, track} = b.dataset;
  if (timer) timerSheet(find(timer), track);
  else if (plan) planSheet(plan, track);
  else if (net) setOnline(net);
  else if (one) goTo(`device/${one}${track ? `/${track}` : ""}`);
  else if (b.id === "protection") {
    if (state.protection.on) protectionSheet();
    else act("protection", {on: true}, () => toast("AdGuard protection is on"));
  } else if (b.id === "schedules") act("schedules", {on: !state.schedules_on}, () =>
    toast(state.schedules_on ? "Schedules are on. They act from the next change" : "Schedules are off. Every device stays as it is"));
  else if (edit) deviceSheet(find(edit));
  else if (stranger) deviceSheet(state.strangers.find(d => d.mac === stranger));
  else if (b.id === "add-top" || b.id === "add-bottom" || "add" in b.dataset) pairSheet();
  else if (b.id === "to-library") goTo("profiles");
  else if (b.id === "to-history") goTo("history");
  else if (b.id === "to-notices") goTo("notices");
  else if (b.id === "to-the-router" || b.id === "to-clash") goTo("router");
  else if (b.id === "to-air") act("measure", {}, () => goTo("router"));
  else if (b.id === "about") updateSheet();
  else if (b.dataset.key) passwordSheet(b.dataset.key);
  else if (b.id === "log-out") api("logout", {}).then(askLogin, failed);
});

// The schedule of one device, of Everything else, or of all your devices

function planSheet(mac, track = "profile") {
  const {ids, name, tint, other, plan, house} = TRACKS[track], online = track === "internet", what = online ? "internet schedule" : "schedule";
  const shared = mac === "all", device = shared ? null : find(mac), body = $("sheet-body");
  const underneath = shared || mac === "others" ? [] : house();
  const blankName = underneath.length ? `House ${what}` : "Not set";
  const houseSays = zones(underneath).filter(z => z.mode).map(z => `${esc(name(z.mode))} ${z.whole ? "all day" : `from ${dayTime(z.from)} to ${dayTime(z.to)}`}`).join(", ");
  let follows = shared || plan(device).follows;
  let changes = (shared ? house() : plan(device).schedule).map(c => ({...c}));
  let picked = changes.length ? zones(changes).find(z => inZone(z, nowMinutes())).from : 0;
  const chosen = () => zones(changes).find(z => z.from === picked) || zones(changes)[0];

  // Editing works on the day as 1440 minutes, so zones can never overlap.
  const minutes = () => { const all = zones(changes); return Array.from({length: 1440}, (_, m) => all.find(z => inZone(z, m)).mode); };
  function keep(day, at) {
    changes = day.flatMap((mode, m) => mode !== day.at(m - 1) ? [{at: m, mode}] : []);
    if (!changes.length && day[0]) changes = [{at: 0, mode: day[0]}];
    picked = zones(changes).find(z => inZone(z, at)).from;
  }
  function paint(day, from, to, mode) {
    for (let m = from; m !== to; m = (m + 1) % 1440) day[m] = mode;
  }
  function resize(from, to) {
    const z = chosen(), day = minutes(), before = day.at(z.from - 1), after = day[z.to];
    paint(day, z.from, z.to, from !== z.from ? before : after);
    paint(day, from, to, z.mode);
    keep(day, from);
  }
  // While an end moves, every step starts from how things were before, so a
  // neighbour that is passed over comes back.
  let pad = null;
  const lift = end => ({end, changes, picked, at: chosen()[end]});
  function place(moving, at) {
    ({changes, picked} = moving);
    moving.at = at;
    const z = chosen(), next = {from: z.from, to: z.to, [moving.end]: at};
    if (next.from !== next.to) resize(next.from, next.to);
    render();
  }

  function render() {
    const z = chosen(), all = zones(changes), slim = span(z) < 150 ? "slim" : "";
    const under = zones(underneath).filter(u => u.mode);
    body.querySelector(".bar24").innerHTML = `<div class="track">
      ${under.flatMap(u => pieces(u).map(([a, b]) => `<i class="under tint" style="${tint(u.mode)};left:${share(a)};width:${share(b - a)}"><span>${b - a > 200 ? esc(name(u.mode)) : ""}</span></i>`)).join("")}
      ${all.flatMap(o => pieces(o).map(([a, b]) => `<button data-zone="${o.from}" class="zone ${o.mode ? "tint" : "blank"} ${o.from === z.from ? `on ${slim}` : ""}"
        data-mode="${o.mode || ""}" style="${o.mode ? tint(o.mode) : ""};left:${share(a)};width:${share(b - a)}" aria-label="${o.mode ? esc(name(o.mode)) : blankName}, ${dayTime(o.from)} to ${dayTime(o.to)}"><span>${o.mode && b - a > 200 ? esc(name(o.mode)) : ""}</span></button>`)).join("")}
      <u style="left:${share(nowMinutes())}"></u></div>
      ${z.whole ? "" : [["from", z.from, "Start"], ["to", z.to, "End"]].map(([end, at, says]) => `<b class="grip ${slim}" data-end="${end}" tabindex="0" role="slider"
        aria-label="${says}" aria-valuemin="0" aria-valuemax="1439" aria-valuenow="${at}" aria-valuetext="${dayTime(at)}" style="left:${share(end === "to" && !at ? 1440 : at)}"></b>`).join("")}
      <div class="hours"><span>12 AM</span><span>6 AM</span><span>Noon</span><span>6 PM</span><span>12 AM</span></div>`;
    body.querySelector(".zone-edit").innerHTML = `
      <h3>${z.whole ? "All day" : `${dayTime(z.from)} to ${dayTime(z.to)}${z.mode && z.to < z.from && z.to ? ", overnight" : ""}`}</h3>
      ${chooser("paint", online ? "Internet for this time" : "Profile for this time", z.mode, {ids: ids(), name, blank: blankName, free: true, style: z.mode ? tint(z.mode) : ""})}
      ${z.whole ? "" : `<div class="ends">${timeButton("from", "Starts", pad?.end === "from" ? pad.at : z.from, pad?.end === "from")}
        ${timeButton("to", "Ends", pad?.end === "to" ? pad.at : z.to, pad?.end === "to")}</div>${pad ? timePad(pad.at) : ""}`}
      ${z.mode ? "" : `<p class="soft">${underneath.length ? `At this time ${esc(device.name)} does what the house ${what} says. That is: ${houseSays}. It is the paler colour in the bar.` : `Nothing is scheduled at this time. ${online ? "The internet goes back to how it was before." : "The device goes back to the profile it had before."}`}</p>`}`;
  }

  const now = () => JSON.stringify([follows, changes]), before = now();
  sheet(shared ? `House ${what}` : `${online ? "Internet schedule" : "Schedule"} for ${device.name}`, `${shared ? "" : toggle("follow", follows, mac === "others" ? "Use this schedule" : "Use schedules")}
    <div class="bar24"></div><div class="zone-edit"></div>
    <button class="plain" id="more">Add a period</button>
    <p class="soft">${online ? "The internet" : "The profile"} switches once, when a period starts or ends. If you switch by hand, that stays until the next one.
      ${shared ? "This is for all the devices you have set up. A period set on one device comes first. Everything else has its own schedule." : ""}</p>
    <div class="keep"><button class="main" id="save-plan">Save</button></div>`, {dirty: () => now() !== before});
  render();

  const bar = body.querySelector(".bar24"), ends = () => bar.querySelector(".track").getBoundingClientRect();
  bar.onclick = e => {
    if (e.target.closest(".grip") || !e.target.closest(".track")) return;
    const key = e.target.closest("[data-zone]"), box = ends(), x = e.clientX - box.x;
    // A short zone is hard to hit, so a tap close to one picks it.
    const near = e.detail === 0 ? null : zones(changes).flatMap(z => pieces(z).map(([a, b]) => ({z, wide: (b - a) / 1440 * box.width,
      off: Math.abs((a + b) / 2880 * box.width - x)}))).filter(p => p.wide < 40 && p.off < 22).sort((a, b) => a.off - b.off)[0];
    picked = near ? near.z.from : +key.dataset.zone;
    pad = null;
    render();
  };
  // Drag the ends of the chosen zone, or use the arrow keys, in steps of 15 minutes.
  let held = null;
  const drag = (moving, at) => {
    const z = chosen(), next = {from: z.from, to: z.to, [moving.end]: at};
    const longer = (next.to - next.from + 1440) % 1440;
    if (at === moving.at || !longer || Math.abs(longer - span(z)) > 720) return;  // past the other end
    place(moving, at);
  };
  bar.onpointerdown = e => {
    const grip = e.target.closest(".grip");
    if (!grip) return;
    pad = null;
    held = lift(grip.dataset.end);
    render();
    bar.setPointerCapture(e.pointerId);
    e.preventDefault();
  };
  bar.onpointermove = e => {
    if (!held) return;
    const box = ends(), at = Math.min(1, Math.max(0, (e.clientX - box.x) / box.width)) * 1440;
    drag(held, Math.round(at / 15) * 15 % 1440);
  };
  bar.onpointerup = bar.onpointercancel = () => { held = null; };
  bar.onkeydown = e => {
    const by = {ArrowRight: 15, ArrowUp: 15, ArrowLeft: -15, ArrowDown: -15}[e.key], grip = e.target.closest(".grip");
    if (!by || !grip) return;
    e.preventDefault();
    const {end} = grip.dataset;
    pad = null;
    drag(lift(end), (chosen()[end] + by + 1440) % 1440);
    bar.querySelector(`[data-end=${end}]`)?.focus();
  };
  const edit = body.querySelector(".zone-edit");
  edit.onclick = e => {
    const time = e.target.closest(".time");
    if (time) {
      pad = pad?.end === time.id ? null : lift(time.id);
      return render();
    }
    const at = pad && padTime(e.target, pad.at);
    if (at === null) return;
    if (at === chosen()[pad.end === "from" ? "to" : "from"]) toast("The start and the end are the same");
    place(pad, at);
  };
  edit.onchange = e => {
    const z = chosen(), day = minutes(), mode = e.target.value || null;
    pad = null;
    if (z.whole) day.fill(mode); else paint(day, z.from, z.to, mode);
    keep(day, z.from);
    render();
    $("paint").focus({preventScroll: true});
  };
  $("more").onclick = () => {
    const day = minutes();
    pad = null;
    if (!changes.length) {
      paint(day, 1320, 420, ids()[0]);  // most often a night
      keep(day, 1320);
    } else {
      const longest = zones(changes).reduce((a, b) => span(b) > span(a) ? b : a), long = Math.min(120, Math.floor(span(longest) / 45) * 15);
      if (!long) return toast("There is no room for another period");
      const from = Math.round((longest.from + (span(longest) - long) / 2) / 15) * 15 % 1440;
      paint(day, from, (from + long) % 1440, longest.mode === ids()[0] ? other(ids()[0]) : ids()[0]);
      keep(day, from);
    }
    render();
  };
  if ($("follow")) $("follow").onclick = () => { follows = !follows; $("follow").setAttribute("aria-checked", follows); };
  $("save-plan").onclick = () => act("schedule", {track, mac, follows, changes}, () => {
    closeSheet();
    const now = shared ? null : plan(find(mac)), next = now?.next;
    toast(!state.schedules_on ? "Saved. Schedules are switched off for all devices"
      : next && now.day.length ? `Next change: ${name(next.mode)} at ${clockTime(next.at)}` : "Saved");
  });
}

// What the profiles do, from AdGuard's settings now

const ICON = {
  open: '<svg class="open" viewBox="0 0 24 24" aria-label="Opens"><circle cx="12" cy="12" r="11"/><path d="M7 12.5l3.4 3.4L17 9"/></svg>',
  blocked: '<svg class="blocked" viewBox="0 0 24 24" aria-label="Blocked"><circle cx="12" cy="12" r="11"/><path d="M7.5 12h9"/></svg>',
  none: '<svg class="none" viewBox="0 0 24 24" aria-label="Not used"><circle cx="12" cy="12" r="10"/></svg>',
};
const SEARCH = {google: "Google", bing: "Bing", duckduckgo: "DuckDuckGo", ecosia: "Ecosia",
  pixabay: "Pixabay", yandex: "Yandex", youtube: "YouTube"};
const line = (icon, title, text = "") => `<li>${ICON[icon]}<div><b>${title}</b>${text && `<p>${text}</p>`}</div></li>`;
const plural = (n, one) => `${n.toLocaleString()} ${one}${n === 1 ? "" : "s"}`;

function explainProfile(p, x) {
  const fold = ({name, domains}) => `<details><summary>${esc(name)}<span>${domains.length}</span></summary><p>${domains.map(esc).join("<br>")}</p></details>`;
  const some = parts => parts.filter(Boolean).join("<br>");
  const lists = p.lists && some([...x.lists.map(l => `${esc(l.name)}, ${plural(l.rules, "rule")}`), x.own_rules && `${plural(x.own_rules, "rule")} of your own`]);
  // Those the house blocks at all times need no second mention.
  const own = p.block_services.filter(s => !p.services || x.services_pause || !x.services.includes(s));
  const services = some([p.services && x.services.map(esc).join(", "), p.services && x.services_pause && "Paused at times set in AdGuard",
    own.length && `Only in this profile: ${own.map(esc).join(", ")}`]);
  const search = p.safe_search.map(k => SEARCH[k] || esc(k)).join(", ");
  const filters = [
    [lists, "Ads and trackers", lists, "No list is used"],
    [p.blocks.length, "Sites blocked in this profile", p.blocks.map(s => `${esc(s.name)}: ${s.domains.map(esc).join(", ")}`).join("<br>")],
    [services, "Apps and services", services, "None"],
    [p.adult, "Adult sites", "AdGuard's parental control", "AdGuard's parental control is off"],
    [p.malware, "Malware and scams", "AdGuard's safe browsing", "AdGuard's safe browsing is off"],
    [search, "Explicit search results", `Safe search is locked on: ${search}`, "AdGuard's safe search is off"],
  ];
  const {blocks, name} = x.upstream;
  const opens = x.opens.length ? line("open", "Opened by AdGuard's own allow rules and rewrites as well", x.opens.map(esc).join("<br>")) : "";
  const common = filters.filter(([on, , , off]) => on || off).map(([on, title, yes, no]) => line(on ? "blocked" : "none", title, on ? yes : no)).join("")
    + line(blocks ? "blocked" : "none", blocks ? `${blocks[0].toUpperCase()}${blocks.slice(1)}, ${p.adult || p.malware ? "a second time" : "by the DNS service"}` : "The DNS service behind AdGuard",
      `${esc(name)} answers what AdGuard lets through${blocks ? ", and blocks these in every profile" : ""}`);
  const body = !p.only ? `<ul>${line("open", `Everything${filters.some(([on]) => on) || blocks ? ", except:" : ""}`)}${common}${p.blocks.length || own.length ? opens : ""}</ul>`
    : !p.only.length ? `<ul>${line("blocked", "Everything", opens ? "No other site or app opens" : "No site or app opens")}${opens}</ul>`
      : `<ul>${line("open", `Only ${p.only.length === 1 ? "this service" : `these ${p.only.length} services`}`, "Tap one for its domains, with the servers it needs")}</ul>
      <div class="sites">${p.only.map(fold).join("")}</div>
      <ul>${line("blocked", "Everything else", "Any site or app that is not listed")}
      ${opens}</ul>
      <h4>Blocked even inside the listed sites</h4><ul>${common}</ul>`;
  return `<section class="mode" data-is="${p.id}"><div class="cap tint" style="${tint(p)}">${art(p)}<h3>${esc(p.name)}</h3><p>${esc(p.says)}</p>
    ${p.id === x.default ? "<strong>Now used for devices you have not set up</strong>" : ""}</div>${body}</section>`;
}

const explained = facts => !facts.protection ? `AdGuard's protection is off. Until it is on again, everything opens in every profile${facts.upstream.blocks ? `, except what ${facts.upstream.name} blocks` : ""}.`
  : !facts.filtering ? "AdGuard's filtering is off. Until it is on again, no profile's list of sites works, and nothing is blocked by a list." : "";

// The app's own version, updates, and the way back

async function updateSheet() {
  let now, timer = 0, gone = false;
  const was = open;
  try {
    now = (await api("updates")).updates;
  } catch (error) {
    return failed(error, updateSheet);
  }
  if (open !== was) return;  // something else was opened meanwhile
  const start = now.installed.hash;
  const day = at => new Date(at * 1000).toLocaleDateString([], {day: "numeric", month: "short", year: "numeric"});
  const commit = c => {
    const short = c.hash.slice(0, 7);
    return now.web ? `<a href="${esc(now.web)}/commit/${c.hash}" target="_blank" rel="noopener">${short}</a>` : short;
  };
  const row = (c, button = "") => `<li><div><b>${esc(c.says)}</b><small>Version ${c.number}, ${day(c.at)}, ${commit(c)}</small></div>${button}</li>`;
  const render = () => {
    const top = $("sheet").scrollTop, {installed, newer, earlier, doing, result, busy} = now;
    const newest = newer[0];
    sheet("About this app", `<div class="now"><b>Version ${installed.number}</b><span>${day(installed.at)}, ${commit(installed)}</span><span class="soft">${esc(installed.says)}</span></div>
      ${busy ? `<p class="wait">${doing?.number ? `Installing version ${doing.number}. The app restarts, so this page may pause` : "Looking for newer versions"}</p>`
        : result ? `<div class="said ${result.ok ? "" : "bad"}"><p>${esc(result.text)}</p>${result.log ? `<details><summary>What it said</summary><pre>${esc(result.log)}</pre></details>` : ""}</div>` : ""}
      ${now.problem ? `<div class="said bad"><p>${esc(now.problem)}</p></div>` : ""}
      ${newest ? `<h3>${plural(newer.length, "newer version")}</h3><ul class="rows">${newer.slice(0, 10).map(c => row(c)).join("")}</ul>
        <button class="main" data-to="${newest.hash}">Update to version ${newest.number}</button>
        <p class="soft">If it does not start, the app goes back by itself.</p>`
        : now.problem || busy ? "" : `<p>${now.checked ? `On ${day(now.checked)} this was the newest version.` : "Not checked for updates yet."}</p>`}
      <button class="plain" id="check">Check again</button>
      <p class="soft">The app looks for updates only when you open this, and installs one only when you tap it.</p>
      ${earlier.length ? `<h3>Go back to an earlier version</h3><p class="soft">It brings back that version's profiles too. Your devices and schedules stay, but one that uses a profile that version does not have goes to its default.</p>
        <ul class="rows">${earlier.map(c => row(c, `<button class="plain" data-to="${c.hash}" data-back>Go back</button>`)).join("")}</ul>` : ""}`,
      {closed: () => { gone = true; clearTimeout(timer); }});
    $("sheet").scrollTop = top;
    const body = $("sheet-body");
    body.querySelectorAll("[data-to], #check").forEach(b => { b.disabled = busy; });
    body.querySelectorAll("[data-to]").forEach(b => {
      const go = () => ask({do: "to", hash: b.dataset.to});
      b.onclick = () => "back" in b.dataset ? sure(b, "Tap again", go) : go();
    });
    $("check").onclick = () => ask({do: "check"});
  };
  const take = next => {
    if (gone) return;
    if (next.installed.hash !== start) {  // the page may be new too
      sessionStorage.setItem("said", next.result?.text || "");
      return location.reload();
    }
    const changed = JSON.stringify(next) !== JSON.stringify(now);
    now = next;
    if (changed) render();
    clearTimeout(timer);
    timer = setTimeout(watch, now.busy ? 1000 : 10000);
  };
  const watch = async () => {
    try {
      take((await api("updates")).updates);
    } catch {
      if (!gone) timer = setTimeout(watch, 1000);  // it is restarting
    }
  };
  const ask = async request => {
    try {
      take((await api("updates", request)).updates);
      $("sheet").scrollTop = 0;
    } catch (error) {
      failed(error);
    }
  };
  render();
  if (now.busy) timer = setTimeout(watch, 1000);
  else ask({do: "check"});
}

function askLogin() {
  job = null;
  if ($("sheet").open) closeSheet();
  state = null;
  drawn = "";
  $("app").hidden = true;
  $("loading").hidden = true;
  $("login").hidden = false;
}

$("password").oninput = e => { if (e.target.value.length === 6) $("login").requestSubmit(); };
$("login").onsubmit = async e => {
  e.preventDefault();
  const button = $("login").querySelector("button");
  if (button.disabled) return;  // the last digit sent it already
  button.disabled = true;
  button.classList.add("busy");
  $("login-error").textContent = "";
  try {
    await api("login", {password: $("password").value});
    $("password").value = "";
    $("login").hidden = true;
    $("loading").hidden = false;
    refresh();
  } catch (error) {
    $("login-error").textContent = error.message;
    $("password").value = "";
    $("password").focus();
  } finally {
    button.disabled = false;
    button.classList.remove("busy");
  }
};

// One line above whatever page is open. It is there only while there is something to say.
let next = 0, lost = null;  // since when the app does not answer, and why
let job = null;  // what the router is at, and since when. The connection may go meanwhile, and that is not an error
const JOBS = {  // how to say it, and how many seconds it usually takes
  measure: ["Listening on the Wi-Fi channels. The Wi-Fi may pause for some seconds.", 25],
  channels: ["Changing the channel. The Wi-Fi comes back by itself.", 20],
  join: ["Trying the other way to the internet. If it does not work, all goes back by itself.", 60],
  move: ["Changing the addresses. Your devices come back by themselves.", 40],
};

// Called with each new state: starts the line for something that takes long, and says how it ended.
function follow({doing, doing_for, said}) {
  if (doing) job = job?.what === doing ? job : {what: doing, since: Date.now() - 1000 * doing_for};
  else if (job) {
    job = null;
    if (said?.ok) toast(said.text);
    else failed(new Error(said?.text || "That did not finish, and the router does not say why. Look under Router how it is now."));
  }
}

function drawStatus() {
  const [says, takes] = JOBS[job?.what] || [], gone = job ? (Date.now() - job.since) / 1000 : 0, atWork = job && gone < 2.5 * takes;
  $("status").classList.toggle("job", !!atWork);
  if (atWork) {
    if ($("status").textContent === says) return;  // the bar goes on
    $("status").style.setProperty("--for", `${takes}s`);
    $("status").style.setProperty("--gone", `${-gone}s`);
    $("status").textContent = says;
    return;
  }
  const text = !lost ? "" : Date.now() - lost.since < 12000 ? "Looking for the app" : `${lost.why} Trying again.`;
  if ($("status").textContent !== text) $("status").textContent = text;
}

async function refresh() {
  clearTimeout(next);
  if (!document.hidden && $("login").hidden && !working) {
    try {
      const before = acts, now = await send("state", null, 8);
      lost = null;
      if (before === acts) show(now);
    } catch (error) {
      if (error.status === 401) askLogin();
      else if (state) lost = {since: lost?.since ?? Date.now(), why: error.status ? error.message : "No answer from the app. Is this device on the home Wi-Fi?"};
      else $("loading").textContent = `${error.message} Trying again`;
    }
  }
  drawStatus();
  clearTimeout(next);  // two may have run at once
  next = setTimeout(refresh, state?.pairing || job ? 1500 : lost ? 2500 : 10000);
}
for (const change of ["online", "offline"]) window.addEventListener(change, () => refresh());
const said = sessionStorage.getItem("said");
sessionStorage.removeItem("said");
if (said) toast(said);
document.addEventListener("touchstart", () => {}, {passive: true});  // without one, Safari shows no :active
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
