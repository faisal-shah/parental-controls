"use strict";
// The parent's page. Talks to server.py; the demo replaces window.modesApi.

const $ = id => document.getElementById(id);
const esc = text => String(text ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const NAMES = {study: "Study", kid: "Kid", off: "No filter"};
const MODES = Object.keys(NAMES);
const X = '<svg class="x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg>';
const CLOCK = '<svg viewBox="0 0 24 24"><circle cx="12" cy="13" r="8"/><path d="M12 8.5V13l3 2M9 2.5h6"/></svg>';
// One picture per mode: a book, a kite, an open door.
const ART = {
  study: `<path fill="#0f4337" d="M22 74q38-16 68 2 30-18 68-2v74q-38-14-68 4-30-18-68-4z"/>
    <path fill="#f4efdf" d="M28 62q34-14 62 4v76q-28-16-62-4z"/><path fill="#fffdf4" d="M152 62q-34-14-62 4v76q28-16 62-4z"/>
    <path fill="#d9d0b4" d="M90 66q-9-6-18-8v78q9 2 18 6z"/>
    <path fill="none" stroke="#17594a" stroke-width="5" stroke-linecap="round" d="M104 82q17-7 34-5M104 98q17-7 34-5M104 114q17-7 22-6"/>
    <path fill="#ff8767" d="M44 56l16-3v36l-8-7-8 9z"/>`,
  kid: `<path fill="#fff" d="M18 140q0-16 17-16 5-15 21-12 14-13 27 2 18-2 18 13 14 0 14 13z" opacity=".85"/>
    <path fill="none" stroke="#2b2108" stroke-width="4" stroke-linecap="round" d="M96 108q-18 16-4 28t-10 26"/>
    <path fill="#e8482f" d="M118 18l38 46-60 44-12-58z"/><path fill="#ff8767" d="M118 18l-22 90-12-58z"/>
    <path fill="#17594a" d="M118 18l38 46-46-10z"/><path fill="none" stroke="#2b2108" stroke-width="3.5" d="M118 18L96 108M84 50l72 14"/>
    <path fill="#17594a" d="M92 128l-15-3 6 13zM92 128l14-6 1 14z"/>`,
  off: `<path fill="#d65a3c" d="M20 156h146v12H20z"/><path fill="#7a2a17" d="M62 24h76v132H62z"/>
    <path fill="#ffe7a6" d="M70 32h60v124H70z"/><path fill="#ffc533" d="M70 156l60 0 34 12H40z"/>
    <path fill="#fff8df" d="M70 32l-36 14v124l36-14z"/><path fill="#f0c9a8" d="M42 60l20-7v36l-20 7zM42 108l20-7v36l-20 7z"/>
    <circle cx="63" cy="100" r="4" fill="#7a2a17"/>`,
};
const art = mode => `<svg class="art" viewBox="0 0 180 180" aria-hidden="true">${ART[mode]}</svg>`;

let state = null, open = null, toastTimer = 0, drawn = "";

const api = window.modesApi || (async (path, body) => {
  let reply;
  try {
    reply = await fetch(`/api/${path}`, body && {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  } catch {
    throw Object.assign(new Error("This phone cannot reach the app. Is it on the home Wi-Fi?"), {status: 0});
  }
  const data = await reply.json().catch(() => ({error: "The app sent something unexpected"}));
  if (!reply.ok) throw Object.assign(new Error(data.error), {status: reply.status});
  return data;
});

// Words

function clockTime(seconds) {
  const when = new Date(seconds * 1000), today = new Date();
  const time = when.toLocaleTimeString([], {hour: "numeric", minute: "2-digit"});
  return when.toDateString() === today.toDateString() ? time
    : `${when.toLocaleDateString([], {weekday: "short"})} ${time}`;
}
const whenText = d => d.next ? `Until ${clockTime(d.next.at)}, then ${NAMES[d.next.mode]}` : "Until you change it";
const dayTime = minutes => new Date(2000, 0, 1, 0, minutes).toLocaleTimeString([], {hour: "numeric", minute: "2-digit"});
const nowMinutes = () => new Date().getHours() * 60 + new Date().getMinutes();
// The main page

function picker(current, id) {
  return `<div class="pick" role="group" aria-label="Mode">${MODES.map(m =>
    `<button id="${id}-${m}" data-set="${id}" data-mode="${m}" aria-pressed="${m === current}" class="${m === current ? "on" : ""}">${NAMES[m]}</button>`).join("")}</div>`;
}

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
const strip = changes => `<span class="strip">${zones(changes).flatMap(z => pieces(z).map(([a, b]) =>
  `<i class="${z.mode || "blank"}" style="left:${share(a)};width:${share(b - a)}"></i>`)).join("")}<u style="left:${share(nowMinutes())}"></u></span>`;

function card(d) {
  const others = d.mac === "others";
  return `<article class="device ${d.mode}">${art(d.mode)}
    ${others ? `<div class="name"><b>${esc(d.name)}</b><small>Devices you have not set up</small></div>`
      : `<button class="name" id="name-${d.mac}" data-edit="${d.mac}" aria-label="Edit ${esc(d.name)}"><b>${esc(d.name)}</b></button>`}
    <button class="when" id="when-${d.mac}" data-timer="${d.mac}">${CLOCK}<span>${esc(whenText(d))}</span></button>
    ${picker(d.mode, d.mac)}
    <button class="day" id="plan-${d.mac}" data-plan="${d.mac}" aria-label="Schedule for ${esc(d.name)}">${d.day.length ? strip(d.day)
      : `<span>${d.follows ? "Set a schedule" : "Schedule off"}</span>`}</button>
  </article>`;
}

const toggle = (id, on, text) => `<button class="toggle" id="${id}" role="switch" aria-checked="${on}"><span>${text}</span><i></i></button>`;

function draw() {
  const {devices, others, strangers} = state, problems = [...state.problems];
  const apart = Math.abs(state.clock - nowMinutes());
  if (Math.min(apart, 1440 - apart) > 10)
    problems.push(`The app's clock says ${dayTime(state.clock)} and this device says ${dayTime(nowMinutes())}. Schedules follow the app's clock.`);
  const key = JSON.stringify([devices, others, strangers, problems, state.schedules_on, state.schedule, Math.floor(nowMinutes() / 10)]);
  if (key === drawn) return;
  drawn = key;
  const focus = document.activeElement?.id;
  $("problems").innerHTML = problems.map(p => `<p>${esc(p)}</p>`).join("");
  const modes = new Set(devices.map(d => d.mode));
  $("all").innerHTML = (devices.length < 2 ? "" :
    `<h2>All your devices</h2>${picker(modes.size === 1 ? [...modes][0] : "", "all")}`)
    + `<div class="house"><button id="plan-all" data-plan="all" class="plain">${state.schedule.length ? `<span>House schedule</span>${strip(state.schedule)}`
      : "Set a house schedule"}</button>${toggle("schedules", state.schedules_on, "Schedules")}</div>`;
  $("devices").innerHTML = (devices.length ? devices.map(card).join("") : `<div class="empty"><h2>No devices yet</h2>
      <p>Give each device a name, and switch it on its own.</p>
      <button class="main" data-add>Add the first device</button></div>`) + card(others);
  $("strangers").innerHTML = strangers.length ? `<h2>Not set up yet</h2>
    <p class="soft">These are on the network and follow Everything else.</p>
    <ul class="rows">${strangers.map(d => `<li><div><b>${esc(d.name || "Unnamed device")}</b><small>${esc(d.ip)}</small></div>
      <button class="plain" data-stranger="${esc(d.mac)}">Set up</button></li>`).join("")}</ul>` : "";
  if (focus && document.activeElement === document.body) $(focus)?.focus({preventScroll: true});
}

function show(next) {
  state = next;
  $("login").hidden = true;
  $("app").hidden = false;
  draw();
  open?.update?.();
}

function toast(text, label, action) {
  clearTimeout(toastTimer);
  const box = $("toast");
  box.innerHTML = `<span>${esc(text)}</span>${label ? `<button>${esc(label)}</button>` : ""}`;
  if (label) box.querySelector("button").onclick = () => { box.innerHTML = ""; action(); };
  else box.style.paddingRight = "20px";
  if (label) box.style.paddingRight = "";
  toastTimer = setTimeout(() => { box.innerHTML = ""; }, label ? 7000 : 4500);
}

function failed(error) {
  if (error.status === 401 && !$("app").hidden) return askLogin();
  toast(error.message);
}

async function act(path, body, done) {
  try {
    show(await api(path, body));
    done?.();
    return true;
  } catch (error) {
    failed(error);
    return false;
  }
}

const find = mac => mac === "others" ? state.others : state.devices.find(d => d.mac === mac);

function setMode(mac, mode) {
  const before = mac === "all" ? state.devices : [find(mac)];
  const undo = before.map(({mac, mode, until, then}) => ({mac, mode, until, then}));
  if (before.every(d => d.mode === mode && !d.until)) return;
  const who = mac === "all" ? "All your devices" : before[0].name;
  act("modes", {changes: before.map(d => ({mac: d.mac, mode}))}, () =>
    toast(`${who}: ${NAMES[mode]}`, "Undo", () => act("modes", {changes: undo})));
}

// Sheets

function sheet(title, html, extra = {}) {
  open = extra;
  $("sheet-body").innerHTML = `<div class="top"><h2 id="sheet-title">${esc(title)}</h2>
    <button class="round" data-close aria-label="Close">${X}</button></div>${html}`;
  $("sheet").classList.toggle("wide", Boolean(extra.wide));

  if (!$("sheet").open) $("sheet").showModal();
  $("sheet").scrollTop = 0;
}
const closeSheet = () => $("sheet").close();
$("sheet").addEventListener("close", () => { const was = open; open = null; was?.closed?.(); });
$("sheet").addEventListener("click", e => {
  if (e.target === $("sheet") || e.target.closest("[data-close]")) closeSheet();
});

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

function timerSheet(device) {
  let mode = device.mode, minutes = null, at = null, open = false, then = device.then || (mode === "study" ? "kid" : "study");
  const picks = [[30, "30 min"], [60, "1 hour"], [120, "2 hours"], [180, "3 hours"]];
  const render = () => {
    sheet(`${NAMES[mode]} for a while`, `<p>A timer for ${esc(device.name)}, just this once. It does not change the schedule.</p>
      <div class="field"><b>For how long?</b><div class="chips four">
        ${picks.map(([m, text]) => `<button data-m="${m}" class="${minutes === m ? "on" : ""}">${text}</button>`).join("")}</div></div>
      ${timeButton("at", "Or until", at, open)}${open ? timePad(at) : ""}
      <div class="field"><b>Then switch to</b><div class="chips">
        ${MODES.filter(m => m !== mode).map(m => `<button data-then="${m}" class="${then === m ? "on" : ""}">${NAMES[m]}</button>`).join("")}</div></div>
      ${device.day.length ? '<p class="soft">If a scheduled change comes first, it ends the timer.</p>' : ""}
      <div class="actions"><button class="main" id="start">Start the timer</button>
        ${device.until ? '<button class="plain" id="forever">Remove the timer</button>' : ""}</div>`);
    $("sheet-body").querySelectorAll("[data-m]").forEach(b => { b.onclick = () => { minutes = +b.dataset.m; at = null; open = false; render(); }; });
    $("sheet-body").querySelectorAll("[data-then]").forEach(b => { b.onclick = () => { then = b.dataset.then; render(); }; });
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
      act("modes", {changes: [change]}, closeSheet);
    };
    if ($("forever")) $("forever").onclick = () => act("modes", {changes: [{mac: device.mac, mode}]}, closeSheet);
  };
  render();
}

const privateMac = mac => "26ae".includes(mac[1]);

function sure(button, text, action) {
  if (button.dataset.sure) return action();
  button.dataset.sure = 1;
  button.textContent = text;
  setTimeout(() => { if (button.isConnected) { delete button.dataset.sure; button.textContent = "Remove"; } }, 5000);
}

function deviceSheet(device) {
  const known = find(device.mac);
  let mode = "study";
  sheet(known ? device.name : "Set up this device", `<form id="device" class="actions">
    <div class="field"><label for="device-name">Name</label>
      <input id="device-name" maxlength="40" autocomplete="off" placeholder="Such as Blue iPad" value="${esc(device.name)}" required></div>
    ${known ? "" : `<div class="field"><b>Start on</b><div class="chips">${MODES.map(m =>
      `<button type="button" data-start="${m}" class="${m === mode ? "on" : ""}">${NAMES[m]}</button>`).join("")}</div></div>`}
    <dl class="facts"><dt>Address</dt><dd>${esc(device.ip || "Not on the network now")}</dd>
      <dt>Hardware address</dt><dd>${esc(device.mac)}</dd></dl>
    ${privateMac(device.mac) ? '<p class="soft">This device uses a private Wi-Fi address. On an iPhone or iPad, keep it on Fixed for this network, or it will need setting up again.</p>' : ""}
    <button class="main">Save</button>
    ${known ? '<button type="button" class="plain danger" id="drop">Remove</button>' : ""}</form>`);
  $("sheet-body").querySelectorAll("[data-start]").forEach(b => {
    b.onclick = () => {
      mode = b.dataset.start;
      $("sheet-body").querySelectorAll("[data-start]").forEach(o => o.classList.toggle("on", o === b));
    };
  });
  $("device").onsubmit = e => {
    e.preventDefault();
    const name = $("device-name").value;
    act("devices/put", known ? {mac: device.mac, name} : {mac: device.mac, name, mode},
      () => { closeSheet(); toast(known ? "Saved" : `${name} is set up`); });
  };
  if ($("drop")) $("drop").onclick = e => sure(e.target, "It then follows Everything else. Tap again to remove",
    () => act("devices/remove", {mac: device.mac}, closeSheet));
}

async function pairSheet() {
  if (!await act("pairing/start", {})) return;
  const stop = () => { if (state.pairing) api("pairing/stop", {}).catch(() => {}); };
  let shown = "";
  const update = () => {
    const p = state.pairing, now = p ? (p.mac ? "found" : p.ip ? "wait" : p.code) : "over";
    if (now === shown) return;
    shown = now;
    if (now === "found") {
      const device = {mac: p.mac, name: p.host_name, ip: p.ip};
      open = null;
      return deviceSheet(device);
    }
    if (now === "over") return sheet("The code has run out", '<button class="main" id="again">Get a new code</button>',
      {update, closed: stop}), $("again").onclick = () => pairSheet();
    sheet("Add a device", now === "wait"
      ? '<p>Got the code. Waiting for the router to say which device it is, up to a minute.</p><p class="wait">Looking for it</p>'
      : `<p>On the device, connected to the children's Wi-Fi, open</p>
        <p class="site">http://${esc(state.setup_host)}</p><p>and type this code:</p>
        <div class="code" aria-label="${p.code.split("").join(" ")}">${p.code.split("").map(d => `<span>${d}</span>`).join("")}</div>
        <p class="wait soft">Waiting for the device</p>`, {update, closed: stop});
  };
  update();
}

// Events, login, refresh

document.addEventListener("click", e => {
  const b = e.target.closest("button");
  if (!b || b.closest("dialog")) return;
  const {set, mode, edit, timer, plan, stranger} = b.dataset;
  if (set) setMode(set, mode);
  else if (timer) timerSheet(find(timer));
  else if (plan) planSheet(plan);
  else if (b.id === "schedules") act("schedules", {on: !state.schedules_on}, () =>
    toast(state.schedules_on ? "Schedules are on. They act from the next change" : "Schedules are off. Every mode stays as it is"));
  else if (edit) deviceSheet(find(edit));
  else if (stranger) deviceSheet(state.strangers.find(d => d.mac === stranger));
  else if (b.id === "add-top" || b.id === "add-bottom" || "add" in b.dataset) pairSheet();
  else if (b.id === "explain") explainSheet();
  else if (b.id === "log-out") api("logout", {}).catch(() => {}).then(askLogin);
});

// The schedule of one device, of Everything else, or of all your devices

function planSheet(mac) {
  const shared = mac === "all", device = shared ? null : find(mac), body = $("sheet-body");
  const underneath = shared || mac === "others" ? [] : state.schedule;
  const blankName = underneath.length ? "House schedule" : "Not set";
  const houseSays = zones(underneath).filter(z => z.mode).map(z => `${NAMES[z.mode]} ${z.whole ? "all day" : `from ${dayTime(z.from)} to ${dayTime(z.to)}`}`).join(", ");
  let follows = shared || device.follows;
  let changes = (shared ? state.schedule : device.schedule).map(c => ({...c}));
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
      ${under.flatMap(u => pieces(u).map(([a, b]) => `<i class="under ${u.mode}" style="left:${share(a)};width:${share(b - a)}"><span>${b - a > 200 ? NAMES[u.mode] : ""}</span></i>`)).join("")}
      ${all.flatMap(o => pieces(o).map(([a, b]) => `<button data-zone="${o.from}" class="zone ${o.mode || "blank"} ${o.from === z.from ? `on ${slim}` : ""}"
        style="left:${share(a)};width:${share(b - a)}" aria-label="${o.mode ? NAMES[o.mode] : blankName}, ${dayTime(o.from)} to ${dayTime(o.to)}"><span>${o.mode && b - a > 200 ? NAMES[o.mode] : ""}</span></button>`)).join("")}
      <u style="left:${share(nowMinutes())}"></u></div>
      ${z.whole ? "" : [["from", z.from, "Start"], ["to", z.to, "End"]].map(([end, at, says]) => `<b class="grip ${slim}" data-end="${end}" tabindex="0" role="slider"
        aria-label="${says}" aria-valuemin="0" aria-valuemax="1439" aria-valuenow="${at}" aria-valuetext="${dayTime(at)}" style="left:${share(end === "to" && !at ? 1440 : at)}"></b>`).join("")}
      <div class="hours"><span>12 AM</span><span>6 AM</span><span>Noon</span><span>6 PM</span><span>12 AM</span></div>`;
    body.querySelector(".zone-edit").innerHTML = `
      <h3>${z.mode ? NAMES[z.mode] : blankName}<small>${z.whole ? "All day" : `${dayTime(z.from)} to ${dayTime(z.to)}${z.mode && z.to < z.from && z.to ? ", overnight" : ""}`}</small></h3>
      ${z.whole ? "" : `<div class="ends">${timeButton("from", "Starts", pad?.end === "from" ? pad.at : z.from, pad?.end === "from")}
        ${timeButton("to", "Ends", pad?.end === "to" ? pad.at : z.to, pad?.end === "to")}</div>${pad ? timePad(pad.at) : ""}`}
      <div class="pick four" role="group" aria-label="Mode for this time">${[...MODES, null].map(m => `<button data-paint="${m || ""}" aria-pressed="${m === z.mode}"
        class="${m === z.mode ? `on ${m || ""}` : ""}">${m ? NAMES[m] : blankName}</button>`).join("")}</div>
      ${z.mode ? "" : `<p class="soft">${underneath.length ? `At this time ${esc(device.name)} does what the house schedule says. That is: ${houseSays}. It is the paler colour in the bar.` : "Nothing is scheduled at this time. The mode goes back to what it was before."}</p>`}`;
  }

  sheet(shared ? "House schedule" : `Schedule for ${device.name}`, `${shared ? "" : toggle("follow", follows, mac === "others" ? "Use this schedule" : "Use schedules")}
    <div class="bar24"></div><div class="zone-edit"></div>
    <button class="plain" id="more">Add a period</button>
    <p class="soft">The mode switches once, when a period starts or ends. If you switch by hand, that stays until the next one.
      ${shared ? "This is for all the devices you have set up. A period set on one device comes first. Everything else has its own schedule." : ""}</p>
    <button class="main" id="save-plan">Save</button>`);
  render();

  const bar = body.querySelector(".bar24"), track = () => bar.querySelector(".track").getBoundingClientRect();
  bar.onclick = e => {
    if (e.target.closest(".grip") || !e.target.closest(".track")) return;
    const key = e.target.closest("[data-zone]"), box = track(), x = e.clientX - box.x;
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
    const box = track(), at = Math.min(1, Math.max(0, (e.clientX - box.x) / box.width)) * 1440;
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
    if (at !== null) {
      if (at === chosen()[pad.end === "from" ? "to" : "from"]) toast("The start and the end are the same");
      return place(pad, at);
    }
    const b = e.target.closest("[data-paint]");
    if (!b) return;
    pad = null;
    const z = chosen(), day = minutes();
    if (z.whole) day.fill(b.dataset.paint || null); else paint(day, z.from, z.to, b.dataset.paint || null);
    keep(day, z.from);
    render();
  };
  $("more").onclick = () => {
    const day = minutes();
    pad = null;
    if (!changes.length) {
      paint(day, 1320, 420, "study");  // most often a night
      keep(day, 1320);
    } else {
      const longest = zones(changes).reduce((a, b) => span(b) > span(a) ? b : a), long = Math.min(120, Math.floor(span(longest) / 45) * 15);
      if (!long) return toast("There is no room for another period");
      const from = Math.round((longest.from + (span(longest) - long) / 2) / 15) * 15 % 1440;
      paint(day, from, (from + long) % 1440, longest.mode === "study" ? "kid" : "study");
      keep(day, from);
    }
    render();
  };
  if ($("follow")) $("follow").onclick = () => { follows = !follows; $("follow").setAttribute("aria-checked", follows); };
  $("save-plan").onclick = () => act("schedule", {mac, follows, changes}, () => {
    closeSheet();
    const next = !shared && find(mac).next;
    toast(!state.schedules_on ? "Saved. Schedules are switched off for all devices"
      : next && find(mac).day.length ? `Next change: ${NAMES[next.mode]} at ${clockTime(next.at)}` : "Saved");
  });
}

// What the modes do, from AdGuard's settings now

const ICON = {
  open: '<svg class="open" viewBox="0 0 24 24" aria-label="Opens"><circle cx="12" cy="12" r="11"/><path d="M7 12.5l3.4 3.4L17 9"/></svg>',
  blocked: '<svg class="blocked" viewBox="0 0 24 24" aria-label="Blocked"><circle cx="12" cy="12" r="11"/><path d="M7.5 12h9"/></svg>',
  none: '<svg class="none" viewBox="0 0 24 24" aria-label="Not used"><circle cx="12" cy="12" r="10"/></svg>',
};
const SEARCH = {google: "Google", bing: "Bing", duckduckgo: "DuckDuckGo", ecosia: "Ecosia",
  pixabay: "Pixabay", yandex: "Yandex", youtube: "YouTube"};
const line = (icon, title, text = "") => `<li>${ICON[icon]}<div><b>${title}</b>${text && `<p>${text}</p>`}</div></li>`;
const plural = (n, one) => `${n.toLocaleString()} ${one}${n === 1 ? "" : "s"}`;

function explainMode(mode, x) {
  const fold = (name, list, note = "") => `<details><summary>${esc(name)}<span>${note || list.length}</span></summary>
    <p>${list.map(esc).join("<br>")}</p></details>`;
  const lists = x.lists.map(l => `${esc(l.name)}, ${plural(l.rules, "rule")}`).join("<br>");
  const own = x.own_rules ? `${lists && "<br>"}${plural(x.own_rules, "rule")} of your own` : "";
  const services = x.services.map(esc).join(", ") + (x.services_pause ? "<br>Paused at times set in AdGuard" : "");
  const search = x.safe_search.map(k => SEARCH[k] || esc(k)).join(", ");
  const behind = line(x.upstream.blocks ? "blocked" : "none", x.upstream.blocks ? `${x.upstream.blocks[0].toUpperCase()}${x.upstream.blocks.slice(1)}, a second time` : "The DNS service behind AdGuard",
    `${esc(x.upstream.name)} answers what AdGuard lets through${x.upstream.blocks ? ", and blocks these in every mode" : ""}`);
  const common = [
    line(lists || own ? "blocked" : "none", "Ads and trackers", lists + own || "No list is on"),
    line(x.services.length ? "blocked" : "none", "Apps and services", services || "None chosen"),
    line(x.adult ? "blocked" : "none", "Adult sites", x.adult ? "AdGuard's parental control" : "AdGuard's parental control is off"),
    line(x.malware ? "blocked" : "none", "Malware and scams", x.malware ? "AdGuard's safe browsing" : "AdGuard's safe browsing is off"),
    line(search ? "blocked" : "none", "Explicit search results", search ? `Safe search is locked on: ${search}` : "Safe search is not forced"),
  ].join("");
  const body = {
    study: () => x.study_works ? `<ul>
      ${line("open", `Only these ${x.sites.length} services`, "Tap one for its addresses, with the servers it needs")}</ul>
      <div class="sites">${x.sites.map(s => fold(s.name, [...s.domains, ...s.missing.map(d => `${d} (missing in AdGuard)`)],
        s.missing.length ? `${s.missing.length} missing` : "")).join("")}${x.other.length ? fold("Also open", x.other) : ""}</div>
      <ul>${line("blocked", "Everything else", "Any site or app that is not listed")}</ul>
      <h4>Blocked even inside the listed sites</h4><ul>${common}${behind}</ul>`
      : `<p class="alarm">AdGuard does not have the study list, so Study works like Kid now.</p><ul>${common}${behind}</ul>`,
    kid: () => `<ul>${line("open", "Everything, except:")}${common}${behind}</ul>`,
    off: () => `<ul>${line("open", "Everything AdGuard sees", "No lists, no blocked apps, no forced safe search")}${behind}</ul>`,
  }[mode]();
  const says = {study: "A short list of sites, and nothing else.", kid: "The open internet with the house rules.",
    off: "AdGuard lets everything through."}[mode];
  return `<section class="mode" data-is="${mode}"><div class="cap ${mode}">${art(mode)}<h3>${NAMES[mode]}</h3><p>${says}</p>
    ${mode === x.default ? "<strong>Now the default for devices you have not set up</strong>" : ""}</div>${body}</section>`;
}

async function explainSheet() {
  let facts;
  try {
    facts = await api("explain");
  } catch (error) {
    return failed(error);
  }
  sheet("What the modes do", `${picker(facts.default, "see")}
    <div class="modes">${MODES.map(m => explainMode(m, facts)).join("")}</div>
    <p class="soft">This is what AdGuard is set to now. Change lists, apps and safe search in AdGuard; Study and Kid follow.
      After a switch, a page that is already open can keep working for a few minutes.</p>`, {wide: true});
  const see = mode => {
    $("sheet-body").querySelector(".modes").dataset.see = mode;
    $("sheet-body").querySelectorAll(".pick button").forEach(b => {
      b.classList.toggle("on", b.dataset.mode === mode);
      b.setAttribute("aria-pressed", b.dataset.mode === mode);
    });
  };
  $("sheet-body").querySelectorAll(".pick button").forEach(b => { b.onclick = () => see(b.dataset.mode); });
  see(facts.default);
}

function askLogin() {
  if ($("sheet").open) closeSheet();
  state = null;
  drawn = "";
  $("app").hidden = true;
  $("login").hidden = false;
}

$("login").onsubmit = async e => {
  e.preventDefault();
  $("login-error").textContent = "";
  try {
    await api("login", {password: $("password").value});
    $("password").value = "";
    show(await api("state"));
  } catch (error) {
    $("login-error").textContent = error.message;
  }
};

let next = 0;
async function refresh() {
  clearTimeout(next);
  if (!document.hidden && $("login").hidden) {
    try {
      show(await api("state"));
    } catch (error) {
      if (error.status === 401) askLogin();
      else if (state) { state.problems = [error.message]; draw(); }
      else toast(error.message);
    }
  }
  next = setTimeout(refresh, state?.pairing ? 1500 : 10000);
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
refresh();
