"use strict";
// The page of one device, of Everything else, or of all your devices: #device/WHO/TAB.
// It has the profile, the internet, and what the device did, with a graph and a log.

const PEN = '<svg class="lines-only" viewBox="0 0 24 24"><path d="M4 20l1-4.5L16.5 4l3.5 3.5L8.5 19z"/></svg>';
const TABS = {profile: "Profile", internet: "Internet", activity: "Activity"};
// A tab that was tapped is in the state of this place in the history, not in the address.
const where = () => { const [, who, first] = location.hash.slice(1).split("/"), tab = history.state?.tab || first; return {who, tab: tab in TABS ? tab : "profile"}; };
let pageKey = "";

PAGES.device = {box: $("one"), load: () => { pageKey = ""; drawOne(); }, update: drawOne};

function drawOne() {
  const {who, tab} = where(), all = who === "all", d = all ? null : find(who), box = $("one");
  const {use, ...rest} = d || {};
  const key = JSON.stringify([who, tab, all ? [state.devices.map(({use, ...rest}) => rest), state.schedule, state.internet_schedule] : rest, state.schedules_on, state.profiles, Math.floor(nowMinutes() / 10)]);
  if (choosing()) return;
  if (key !== pageKey && !(tab === "activity" && box.dataset.showing === `${who} ${tab}` && (all || d))) {
    const focus = document.activeElement?.id;
    pageKey = key;
    box.dataset.showing = `${who} ${tab}`;
    box.innerHTML = `<header><button class="round" id="leave-one" aria-label="Back">${BACK}</button><h1>${esc(all ? "All your devices" : d?.name || "Not in the list")}</h1>
      ${d && who !== "others" ? `<button class="round" data-edit="${who}" aria-label="Name and address" title="Name and address">${PEN}</button>` : ""}</header>
      ${!all && !d ? "<p>This device is no longer in the list. It may have been removed on another phone.</p>"
        : `<div class="pick" style="--n:3" role="group" aria-label="Show">${Object.entries(TABS).map(([id, name]) =>
          `<button data-tab="${id}" id="tab-${id}" class="${id === tab ? "on" : ""}" aria-pressed="${id === tab}">${name}</button>`).join("")}</div>
        <div class="tab">${tab === "activity" ? activityPage(who) : (all ? allTab : oneTab)(tab, d)}</div>`}`;
    if (focus && document.activeElement === document.body) refocus($(focus));
  } else if (d) box.querySelector("h1").textContent = d.name;
  if (tab === "activity" && (all || d)) refreshActivity(who);
}

$("one").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (b?.id === "leave-one") goBack();
  else if (b?.dataset.tab) {  // the phone's Back leaves the page, whichever tabs were looked at
    history.replaceState({...history.state, tab: b.dataset.tab}, "");
    drawOne();
  }
});

const planButton = (who, track, changes, set) => `<button id="plan-${track}" class="plain plan" data-plan="${who}" data-track="${track}">${changes.length ? strip(changes, TRACKS[track].tint) : set}</button>`;
const schedulesOff = () => state.schedules_on ? "" : '<p class="soft">Schedules are switched off for all devices, on the first page.</p>';

function oneTab(track, d) {
  const {plan, name, tint} = TRACKS[track], now = plan(d), online = track === "internet";
  const says = !online ? profileOf(d.mode).says : now.mode === "on" ? "What it can open depends on its profile."
    : "Cut off, whatever its profile. It still reaches this app, a printer and all else at home.";
  const when = now.next ? `Until ${clockTime(now.next.at)}, then ${online ? now.next.mode : name(now.next.mode)}` : "Until you change it";
  const own = d.mac === "others" || !TRACKS[track].house().length ? "" : " The house schedule fills the times that have none of its own.";
  return `<section class="state tint" data-is="${now.mode}" style="${tint(now.mode)}">${online ? linkArt(d.link, now.mode, now.mode === "off" ? CROSS : "") : art(profileOf(d.mode))}
      <h2>${esc(name(now.mode))}</h2><p>${esc(says)}</p>
      <button class="when" id="one-when" data-timer="${d.mac}" data-track="${track}">${CLOCK}<span>${esc(when)}</span></button>
      ${online ? onlineToggle(d, "one-") : chooser(`one-mode`, `Profile of ${d.name}`, d.mode, {set: d.mac})}</section>
    <section><h2>Schedule</h2>${planButton(d.mac, track, now.day, now.follows ? "Set a schedule" : "Its schedule is off")}
      <p class="soft">${online ? "When the internet goes off and on by itself." : "When the profile changes by itself."}${own}</p>${schedulesOff()}</section>`;
}

function allTab(track) {
  const online = track === "internet", {devices} = state;
  const none = '<p class="soft">Add a device first.</p>';
  return `<section class="group">${!devices.length ? none : online ? onlineAll("one-") : chooserAll("one-")}
      ${online && devices.length ? `<div class="box">${devices.map(d => toggle(`row-${d.mac}`, d.internet.mode === "on", esc(d.name), onlineText(d.internet), `data-net="${d.mac}"`)).join("")}</div>` : ""}</section>
    <section><h2>House ${online ? "internet " : ""}schedule</h2>${planButton("all", track, TRACKS[track].house(), "Set a house schedule")}
      <p class="soft">For every device you have set up. A period set on one device comes first. Everything else has its own schedule.</p>${schedulesOff()}</section>`;
}

// What a device did

const HOUR = 3600, DAY = 86400, FORTNIGHT = 14 * DAY;
const RANGES = [[HOUR, "1 hour"], [6 * HOUR, "6 hours"], [DAY, "1 day"], [FORTNIGHT, "2 weeks"]];
const REJECTED = '<svg class="no" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11"/><path d="M7.5 12h9"/></svg>';
let act_ = null;  // of the device that is shown: {who, traffic, view, live, mark, log}
const seconds = () => Date.now() / 1000;

function activityPage(who) {
  act_ = {who, traffic: null, view: {from: seconds() - 6 * HOUR, to: seconds()}, live: true, mark: null, beat: 0,
    log: {lines: null, older: "", until: null, blocked: false, pages: 0}};
  return `<div class="chips" id="ranges" role="group" aria-label="How long">${RANGES.map(([s, text]) => `<button data-range="${s}">${text}</button>`).join("")}</div>
    <section id="graph"><p class="wait">Loading</p></section>
    ${who === "all" ? '<section id="users"></section>' : ""}
    <section id="log"><div class="heading"><h2>Lookups</h2><div class="pick" style="--n:2" role="group" aria-label="Which">
      <button data-only="" class="on" aria-pressed="true">All</button><button data-only="1" aria-pressed="false">Blocked</button></div></div>
      <p class="soft">Names of sites that ${who === "all" ? "the devices" : "the device"} asked AdGuard for. Opening one page looks up several, and apps do it on their own.</p>
      <div id="lines"><p class="wait">Loading</p></div></section>`;
}

const query = values => new URLSearchParams(values).toString();

async function refreshActivity(who) {
  const mine = act_, first = !mine.traffic;
  users(who);
  const get = tier => send(`traffic?${query({who, tier})}`);
  try {
    if (!mine.quarter || seconds() - mine.asked > 290) {  // by the clock: a phone sleeps
      mine.quarter = await get("quarter");
      mine.asked = seconds();
    }
    mine.minute = await get("minute");
    if (mine !== act_ || !$("graph")) return;
    mine.traffic = true;
    if (mine.live) { const long = mine.view.to - mine.view.from; mine.view = {from: seconds() - long, to: seconds()}; }
    drawGraph();
  } catch (error) {
    if (mine === act_ && first && $("graph")) $("graph").innerHTML = `<p>${esc(error.message)}</p>`;
  }
  // The log costs AdGuard more: look half as often as twice a minute, and only while its top is shown.
  if (first || (mine.beat % 3 === 0 && mine.log.pages < 2 && !mine.log.more)) loadLog(false);
  mine.beat++;
}

// Which devices used how much, on the page of all of them

function users(who) {
  if (who !== "all") return;
  const them = [...state.devices, state.others].sort((a, b) => b.use.today - a.use.today || a.name.localeCompare(b.name));
  $("users").innerHTML = `<h2>Today by device</h2><div class="lines">${them.map(d => `<button class="line" id="use-${d.mac}" data-one="${d.mac}" data-track="activity"><span><b>${esc(d.name)}</b>
    <small>${d.use.down + d.use.up > 1000 ? `${speed(d.use.down)} down, ${speed(d.use.up)} up now` : "Quiet now"}${d.use.blocked ? `. ${plural(d.use.blocked, "lookup")} blocked` : ""}</small></span><em>${bytes(d.use.today)}</em></button>`).join("")}</div>`;
}

// The graph: the average speed in each piece of the time that is shown

const PIECES = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600];
const TICKS = [300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, DAY, 2 * DAY];
const zone = at => new Date(at * 1000).getTimezoneOffset() * 60;
const HIGH = 210, FOOT = 24;
const lasts = s => s < 3600 ? `${s / 60} minutes`.replace(/^1 minutes/, "1 minute") : s === 3600 ? "1 hour" : `${s / 3600} hours`;

// The numbers for a time: each minute while it is within the last day, or else each quarter.
const source = from => from >= act_.minute.start || act_.quarter.start >= act_.minute.start - 900 ? act_.minute : act_.quarter;

function sums(data, from, to, piece) {
  const found = [], now = seconds();
  for (let start = Math.floor(from / piece) * piece; start < to; start += piece) {
    const a = Math.max(0, Math.round((start - data.start) / data.step)), b = Math.min(data.down.length, Math.round((start + piece - data.start) / data.step));
    if (b <= a) continue;
    const add = row => row ? row.slice(a, b).reduce((x, y) => x + y, 0) : 0;
    const begins = data.start + a * data.step, ends = Math.min(now, data.start + b * data.step);
    found.push({from: begins, to: ends, down: add(data.down), up: add(data.up), lookups: add(data.lookups), blocked: add(data.blocked), long: Math.max(10, ends - begins)});
  }
  return found;
}

function niceTop(most) {
  const unit = 10 ** Math.floor(Math.log10(most));
  return [1, 2, 3, 4, 5, 6, 8, 10].map(n => n * unit).find(n => n >= most);
}

const timeOf = at => dayTime(new Date(at * 1000).getHours() * 60 + new Date(at * 1000).getMinutes());
const dayOf = when => `${when.toLocaleDateString([], {weekday: "short"})} ${when.getDate()}`;
function moment(at) {
  const when = new Date(at * 1000);
  return `${when.toDateString() === new Date().toDateString() ? "" : `${dayOf(when)}, `}${timeOf(at)}`;
}

function drawGraph() {
  const box = $("graph");
  if (!box.querySelector("svg")) {
    box.innerHTML = `<div class="read" id="read" aria-live="polite"></div>
      <svg class="graph" height="${HIGH + FOOT}" tabindex="0" role="img" aria-label="Speed over time. Arrow keys move the mark, plus and minus zoom."></svg>
      <div class="under-graph"><p class="soft" id="graph-says"></p><button class="plain" id="to-now">Back to now</button></div>
      <div class="tiles" id="tiles"></div><details id="numbers"><summary>As a table</summary><div></div></details>`;
    handle(box.querySelector("svg"));
    $("to-now").onclick = () => look(seconds() - (act_.view.to - act_.view.from), seconds());
    $("numbers").ontoggle = drawNumbers;
  }
  const svg = box.querySelector("svg"), wide = svg.clientWidth, {from, to} = act_.view, x = at => (at - from) / (to - from) * wide;
  const data = source(from), piece = PIECES.find(p => p >= data.step && x(from + p) >= 3) || 21600;
  const parts = act_.parts = sums(data, from - piece, to + piece, piece);
  const most = Math.max(1250, ...parts.filter(p => p.to > from && p.from < to).flatMap(p => [p.down / p.long, p.up / p.long]));
  const top = niceTop(8 * most) / 8, y = v => HIGH - v / top * (HIGH - 20);
  const middle = p => x((p.from + p.to) / 2);
  const line = kind => parts.map((p, i) => `${i ? "L" : "M"}${middle(p).toFixed(1)} ${y(p[kind] / p.long).toFixed(1)}`).join("");
  const area = kind => parts.length ? `${line(kind)}L${middle(parts.at(-1)).toFixed(1)} ${HIGH}L${middle(parts[0]).toFixed(1)} ${HIGH}Z` : "";
  const tick = TICKS.find(t => x(from + t) >= 68) || 2 * DAY, off = zone(from);
  const ticks = [];
  for (let at = Math.ceil((from - off) / tick) * tick + off; at < to; at += tick) {
    const there = at + zone(at) - off;  // summer time may have begun or ended since
    if (x(there) > 22 && x(there) < wide - 22) ticks.push(there);
  }
  const label = at => { const when = new Date(at * 1000); return when.getHours() + when.getMinutes() ? timeOf(at).replace(":00", "") : dayOf(when); };
  const marked = act_.mark === null ? null : parts.reduce((a, b) => Math.abs((b.from + b.to) / 2 - act_.mark) < Math.abs((a.from + a.to) / 2 - act_.mark) ? b : a, parts[0]);
  svg.setAttribute("viewBox", `0 0 ${wide} ${HIGH + FOOT}`);
  svg.innerHTML = `${[.5, 1].map(f => `<path class="grid" d="M0 ${y(top * f)}H${wide}"/>`).join("")}<path class="base" d="M0 ${HIGH}H${wide}"/>
    ${ticks.map(at => `<text x="${x(at)}" y="${HIGH + 17}" text-anchor="middle">${esc(label(at))}</text>`).join("")}
    <path class="down fill" d="${area("down")}"/><path class="up fill" d="${area("up")}"/><path class="down" d="${line("down")}"/><path class="up" d="${line("up")}"/>
    ${[.5, 1].map(f => `<text class="scale" x="2" y="${y(top * f) - 4}">${speed(top * f)}</text>`).join("")}
    ${marked ? `<path class="mark" d="M${middle(marked)} 0V${HIGH}"/>${["down", "up"].map(k => `<circle class="${k}" cx="${middle(marked)}" cy="${y(marked[k] / marked.long)}" r="5"/>`).join("")}` : ""}`;
  const latest = act_.who === "all" ? [...state.devices, state.others].reduce((a, d) => ({down: a.down + d.use.down, up: a.up + d.use.up}), {down: 0, up: 0}) : find(act_.who)?.use || {down: 0, up: 0};
  const shown = marked ? {down: marked.down / marked.long, up: marked.up / marked.long} : latest;
  $("read").innerHTML = `<span><i class="down"></i>Down <b>${speed(shown.down)}</b></span><span><i class="up"></i>Up <b>${speed(shown.up)}</b></span><em>${marked ? moment(marked.from) : "Now"}</em>`;
  const since = act_.minute.since;
  $("graph-says").textContent = `Average over ${lasts(piece)}.${from < since ? ` Counted since ${moment(since)}.` : ""}`;
  $("to-now").hidden = act_.live;
  $("ranges").querySelectorAll("button").forEach(b => { const on = Math.abs(to - from - b.dataset.range) < 60; b.classList.toggle("on", on); b.setAttribute("aria-pressed", on); });
  const total = sums(data, from, to, data.step).reduce((a, p) => ({down: a.down + p.down, up: a.up + p.up}), {down: 0, up: 0});
  const asked = sums(act_.quarter, from, to, 900).reduce((a, p) => ({lookups: a.lookups + p.lookups, blocked: a.blocked + p.blocked}), {lookups: 0, blocked: 0});
  const part = asked.lookups && asked.blocked ? `${Math.max(1, Math.round(100 * asked.blocked / asked.lookups))}%` : "";
  const tile = (name, value, more = "") => `<div><small>${name}</small><b>${value}</b>${more && `<small>${more}</small>`}</div>`;
  $("tiles").innerHTML = tile("Downloaded", bytes(total.down)) + tile("Uploaded", bytes(total.up)) + tile("Lookups", asked.lookups.toLocaleString()) + tile("Blocked", asked.blocked.toLocaleString(), part);
  drawNumbers();
}

function drawNumbers() {
  if (!$("numbers").open) return;
  const {from, to} = act_.view, data = source(from), piece = PIECES.find(p => p >= data.step && (to - from) / p <= 24) || DAY;
  const rows = sums(data, from, to, piece).filter(p => p.to > from).reverse();
  $("numbers").querySelector("div").innerHTML = `<table><thead><tr><th>From</th><th>Down</th><th>Up</th></tr></thead><tbody>${rows.map(p =>
    `<tr><th>${moment(p.from)}</th><td>${bytes(p.down)}</td><td>${bytes(p.up)}</td></tr>`).join("")}</tbody></table>`;
}

// Show another time. It ends now at the latest, and begins two weeks ago at the earliest.
function look(from, to) {
  const now = seconds(), long = Math.min(FORTNIGHT, Math.max(900, to - from));
  if (to - from !== long) { const middle = (from + to) / 2; from = middle - long / 2; }
  from = Math.max(now - FORTNIGHT, Math.min(from, now - long));
  act_.live = from + long >= now - 30;
  act_.view = act_.live ? {from: now - long, to: now} : {from, to: from + long};
  act_.wait ??= requestAnimationFrame(() => { act_.wait = null; if ($("read")) drawGraph(); });
}

// Drag to move, pinch or turn the wheel to zoom, point or tap to read. A finger that moves up or down scrolls the page.
function handle(svg) {
  const down = new Map();
  let start = null, moved = false;
  const place = e => (e.clientX - svg.getBoundingClientRect().x) / svg.clientWidth;
  const at = share => act_.view.from + share * (act_.view.to - act_.view.from);
  const begin = () => {
    const [a, b] = [...down.values()];
    start = {...act_.view, at: b === undefined ? a : (a + b) / 2, wide: b === undefined ? null : Math.max(.05, Math.abs(a - b))};
  };
  svg.onpointerdown = e => {
    down.set(e.pointerId, place(e));
    svg.setPointerCapture(e.pointerId);
    if (down.size === 1) moved = false;
    begin();
  };
  svg.onpointermove = e => {
    if (!down.has(e.pointerId)) {
      if (e.pointerType === "mouse") { act_.mark = at(place(e)); look(act_.view.from, act_.view.to); }
      return;
    }
    down.set(e.pointerId, place(e));
    const [a, b] = [...down.values()], now = b === undefined ? a : (a + b) / 2, long = start.to - start.from;
    if (!moved && b === undefined && Math.abs(now - start.at) * svg.clientWidth < 6) return;
    moved = true;
    act_.mark = null;
    const wanted = Math.min(FORTNIGHT, Math.max(900, start.wide && b !== undefined ? long * start.wide / Math.max(.05, Math.abs(a - b)) : long));
    const from = start.from + start.at * long - now * wanted;
    look(from, from + wanted);
  };
  svg.onpointerup = svg.onpointercancel = e => {
    if (!down.delete(e.pointerId)) return;
    if (down.size) return begin();
    if (e.type === "pointerup" && !moved) {
      act_.mark = act_.mark !== null && e.pointerType !== "mouse" ? null : at(place(e));
      look(act_.view.from, act_.view.to);
    }
  };
  svg.onpointerleave = e => { if (e.pointerType === "mouse" && !down.size) { act_.mark = null; look(act_.view.from, act_.view.to); } };
  const zoom = (by, share) => { const {from, to} = act_.view, long = Math.min(FORTNIGHT, Math.max(900, (to - from) * by)), fixed = at(share); look(fixed - share * long, fixed + (1 - share) * long); };
  svg.addEventListener("wheel", e => {
    e.preventDefault();
    const {from, to} = act_.view, by = (to - from) * e.deltaX / svg.clientWidth;
    if (Math.abs(e.deltaX) > Math.abs(e.deltaY)) look(from + by, to + by);
    else zoom(1.0015 ** e.deltaY, place(e));
  }, {passive: false});
  svg.onkeydown = e => {
    const step = {ArrowLeft: -1, ArrowRight: 1}[e.key], {from, to} = act_.view;
    if (step) {
      const parts = act_.parts.filter(p => p.from >= from && p.from < to), now = act_.mark === null ? parts.length : parts.findIndex(p => p.to >= act_.mark);
      const next = parts[Math.min(parts.length - 1, Math.max(0, now + step))];
      if (next) act_.mark = (next.from + next.to) / 2;
      look(from, to);
    } else if ("+=-".includes(e.key)) zoom(e.key === "-" ? 1.5 : 1 / 1.5, .5);
    else return;
    e.preventDefault();
  };
}
window.addEventListener("resize", () => { if ($("read") && !$("one").hidden) drawGraph(); });

// The log, from AdGuard's: see activity.py

async function loadLog(more) {
  const mine = act_, {log} = mine, turn = log.turn = (log.turn || 0) + 1;  // the last one that was asked for counts
  if (more) log.more = turn;
  try {
    const found = await api(`lookups?${query({who: mine.who, older: more ? log.older : "", blocked: log.blocked ? 1 : 0})}`);
    if (mine !== act_ || log !== mine.log || turn !== log.turn || !$("lines")) return;
    Object.assign(log, {lines: more ? [...log.lines, ...found.lines] : found.lines, older: found.older, until: found.until, pages: more ? log.pages + 1 : 1});
    drawLog();
  } catch (error) {
    if (mine !== act_ || log !== mine.log || turn !== log.turn || !$("lines")) return;
    if (more) failed(error, () => loadLog(more));
    else if (!log.lines) $("lines").innerHTML = `<p>${esc(error.message)}</p><button class="plain" id="more-lines">Try again</button>`;
  } finally {
    if (more) log.more = 0;
  }
}

function drawLog() {
  const {lines, older, until, blocked} = act_.log, several = act_.who === "all" || act_.who === "others";
  const row = l => `<li><time>${timeOf(l.at)}</time><div><b>${esc(l.site)}</b>
    ${several ? `<small>${esc(l.host || l.who)}</small>` : ""}${l.why ? `<small class="why">${REJECTED}${esc(l.why)}</small>` : l.safe ? "<small>Safe search</small>" : ""}</div>${l.times > 1 ? `<em>×${l.times}</em>` : ""}</li>`;
  const days = Object.entries(Object.groupBy(lines, l => dayName(new Date(l.at * 1000))));
  $("lines").innerHTML = `${days.map(([day, list]) => `${day === "Today" ? "" : `<h3>${esc(day)}</h3>`}<ul class="rows">${list.map(row).join("")}</ul>`).join("")
    || `<p>${blocked ? "Nothing was blocked" : "Nothing was looked up"}${until ? ` since ${moment(until)}` : " in the time that AdGuard keeps"}.</p>`}
    ${older ? `<button class="plain" id="more-lines">Show earlier ones</button>${until ? `<p class="soft">Down to ${moment(until)} so far.</p>` : ""}` : lines.length ? '<p class="soft">That is all that AdGuard has kept.</p>' : ""}`;
}

$("one").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (b?.dataset.range) { act_.mark = null; look(seconds() - b.dataset.range, seconds()); }
  else if (b?.id === "more-lines") loadLog(Boolean(act_.log.lines));
  else if (b && "only" in b.dataset) {
    act_.log = {lines: null, older: "", until: null, blocked: Boolean(b.dataset.only), pages: 0};
    b.parentNode.querySelectorAll("button").forEach(o => { o.classList.toggle("on", o === b); o.setAttribute("aria-pressed", o === b); });
    $("lines").innerHTML = '<p class="wait">Loading</p>';
    loadLog(false);
  }
});
