"use strict";
// What was changed, when and from where: see history.py.

let entries = null, newest = "";

PAGES.history = {box: $("history"), load: loadHistory, update: () => { if (JSON.stringify(state.changed) !== newest) loadHistory(); }};

async function loadHistory() {
  newest = JSON.stringify(state.changed);
  drawHistory();
  try {
    entries = (await api("history")).history;
    drawHistory();
  } catch (error) {
    $("history").querySelector(".wait")?.remove();
    failed(error, loadHistory);
  }
}

// The app leaves the times in a text to this page: see history.py.
const withTimes = text => esc(text).replace(/\{t:(\d+)\}/g, (_, at) => clockTime(+at)).replace(/\{m:(\d+)\}/g, (_, at) => dayTime(+at));

function dayName(when) {
  const today = new Date(), yesterday = new Date();
  yesterday.setDate(today.getDate() - 1);
  return when.toDateString() === today.toDateString() ? "Today" : when.toDateString() === yesterday.toDateString() ? "Yesterday"
    : when.toLocaleDateString([], {weekday: "long", month: "long", day: "numeric"});
}

const entryRow = e => `<li><time>${dayTime(new Date(e.at * 1000).getHours() * 60 + new Date(e.at * 1000).getMinutes())}</time>
  <div><b>${esc(names(e.about))}</b><p>${withTimes(e.what)}</p><small>${esc(e.by)}</small></div></li>`;

function drawHistory() {
  const days = Object.entries(Object.groupBy(entries || [], e => dayName(new Date(e.at * 1000))));
  $("history").innerHTML = `<header><button class="round" id="leave-history" aria-label="Back to the devices">${BACK}</button><h1>History</h1></header>
    ${!entries ? '<p class="wait">Loading</p>' : days.length ? days.map(([day, list]) =>
      `<section><h2>${esc(day)}</h2><ul class="rows">${list.map(entryRow).join("")}</ul></section>`).join("")
      : '<p class="soft">Nothing has been changed yet.</p>'}
    ${entries?.length ? '<p class="soft">The last 500 changes. For those made in AdGuard itself, the time is when the app saw them, within about half a minute.</p>' : ""}`;
}

$("history").addEventListener("click", e => { if (e.target.closest("#leave-history")) goBack(); });
