"use strict";
// What needs a person: what the app reports, and what this page sees by itself. The bell on the main page has their number.

let noticed = "";

PAGES.notices = {box: $("notices"), load: () => { noticed = ""; drawNotices(); }, update: drawNotices};

// The most urgent first. Each is a piece of HTML.
function notices() {
  const all = state.problems.map(esc);
  if (Math.min(apart, 1440 - apart) > 10)
    all.push(`The app's clock says ${dayTime(state.clock)} and this device says ${dayTime(nowMinutes())}. Schedules follow the app's clock.`);
  const {clash, crowded, doing} = state.router;
  if (clash.length) all.push(`${esc(clashText(state.router))} <button class="plain" id="to-clash">Change it</button>`);
  if (crowded.length)
    all.push(`Other Wi-Fi networks nearby fill the air most of the time, so this router's Wi-Fi is slow on ${crowded.map(b => BANDNAMES[b]).join(" and ")}. Another channel may be better.
      <button class="plain" id="to-air"${doing ? " disabled" : ""}>Find the best channel</button>`);
  return all;
}

function drawBell() {
  const {length} = notices();
  $("bell").textContent = length || "";
  $("to-notices").setAttribute("aria-label", length ? `Notifications: ${length}` : "Notifications");
}

function drawNotices() {
  const all = notices(), key = JSON.stringify(all);
  if (key === noticed) return;
  noticed = key;
  const focus = document.activeElement?.id;
  $("notices").innerHTML = `<header><button class="round" id="leave-notices" aria-label="Back to the devices">${BACK}</button><h1>Notifications</h1></header>
    <div role="status">${all.map(n => `<div class="notice">${n}</div>`).join("") || '<p class="soft">Nothing needs your attention.</p>'}</div>
    ${all.length ? '<p class="soft">A message goes away once it is solved or no longer matters.</p>' : ""}`;
  if (focus && document.activeElement === document.body) refocus($(focus));
}

$("notices").addEventListener("click", e => { if (e.target.closest("#leave-notices")) goBack(); });
