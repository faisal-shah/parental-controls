"use strict";
// The page a device opens for itself: enter the code, or see the current mode.
const page = document.getElementById("page");
const esc = text => String(text ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const SAYS = {study: "Study", kid: "Kid", off: "No filter"};
const WHAT = {study: "The sites for school are open.", kid: "Most sites are open.", off: "Nothing extra is blocked."};
let sent = false, last = "";

function draw(device) {
  const key = JSON.stringify([device, sent]);
  if (key === last) return;
  last = key;
  if (device.known) {
    page.className = `setup ${device.mode}`;
    const end = device.next && new Date(device.next.at * 1000).toLocaleTimeString([], {hour: "numeric", minute: "2-digit"});
    page.innerHTML = `<h1>${SAYS[device.mode]}</h1><p>${WHAT[device.mode]}</p>
      ${end ? `<p>Until ${end}, then ${SAYS[device.next.mode]}.</p>` : ""}<p>${esc(device.name)}</p>`;
  } else if (sent) {
    page.innerHTML = "<h1>Got it</h1><p>Now finish on the parent's phone. This page changes when it is done.</p>";
  } else {
    page.innerHTML = `<h1>Set up this device</h1><p>Type the code from your parent's phone.</p>
      <form><input id="code" inputmode="numeric" autocomplete="off" maxlength="7" aria-label="Code" required>
      <button class="main">Send</button><p class="error" role="alert"></p></form>`;
    page.querySelector("form").onsubmit = send;
  }
}

async function send(e) {
  e.preventDefault();
  const error = page.querySelector(".error");
  error.textContent = "";
  try {
    const reply = await fetch("/api/claim", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({code: page.querySelector("input").value})});
    const data = await reply.json();
    if (!reply.ok) throw new Error(data.error);
    sent = true;
    look();
  } catch (problem) {
    error.textContent = problem instanceof TypeError ? "Cannot reach the app" : problem.message;
  }
}

async function look() {
  try {
    draw(await (await fetch("/api/device")).json());
  } catch {
    // keep what is shown; the next look may work
  }
}
look();
setInterval(look, 4000);
