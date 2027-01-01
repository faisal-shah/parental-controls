"use strict";
// The page a device opens for itself: enter the code, or see its profile.
const page = document.getElementById("page");
let last = "";

function draw(device) {
  const key = JSON.stringify(device);
  if (key === last) return;
  last = key;
  page.className = "setup";
  page.style = "";
  if (device.known) {
    const {profile} = device;
    page.className = "setup tint";
    page.style = tint(profile);
    const time = next => new Date(next.at * 1000).toLocaleTimeString([], {hour: "numeric", minute: "2-digit"});
    const {mode, next} = device.internet;
    page.innerHTML = `${art(profile)}<h1>${esc(profile.name)}</h1><p>${esc(profile.says)}</p>
      ${device.next ? `<p>Until ${time(device.next)}, then ${esc(device.next.name)}.</p>` : ""}
      ${mode === "off" || next ? `<p class="online">The internet is ${mode}${next ? ` until ${time(next)}` : ""}.</p>` : ""}<p>${esc(device.name)}</p>`;
  } else if (device.waiting) {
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
  const error = page.querySelector(".error"), button = page.querySelector("button");
  if (button.classList.contains("busy")) return;
  error.textContent = "";
  button.classList.add("busy");
  try {
    const reply = await fetch("/api/claim", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({code: page.querySelector("input").value})});
    const data = await reply.json();
    if (!reply.ok) throw new Error(data.error);
    await look();
  } catch (problem) {
    error.textContent = problem instanceof TypeError ? "Cannot reach the app. Check that this device is on this router's Wi-Fi, then send the code again." : problem.message;
  } finally {
    button.classList.remove("busy");
  }
}

async function look() {
  try {
    draw(await (await fetch("/api/device")).json());
    return true;
  } catch {
    return false;  // keep what is shown; the next look may work
  }
}

// The QR code on the parent's phone has the code in it, after a #.
async function start() {
  while (!await look()) await new Promise(done => setTimeout(done, 1000));
  const code = /^#(\d{6})$/.exec(location.hash)?.[1], form = page.querySelector("form");
  history.replaceState(null, "", location.pathname);  // so that opening the page again later does not send an old code
  if (!code || !form) return;
  page.querySelector("input").value = code;
  form.requestSubmit();
}
start();
setInterval(look, 4000);
