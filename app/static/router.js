"use strict";
// The router: how the internet comes in, its Wi-Fi, and where this app is found. See router.py.

PAGES.router = {box: $("router"), load: () => { routerShown = ""; drawRouter(); }, update: drawRouter};
let routerShown = "";

const addressList = list => `<ul class="addresses">${list.map(a => `<li><a href="${esc(a)}">${esc(a.replace("http://", ""))}</a></li>`).join("")}</ul>`;

function drawRouter() {
  const {router} = state, key = JSON.stringify([{...router, doing_for: 0}, state.adguard]);
  if (key === routerShown || choosing() || $("sheet").open) return;
  routerShown = key;
  $("router").innerHTML = `<header><button class="round" id="leave-router" aria-label="Back to the devices">${BACK}</button><h1>Router</h1></header>
    ${router.said && !router.said.ok ? `<p class="warn">${esc(router.said.text)}</p>` : ""}
    ${wayIn(router)}
    <section class="group"><h2>Where to find this app</h2>
      <p>On this router's own Wi-Fi and ports:</p>${addressList(router.inside)}
      ${router.outside.length ? `<p>In the network of the router in front of it:</p>${addressList(router.outside)}` : ""}</section>
    ${airSection(router)}
    <section class="group"><h2>Password</h2>
      <p>For this app. AdGuard and the router's own pages have theirs.</p>
      <button id="change-password" class="plain">Change password</button></section>
    <section class="group"><h2>For experts</h2>
      <nav><a class="plain" target="_blank" rel="noopener" href="${esc(adguardAddress())}">Open AdGuard</a><a class="plain" target="_blank" rel="noopener" href="http://${location.hostname}/">Open the router's own pages</a></nav></section>`;
}

$("router").addEventListener("click", e => { if (e.target.closest("#leave-router")) goBack(); });
