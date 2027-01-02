"use strict";
// The router: where this app is found, the addresses of its network, the PIN and the passwords. See router.py.

PAGES.router = {box: $("router"), load: () => { routerShown = ""; drawRouter(); }, update: drawRouter};
let routerShown = "";

const begins = network => `${network.split(".").slice(0, 3).join(".")}.x`;
const addressList = list => `<ul class="addresses">${list.map(a => `<li><a href="${esc(a)}">${esc(a.replace("http://", ""))}</a></li>`).join("")}</ul>`;

function clashText({clash, network}) {
  const more = clash.length > 3 ? ` and ${clash.length - 3} more` : "";
  return `Something else in your house has addresses like this router's own, ${begins(network)}: ${clash.slice(0, 3).join(", ")}${more}. Your devices cannot reach it until this network has others.`;
}

function drawRouter() {
  const {router} = state, choices = [router.network, ...router.free], key = JSON.stringify([{...router, doing_for: 0}, state.adguard]);
  if (key === routerShown || choosing() || $("sheet").open) return;
  routerShown = key;
  $("router").innerHTML = `<header><button class="round" id="leave-router" aria-label="Back to the devices">${BACK}</button><h1>Router</h1></header>
    ${router.said && !router.said.ok ? `<p class="warn">${esc(router.said.text)}</p>` : ""}
    ${wayIn(router)}
    <section class="group"><h2>Where to find this app</h2>
      <p>On this router's own Wi-Fi and ports:</p>${addressList(router.inside)}
      ${router.outside.length ? `<p>In the network of the router in front of it:</p>${addressList(router.outside)}` : ""}</section>
    <section class="group"><h2>Addresses of your devices</h2>
      ${router.clash.length ? `<p class="warn">${esc(clashText(router))}</p>` : ""}
      <div class="choose"><select id="network" aria-label="Addresses of your devices"${router.doing ? " disabled" : ""}>${choices.map((n, i) =>
        `<option value="${esc(n)}"${i ? "" : " selected"}>${esc(begins(n))}${i ? "" : " (now)"}</option>`).join("")}</select></div>
      <p class="soft">If the router in front has the same, this one changes to another by itself. The others in the list are free.</p></section>
    ${airSection(router)}
    <section class="group"><h2>PIN and passwords</h2>
      <p>The PIN opens this app. AdGuard and the router have pages of their own, each with its own password.</p>
      <nav><button data-key="app" class="plain">Change PIN</button><button data-key="adguard" class="plain">Change AdGuard's password</button><button data-key="router" class="plain">Change the router's password</button></nav></section>
    <section class="group"><h2>For experts</h2>
      <p>The user name of AdGuard is <b>admin</b>, and of the router's own pages <b>root</b>.</p>
      <nav><a class="plain" target="_blank" rel="noopener" href="${esc(adguardAddress())}">Open AdGuard</a><a class="plain" target="_blank" rel="noopener" href="http://${location.hostname}/">Open the router's own pages</a></nav></section>`;
}

function moveSheet(to) {
  sheet(`Change to ${begins(to)}?`, `<div class="actions"><p>Every device behind this router loses its connection for about half a minute, and then gets a new address by itself.
      One that is behind a switch may take half an hour, or until its cable is taken out and put back.</p>
    <p class="soft">A phone that comes in by WireGuard then needs the new addresses in its settings, under Allowed IPs.</p>
    <button class="main" id="move">Change</button><button class="plain" data-close>Leave it as it is</button></div>`, {closed: () => { routerShown = ""; drawRouter(); }});
  $("move").onclick = () => {
    const {own, inside} = state.router;
    act("network", {to}, () => {
      closeSheet();
      if (location.hostname !== own) return;
      // This page is at an address that goes away.
      const began = Date.now(), tell = text => { $("sheet-body").querySelector(".waiting").textContent = text; };
      sheet("Changing the addresses", '<p class="waiting" role="status">This page opens again by itself, in about half a minute.</p>');
      const there = async () => {
        try {
          await fetch(`${inside[1]}/api/device`, {mode: "no-cors", signal: AbortSignal.timeout(3000)});
          location.replace(inside[1]);
        } catch {
          if (Date.now() - began > 75000) tell(`It takes long. Switch the Wi-Fi of this device off and on, and open ${inside[1]}`);
          setTimeout(there, 2000);
        }
      };
      setTimeout(there, 10000);
    });
  };
}

$("router").addEventListener("click", e => { if (e.target.closest("#leave-router")) goBack(); });
$("router").addEventListener("change", e => { if (e.target.id === "network" && e.target.value !== state.router.network) moveSheet(e.target.value); });
