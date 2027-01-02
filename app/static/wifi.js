"use strict";
// On the page Router: how the internet comes in, and the channels of its Wi-Fi. See wifi.py and radio.py.

const BANDNAMES = {"2g": "2.4 GHz", "5g": "5 GHz", "6g": "6 GHz"};
const BANDSAYS = {"2g": "Reaches far, and is slower.", "5g": "Faster, and does not reach as far.", "6g": "The fastest, for new devices nearby."};
const strength = signal => signal >= -60 ? "strong" : signal >= -72 ? "good" : signal >= -80 ? "weak" : "very weak";
const channelName = o => `Channel ${o.channel}`;

// Networks nearby, above, and the room that is left on each channel, below: the same place from left to right in both.
// Each channel to choose has a column; what lies between two is as narrow as the gap.
function channelChart(r, networks) {
  const W = 340, TOP = 74, BARS = 62, GAP = 10, left = 0, col = (W - left - GAP * (r.options.length - 1)) / r.options.length;
  const x = mhz => {
    const at = r.options.findIndex(o => mhz <= o.high), i = at < 0 ? r.options.length - 1 : at, o = r.options[i], from = left + i * (col + GAP);
    return mhz < o.low ? from - Math.min(GAP, GAP * (o.low - mhz) / 10) : from + Math.min(1, (mhz - o.low) / (o.high - o.low)) * col;
  };
  const y = signal => TOP - Math.max(4, Math.min(1, (signal + 95) / 60) * (TOP - 6));
  const near = networks.filter(n => n.high > r.options[0].low && n.low < r.options.at(-1).high && r.options.some(o => n.low < o.high && n.high > o.low));
  const most = Math.max(...r.options.map(o => o.speed), 1);
  const shapes = near.map(n => { const a = x(n.low), b = x(n.high), s = Math.min(8, (b - a) / 4);
    return `<path class="near" d="M${a.toFixed(1)} ${TOP}L${(a + s).toFixed(1)} ${y(n.signal).toFixed(1)}H${(b - s).toFixed(1)}L${b.toFixed(1)} ${TOP}"><title>${esc(n.name || "Without a name")}: ${strength(n.signal)}</title></path>`; });
  const bars = r.options.map((o, i) => { const h = Math.max(3, o.speed / most * (BARS - 4)), from = left + i * (col + GAP), wide = Math.min(col, 34), mid = from + col / 2;
    const kind = o.channel === r.suggested ? "best" : o.radar ? "radar" : "";
    return `<rect class="${kind}" x="${(mid - wide / 2).toFixed(1)}" y="${(TOP + 14 + BARS - h).toFixed(1)}" width="${wide.toFixed(1)}" height="${h.toFixed(1)}" rx="4"/>
      <text x="${mid.toFixed(1)}" y="${TOP + BARS + 30}">${o.channel}</text>
      ${o.channel === r.channel ? `<text class="now" x="${mid.toFixed(1)}" y="${TOP + BARS + 45}">now</text>` : ""}`; });
  return `<svg class="air" viewBox="0 0 ${W} ${TOP + BARS + 50}" role="img" aria-label="${esc(`${BANDNAMES[r.band]}: ${r.options.map(o => `channel ${o.channel}: ${Math.round(o.speed / most * 100)} of 100, ${o.networks} other networks`).join("; ")}`)}">
    ${shapes.join("")}<path class="line" d="M0 ${TOP}H${W}M0 ${TOP + 14 + BARS}H${W}"/>${bars.join("")}</svg>`;
}

function advice(r) {
  const now = r.options.find(o => o.channel === r.channel), best = r.options.find(o => o.channel === r.suggested);
  if (r.joined) return "It is joined to the router in front, so it has that router's channel, also for your devices.";
  if (!best) return "There is nothing to compare.";
  if (r.suggested === r.channel) return `Channel ${r.channel} is a good choice. Nothing to change.`;
  const more = now?.speed ? Math.round((best.speed / now.speed - 1) * 10) * 10 : 0;
  return `I suggest channel ${best.channel}${more ? `: about ${more >= 150 ? `${Math.round(more / 100) + 1} times as much room as` : `${more}% more room than`} now` : ""}.`;
}

function radioCard(r, networks, off) {
  const option = o => `<option value="${o.channel}"${o.channel === r.channel ? " selected" : ""}>${channelName(o)}${o.channel === r.channel ? " (now)" : ""}${o.channel === r.suggested && o.channel !== r.channel ? " (suggested)" : ""}${o.radar ? ", with radar" : ""}</option>`;
  return `<div class="radio"><h3>${BANDNAMES[r.band]}</h3><p class="soft">${BANDSAYS[r.band]}</p>${r.options.length ? channelChart(r, networks) : ""}
    <p>${esc(advice(r))}</p>${r.joined || !r.options.some(o => o.radar) ? "" : '<p class="soft">A pale one is shared with radar: the Wi-Fi must leave it when it hears one. So none of them is suggested.</p>'}
    ${r.joined || !r.options.length ? "" : `<div class="choose"><select data-radio="${esc(r.id)}" aria-label="Channel for ${BANDNAMES[r.band]}"${off}>${r.options.some(o => o.channel === r.channel) ? "" : `<option value="${r.channel}" selected>Channel ${r.channel} (now)</option>`}${r.options.map(option).join("")}</select></div>
    ${r.suggested !== r.channel ? `<button class="main" data-channel="${r.suggested}" data-of="${esc(r.id)}"${off}>Use channel ${r.suggested}</button>` : ""}`}</div>`;
}

function airSection({wifi, doing}) {
  const busy = doing === "measure", off = doing ? " disabled" : "";
  if (!wifi) return "";
  const all = wifi.radios.filter(r => !r.joined && r.suggested !== r.channel);
  return `<section class="group"><h2>Wi-Fi channels</h2>
    ${wifi.at ? `<p class="soft">Above, the other networks nearby: the higher, the stronger. Below, how much room is left on each channel. As it was ${esc(clockTime(wifi.at))}.</p>
      ${wifi.radios.map(r => radioCard(r, wifi.networks, off)).join("")}
      ${all.length > 1 ? '<button class="main" id="all-channels"${off}>Use both suggestions</button>' : ""}` : "<p>Other networks nearby slow yours down. The router can listen, and suggest the best channel.</p>"}
    <button class="plain${busy ? " busy" : ""}" id="measure"${off}>${busy ? "Listening" : wifi.at ? "Listen again" : "Find the best channel"}</button>
    <p class="soft">Its Wi-Fi pauses for some seconds meanwhile.</p></section>`;
}

function wayIn({wifi, uplink, doing}) {
  if (!uplink) return "";
  const ways = wifi?.ways || [];
  const now = uplink.name === null ? "By cable" : `By Wi-Fi: ${uplink.name}`;
  return `<section class="group"><h2>How the internet comes in</h2>
    <div class="choose"><select id="way" aria-label="How the internet comes in"${doing ? " disabled" : ""}><option value="" selected>${esc(now)} (now)</option>
      ${uplink.name === null ? "" : '<option value="cable">By cable</option>'}
      ${ways.map((w, i) => `<option value="${i}" data-name="${esc(w.name)}">By Wi-Fi: ${esc(w.name)}, ${w.name === uplink.name ? "with another password, " : ""}${strength(Math.max(...w.bands.map(b => b.signal)))}</option>`).join("")}</select></div>
    <p class="soft">A cable from the router in front is the fastest. ${wifi?.at ? "" : "To see the Wi-Fi networks that it could use instead, look for the best channel below."}</p></section>`;
}

function joinSheet(way) {
  let band = way.bands[0].band;
  $("toast").innerHTML = "";  // how the last try ended is on the page, and would cover the button here
  const kids = b => state.router.wifi.radios.filter(r => r.band !== b).map(r => BANDNAMES[r.band]).join(" and ");
  sheet(`Join ${way.name}?`, `<form id="join" class="actions" novalidate>
    ${way.bands.length > 1 ? `<div class="field"><label for="band">On</label><div class="choose"><select id="band">${way.bands.map((b, i) => `<option value="${b.band}">${BANDNAMES[b.band]}, ${strength(b.signal)}${i ? "" : " (suggested)"}</option>`).join("")}</select></div></div>` : ""}
    ${way.bands.some(b => b.lock !== "none") ? '<div class="field"><label for="way-password">The password of that Wi-Fi</label><input id="way-password" type="password" autocomplete="off" required></div>' : ""}
    <p class="soft" id="shared"></p>
    <p class="soft">In that network this router may get another address. Port forwards to it, and WireGuard from outside, then need the new one.</p><p class="error" id="way-error" role="alert"></p>
    <button class="main">Join</button><button type="button" class="plain" data-close>Leave it as it is</button></form>`, {closed: () => { routerShown = ""; drawRouter(); }});
  const tell = () => { $("shared").textContent = `Your devices keep the ${BANDNAMES[band]} Wi-Fi too, on the same channel and at half the speed${kids(band) ? `. ${kids(band)} is theirs alone` : ""}. When that Wi-Fi is away, so is theirs on ${BANDNAMES[band]}, until it is back. If it does not work, everything goes back by itself after a minute.`; };
  tell();
  if ($("band")) $("band").onchange = e => { band = e.target.value; tell(); };
  $("join").onsubmit = e => {
    e.preventDefault();
    const password = $("way-password")?.value ?? "";
    if (way.bands.find(b => b.band === band).lock !== "none" && (password.length < 8 || password.length > 63)) return $("way-error").textContent = "It has 8 to 63 characters";
    act("uplink", {name: way.name, band, password}, closeSheet);
  };
}

$("router").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (!b) return;
  if (b.id === "measure") act("measure", {});
  else if (b.dataset.channel) act("channels", {channels: {[b.dataset.of]: +b.dataset.channel}});
  else if (b.id === "all-channels") act("channels", {channels: Object.fromEntries(state.router.wifi.radios.filter(r => !r.joined).map(r => [r.id, r.suggested]))});
});
$("router").addEventListener("change", e => {
  const list = e.target;
  if (list.dataset.radio) act("channels", {channels: {[list.dataset.radio]: +list.value}});
  if (list.id !== "way" || !list.value) return;
  if (list.value === "cable") sheet("By cable?", '<div class="actions"><p>Put the cable from the router in front into this router\'s port for the internet first. If nothing answers there, everything goes back by itself after a minute.</p><button class="main" id="by-cable">Use the cable</button><button class="plain" data-close>Leave it as it is</button></div>', {closed: () => { routerShown = ""; drawRouter(); }});
  else joinSheet(state.router.wifi.ways.find(w => w.name === list.selectedOptions[0].dataset.name));
  if ($("by-cable")) $("by-cable").onclick = () => act("uplink", {name: null}, closeSheet);
});
