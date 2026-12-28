"use strict";
// Profiles, and the services they allow or block: seeing, making and changing them.
// Its page is the address with #profiles, so that the phone's Back leaves it.

let lib = null, tab = "profiles", cameFromHome = false;

const COLORS = ["#17594a", "#2f6fdb", "#5b3fa8", "#a83279", "#c4452d", "#1d2b53", "#ffc533", "#ff8767", "#7fd1c7", "#a9cf54", "#f2a7c3", "#c9ced1"];
const GROUPS = {ai: "AI", cdn: "Content networks", dating: "Dating", gambling: "Gambling", gaming: "Games", hosting: "Hosting", messenger: "Messengers",
  privacy: "Privacy", shopping: "Shopping", social_network: "Social networks", software: "Software", streaming: "Streaming"};
const groupName = id => GROUPS[id] || (id ? id[0].toUpperCase() + id.slice(1).replaceAll("_", " ") : "Other");
const PARTS = [["services", "Services blocked for every device", "Chosen on AdGuard's own page"], ["adult", "Adult sites", "AdGuard's parental control"],
  ["malware", "Malware and scams", "AdGuard's safe browsing"], ["safe_search", "Safe search", "On search engines and YouTube"]];
const TICK = '<svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>';
const MOST_BYTES = 400000;
const names = list => list.length < 2 ? list.join("") : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`;
const domainCount = n => plural(n, "domain");
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Going there and back

const inLibrary = () => location.hash === "#profiles";

function route() {
  if (!state) return;
  if (inLibrary() === !$("library").hidden) return;
  if (!inLibrary() && open?.dirty?.()) {  // the phone's Back, with something not saved
    history.forward();
    return leave();
  }
  if ($("sheet").open) closeSheet();
  $("home").hidden = inLibrary();
  $("library").hidden = !inLibrary();
  scrollTo(0, 0);
  if (inLibrary()) loadLibrary();
  else cameFromHome = false;
}
window.addEventListener("hashchange", route);
function goHome() {
  if (cameFromHome) return history.back();
  history.replaceState(null, "", location.pathname);  // opened here, or loaded again
  route();
}

async function loadLibrary() {
  drawLibrary();
  try {
    lib = await api("library");
    drawLibrary();
  } catch (error) {
    if (!lib) $("library").querySelector(".wait")?.remove();
    failed(error, loadLibrary);
  }
}

// Ask for a change. The answer has everything as it is then.
async function change(path, body, done) {
  acts++;
  try {
    const now = await api(`library/${path}`, body);
    acts++;
    const before = lib;
    lib = now.library;
    show(now.state);
    drawLibrary();
    done?.(before);
  } catch (error) {
    failed(error, () => change(path, body, done));
  }
}

// The page

const usedBy = s => s.users.length ? `Used by ${names(s.users)}` : "Not used";
const serviceRow = (s, kind) => `<li><button class="line" data-service="${esc(s.id)}" data-kind="${kind}"><span><b>${esc(s.name)}</b>
  <small>${domainCount(s.domains.length)}. ${esc(usedBy(s))}</small></span></button></li>`;

function servicesTab(kind) {
  const mine = lib[kind].filter(s => s.own), others = lib[kind].filter(s => !s.own);
  return `<p class="soft">${kind === "allowed" ? "For profiles in which everything else is blocked. A service is the list of domains that it needs."
    : "For any profile. AdGuard has a list for many services, and you can make your own for the rest."}</p>
    <section><div class="heading"><h2>Yours</h2><button class="plain" data-new="${kind}">Add a service</button></div>
      ${mine.length ? `<ul class="lines">${mine.map(s => serviceRow(s, kind)).join("")}</ul>` : '<p class="soft">None yet.</p>'}</section>
    ${others.length ? `<section><h2>Built in</h2><ul class="lines">${others.map(s => serviceRow(s, kind)).join("")}</ul></section>` : ""}
    ${kind === "blocked" ? '<section><h2>AdGuard\'s</h2><div id="adguard"></div></section>' : ""}`;
}

const profileRow = p => `<li><button class="line" data-profile="${esc(p.id)}"><i class="tile tint" style="${tint(p)}">${art(p)}</i><span><b>${esc(p.name)}</b>
  <small>${esc(p.says)}</small><small>${esc(usedBy(p))}</small></span></button></li>`;
const profileRows = list => `<ul class="lines">${list.map(profileRow).join("")}</ul>`;

const profilesTab = () => `<section><div class="heading"><h2>Yours</h2><button class="plain" data-new="profile">New profile</button></div>
    ${lib.profiles.some(p => p.own) ? profileRows(lib.profiles.filter(p => p.own)) : '<p class="soft">None yet.</p>'}</section>
  <section><h2>Built in</h2>${profileRows(lib.profiles.filter(p => !p.own))}</section>
  <section><h2>Your own in a file</h2><p class="soft">Your profiles and services are only on this router. Keep a copy elsewhere.</p>
    <div class="pair"><a class="plain" href="/api/library/file" download="adguard-profiles.json">Save a copy</a>
      <button class="plain" id="restore">Restore from a file</button></div><input type="file" id="restore-file" accept=".json,application/json" hidden></section>`;

function drawLibrary() {
  if ($("library").hidden) return;
  const tabs = {profiles: "Profiles", allowed: "Allowed", blocked: "Blocked"};
  $("library").innerHTML = `<header><button class="round" id="leave-library" aria-label="Back to the devices">${BACK}</button><h1>Profiles</h1></header>
    <div class="pick" style="--n:3" role="group" aria-label="Show">${Object.entries(tabs).map(([id, name]) =>
      `<button data-tab="${id}" aria-pressed="${id === tab}" class="${id === tab ? "on" : ""}">${name}</button>`).join("")}</div>
    <div class="tab">${!lib ? '<p class="wait">Loading</p>' : tab === "profiles" ? profilesTab() : servicesTab(tab)}</div>`;
  if ($("adguard")) adguardList($("adguard"));
}

$("library").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (!b) return;
  const {tab: to, profile, service, kind, new: made} = b.dataset;
  if (to) { tab = to; drawLibrary(); }
  else if (profile) profileSheet(profile);
  else if (service) serviceSheet(kind, lib[kind].find(s => s.id === service));
  else if (made === "profile") editProfile();
  else if (made) editService(made);
  else if (b.id === "restore") $("restore-file").click();
  else if (b.id === "leave-library") goHome();
});
$("library").addEventListener("change", e => { if (e.target.id === "restore-file") restoreSheet(e.target.files[0]); });

// What a profile does, and what can be done with it

async function profileSheet(id) {
  let facts;
  try {
    facts = await api("explain");
  } catch (error) {
    return failed(error, () => profileSheet(id));
  }
  const p = lib.profiles.find(o => o.id === id), warn = explained(facts);
  sheet(p.name, `${warn && `<p class="warn">${esc(warn)}</p>`}${explainProfile(facts.profiles.find(o => o.id === id), facts)}
    <p class="soft">${esc(usedBy(p))}. After a switch, a page that is already open can keep working for a few minutes.</p>
    <div class="actions">${p.own ? '<button class="main" id="edit">Edit</button>' : ""}
      <button class="${p.own ? "plain" : "main"}" id="copy">Make a copy</button>
      ${p.own ? '<button class="plain danger" id="drop">Delete</button>' : '<p class="soft">This one comes with the app and cannot be changed. A copy can.</p>'}</div>`);
  if (p.own) $("edit").onclick = () => editProfile(p);
  $("copy").onclick = () => editProfile({...p, id: null, name: copyName(p.name, lib.profiles, 24)});
  if (p.own) $("drop").onclick = e => p.users.length ? dropSheet(p)
    : sure(e.target, "Tap again to delete", () => change("remove", {kind: "profiles", id}, () => { closeSheet(); toast(`${p.name} is deleted`); }));
}

function copyName(name, others, longest) {
  const free = text => !others.some(o => o.name.toLowerCase() === text.toLowerCase());
  for (let n = 1; ; n++) {
    const end = n > 1 ? ` copy ${n}` : " copy", text = name.slice(0, longest - end.length) + end;
    if (free(text)) return text;
  }
}

function dropSheet(p) {
  sheet(`Delete ${p.name}?`, `<p>It is used by ${esc(names(p.users))}.</p>
    <div class="field"><b>Which profile instead?</b>${chooser("instead", "Which profile instead?", null, {ids: modes().filter(id => id !== p.id), blank: "Choose a profile"})}</div>
    <button class="plain danger" id="drop" disabled>Delete ${esc(p.name)}</button>`);
  $("instead").onchange = () => { $("drop").disabled = false; };
  $("drop").onclick = () => change("remove", {kind: "profiles", id: p.id, instead: $("instead").value}, () => { closeSheet(); toast(`${p.name} is deleted`); });
}

// Making and changing a profile. Nothing is sent before Save.

function editProfile(from) {
  const unused = COLORS.find(c => !lib.profiles.some(p => p.color === c)) || COLORS[0];  // a device's colour says which profile it is on
  const start = {id: from?.id || null, name: from?.name || "", says: from?.written || "", color: from?.id ? from.color : unused,
    picture: from ? from.picture && from.picture.match(/([^/]+)\.svg$/)[1] : null, only: from?.only || null, blocks: from?.blocks || [],
    block_services: from?.block_services || [], layer: from?.layer || {lists: true, services: true, adult: null, malware: null, safe_search: null}};
  const draft = structuredClone(start), dirty = () => !same(start, draft) || Boolean(from && !from.id);
  let only = draft.only || [...lib.start], clashes = [], asked = 0;  // `only` outlives a change of mind about everything else
  const on = part => draft.layer[part] !== false;
  const flip = part => { draft.layer[part] = on(part) ? false : start.layer[part] || (part === "lists" || part === "services" ? true : null); };
  const chosen = (kind, ids) => ids.map(id => lib[kind].find(s => s.id === id)?.name || lib.adguard.find(s => s.id === id)?.name || id);

  async function look() {
    const turn = ++asked;
    try {
      const {clashes: now} = draft.only?.length ? await send("library/clashes", draft) : {clashes: []};
      if (turn !== asked || same(now, clashes)) return;
      clashes = now;
      if ($("clashes")) $("clashes").innerHTML = warnings();
    } catch { /* Save says what is wrong */ }
  }
  const warnings = () => clashes.map(c => `<p class="warn">${esc(c.by)} is blocked, and ${c.all ? `keeps all of ${esc(c.service)} shut`
    : `with it a part of ${esc(c.service)}: ${c.domains.map(esc).join(", ")}`}.</p>`).join("");

  function main() {
    const list = (id, title, chosenNames, none) => `<button class="line" id="${id}"><span><b>${title}</b><small>${esc(chosenNames.length ? names(chosenNames) : none)}</small></span></button>`;
    sheet(draft.id ? `Edit ${start.name}` : from ? "Copy of a profile" : "New profile", `<form id="profile" class="actions" novalidate>
      <div class="field"><label for="profile-name">Name</label><input id="profile-name" maxlength="24" autocomplete="off" placeholder="Such as Homework" value="${esc(draft.name)}"></div>
      <div class="field"><label for="profile-says">Description, if you like</label><input id="profile-says" maxlength="120" autocomplete="off" value="${esc(draft.says)}"></div>
      <div class="field"><b>Colour</b><div class="colors">${[...new Set([start.color, ...COLORS])].map(c => `<button type="button" data-color="${c}" aria-label="Colour ${c}" aria-pressed="${c === draft.color}"
        class="tint ${c === draft.color ? "on" : ""}" style="${tint({color: c})}">${TICK}</button>`).join("")}</div></div>
      <div class="field"><b>Picture</b><div class="images">${[...lib.pictures, null].map(p => `<button type="button" data-picture="${p || ""}" aria-label="${p || "No picture"}" aria-pressed="${p === draft.picture}"
        class="${p === draft.picture ? "on" : ""}">${p ? `<img src="/pictures/${p}.svg" alt="">` : "None"}</button>`).join("")}</div></div>
      <div class="box">${toggle("lists", on("lists"), "AdGuard's layer", on("lists") ? "What AdGuard does for every device, with its ad and tracker lists" : "Off. Its DNS service still answers, and may block some itself")}
        ${on("lists") ? PARTS.map(([part, title, more]) => toggle(part, on(part), title, more)).join("") : ""}</div>
      <div class="field"><b>Everything else</b><div class="pick" style="--n:2" role="group" aria-label="Everything else">${[[false, "Opens"], [true, "Is blocked"]].map(([shut, text]) =>
        `<button type="button" data-shut="${shut}" aria-pressed="${shut === Boolean(draft.only)}" class="${shut === Boolean(draft.only) ? "on" : ""}">${text}</button>`).join("")}</div></div>
      <div class="lines">${draft.only ? list("allowed", "Allowed services", chosen("allowed", draft.only), "None: nothing opens") : ""}
        ${list("blocked", "Blocked services", chosen("blocked", [...draft.blocks, ...draft.block_services]), "None of its own")}</div>
      <div id="clashes">${warnings()}</div>
      ${from?.id && from.users.length ? `<p class="soft">${esc(usedBy(from))}. Saving changes it there too.</p>` : ""}
      <div class="keep"><button class="main">Save</button></div></form>`, {dirty});
    $("profile-name").oninput = e => { draft.name = e.target.value; };
    $("profile-says").oninput = e => { draft.says = e.target.value; };
    const again = action => () => { const top = $("sheet").scrollTop; action(); main(); $("sheet").scrollTop = top; look(); };
    const each = (what, action) => $("sheet-body").querySelectorAll(`[data-${what}]`).forEach(b => { b.onclick = again(() => action(b.dataset[what])); });
    each("color", c => { draft.color = c; });
    each("picture", p => { draft.picture = p || null; });
    each("shut", shut => {
      if (draft.only) only = draft.only;
      draft.only = shut === "true" ? only : null;
    });
    for (const [part] of [["lists"], ...PARTS]) if ($(part)) $(part).onclick = e => { e.preventDefault(); again(() => flip(part))(); };
    if ($("allowed")) $("allowed").onclick = e => { e.preventDefault(); pickAllowed(); };
    $("blocked").onclick = e => { e.preventDefault(); pickBlocked(); };
    $("profile").onsubmit = e => {
      e.preventDefault();
      if (!draft.name.trim()) {
        $("profile-name").focus();
        return toast("Give the profile a name");
      }
      change("profile", draft, () => { closeSheet(); toast(`${draft.name.trim()} is saved`); });
    };
  }

  // The services to choose from, as lines with a tick
  function ticks(box, kind, ids) {
    const part = (title, list) => list.length ? `<h3>${title}</h3><ul class="lines">${list.map(s => tickLine(s.id, s.name, domainCount(s.domains.length), ids.includes(s.id))).join("")}</ul>` : "";
    box.innerHTML = part("Yours", lib[kind].filter(s => s.own)) + part("Built in", lib[kind].filter(s => !s.own));
    box.onclick = e => {
      const b = e.target.closest("[data-tick]");
      if (b) tick(b, ids);
    };
  }
  const extra = {dirty, back: () => { main(); look(); }};
  const added = (kind, ids, then) => () => editService(kind, null, {back: then, saved: before => {
    const fresh = lib[kind].find(s => !before[kind].some(o => o.id === s.id));
    if (fresh) ids.push(fresh.id);
    then();
  }, dirty});
  function pickAllowed() {
    sheet("Allowed services", `<div id="ticks"></div><button class="plain" id="add-service">Add a service</button><div class="keep"><button class="main" id="done">Done</button></div>`, extra);
    ticks($("ticks"), "allowed", draft.only);
    $("add-service").onclick = added("allowed", draft.only, pickAllowed);
    $("done").onclick = extra.back;
  }
  function pickBlocked() {
    sheet("Blocked services", `<div id="ticks"></div><button class="plain" id="add-service">Add a service</button><h3>AdGuard's</h3><div id="adguard-ticks"></div>
      <div class="keep"><button class="main" id="done">Done</button></div>`, extra);
    ticks($("ticks"), "blocked", draft.blocks);
    adguardList($("adguard-ticks"), draft.block_services, on("lists") && on("services"));
    $("add-service").onclick = added("blocked", draft.blocks, pickBlocked);
    $("done").onclick = extra.back;
  }
  main();
  look();
}

const tickLine = (id, name, more, on) => `<li><button type="button" class="line tick" role="checkbox" aria-checked="${on}" data-tick="${esc(id)}"><span><b>${esc(name)}</b>${more ? `<small>${esc(more)}</small>` : ""}</span><i>${TICK}</i></button></li>`;
function tick(button, ids) {
  const at = ids.indexOf(button.dataset.tick);
  if (at < 0) ids.push(button.dataset.tick); else ids.splice(at, 1);
  button.setAttribute("aria-checked", at < 0);
}

// AdGuard's services in its own sections. With `ids`, to choose from; `follows` marks
// those that are blocked for every device anyway.

function adguardList(box, ids = null, follows = true) {
  const gone = (ids || []).filter(id => !lib.adguard.some(s => s.id === id)).map(id => ({id, name: id, group: "gone"}));
  const all = [...gone, ...lib.adguard], order = [...new Set(all.map(s => s.group))].sort((a, b) => (b === "gone") - (a === "gone") || groupName(a).localeCompare(groupName(b)));
  const unfolded = new Set(gone.length ? ["gone"] : []);
  let query = "";
  box.innerHTML = `<div class="search"><input type="search" aria-label="Search AdGuard's services" placeholder="Search" autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="search">
    <button type="button" class="plain" data-fold-all></button></div><div class="groups"></div>`;
  const input = box.querySelector("input"), fold = box.querySelector("[data-fold-all]");
  const count = (group, list) => {
    const n = ids && list.filter(s => ids.includes(s.id)).length;
    return n ? `<em>${n} chosen</em>` : list.length;
  };
  function render() {
    const found = all.filter(s => fuzzy(query, s.name) || fuzzy(query, groupName(s.group)));
    fold.hidden = Boolean(query);
    fold.textContent = unfolded.size === order.length ? "Close all" : "Open all";
    box.querySelector(".groups").innerHTML = order.map(group => {
      const list = found.filter(s => s.group === group), wide = Boolean(query) || unfolded.has(group);
      const line = s => {
        const more = group === "gone" ? "AdGuard no longer has this one" : follows && lib.house.includes(s.id) ? "Already blocked for every device" : "";
        return ids ? tickLine(s.id, s.name, more, ids.includes(s.id)) : `<li><div class="line"><span><b>${esc(s.name)}</b>${more && `<small>Blocked for every device</small>`}</span></div></li>`;
      };
      return list.length ? `<section><button type="button" class="fold" data-fold="${esc(group)}" aria-expanded="${wide}"><b>${group === "gone" ? "Gone" : esc(groupName(group))}</b><span>${count(group, list)}</span></button>
        ${wide ? `<ul class="lines">${list.map(line).join("")}</ul>` : ""}</section>` : "";
    }).join("") || `<p class="soft">AdGuard has no service like “${esc(query)}”. You can add your own.</p>`;
  }
  input.oninput = () => { query = input.value.trim(); render(); };
  input.onkeydown = e => { if (e.key === "Enter") { e.preventDefault(); input.blur(); } };
  box.onclick = e => {
    const b = e.target.closest("button");
    if (!b) return;
    if ("foldAll" in b.dataset) {
      if (unfolded.size === order.length) unfolded.clear(); else order.forEach(g => unfolded.add(g));
    } else if (b.dataset.fold && !query) {
      if (!unfolded.delete(b.dataset.fold)) unfolded.add(b.dataset.fold);
    } else if (b.dataset.tick) {
      tick(b, ids);
      const section = b.closest("section"), group = section.querySelector(".fold").dataset.fold;
      section.querySelector(".fold span").innerHTML = count(group, all.filter(s => s.group === group));
      return;
    } else return;
    render();
    box.querySelector(`[data-fold="${b.dataset.fold}"]`)?.focus();
  };
  render();
}

// Like what was typed: a part of the name, or with a letter wrong, missing or swapped.
function fuzzy(query, name) {
  const plain = text => text.toLowerCase().normalize("NFKD").replace(/[^\p{L}\p{N} ]/gu, ""), tight = text => plain(text).replaceAll(" ", "");
  const q = tight(query), full = tight(name);
  if (full.includes(q)) return true;
  const wrong = q.length > 6 ? 2 : q.length > 3 ? 1 : 0;
  return wrong > 0 && [full, ...plain(name).split(" ")].some(word => word[0] === q[0] && nearly(q, word) <= wrong);
}
// Changes needed to make `a` the beginning of `b`
function nearly(a, b) {
  const rows = [Array.from({length: b.length + 1}, (_, j) => j)];
  for (let i = 1; i <= a.length; i++) {
    rows[i] = [i];
    for (let j = 1; j <= b.length; j++) {
      rows[i][j] = Math.min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + (a[i - 1] !== b[j - 1]));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) rows[i][j] = Math.min(rows[i][j], rows[i - 2][j - 2] + 1);
    }
  }
  return Math.min(...rows[a.length]);
}

// Services

function serviceSheet(kind, s) {
  if (s.own) return editService(kind, s);
  sheet(s.name, `<p class="soft">Built in, so it cannot be changed, and updates of the app keep it right. ${esc(usedBy(s))}.</p>
    <p>${domainCount(s.domains.length)}, each with all that ends in it:</p><ul class="domains">${s.domains.map(d => `<li><span>${esc(d)}</span></li>`).join("")}</ul>
    <button class="main" id="copy">Make a copy</button>`);
  $("copy").onclick = () => editService(kind, {name: copyName(s.name, lib[kind], 40), domains: s.domains, users: []});
}

// `within` leads back to the profile that is being made.
function editService(kind, from = null, within = null) {
  const start = {name: from?.name || "", domains: from?.domains || []};
  let {name, domains} = start, typed = "", wrong = [];
  const dirty = () => !same(start, {name, domains}) || typed.trim() || Boolean(from && !from.id) || Boolean(within?.dirty());

  const back = () => same(start, {name, domains}) && !typed.trim() ? within.back() : toast("This service is not saved yet", "Discard it", within.back);

  // Takes what was typed or uploaded into the list. False if some of it is no domain.
  async function take(text, quiet = false) {
    if (text.length > MOST_BYTES) return toast("That is too much for a list of domains"), false;
    try {
      const read = await api("library/read", {text});
      const before = domains.length;
      domains = [...new Set([...domains, ...read.domains])];
      ({wrong} = read);
      typed = "";
      render();
      if (read.domains.length && !quiet) toast(`${domainCount(domains.length - before)} added${domains.length - before < read.domains.length ? ", the rest were there" : ""}`);
      return !wrong.length;
    } catch (error) {
      failed(error, () => take(text));
      return false;
    }
  }

  function render() {
    sheet(from?.id ? start.name : kind === "allowed" ? "Allow a service" : "Block a service", `<form id="service" class="actions" novalidate>
      <div class="field"><label for="service-name">Name</label><input id="service-name" maxlength="40" autocomplete="off" placeholder="Such as My school" value="${esc(name)}"></div>
      <div class="field"><label for="more-domains">Add domains, one per line</label>
        <textarea id="more-domains" rows="3" placeholder="example.com" autocomplete="off" autocapitalize="off" spellcheck="false">${esc(typed)}</textarea>
        <div class="pair"><button type="button" class="plain" id="add-domains">Add these</button><button type="button" class="plain" id="upload">Upload a file</button></div>
        <input type="file" id="domain-file" accept=".txt,.csv,.list,text/plain,text/csv" hidden></div>
      ${wrong.length ? `<div class="warn"><b>${wrong.length === 1 ? "One line was" : `${wrong.length} lines were`} left out</b><br>${wrong.slice(0, 20).map(esc).join("<br>")}${wrong.length > 20 ? `<br>and ${wrong.length - 20} more` : ""}</div>` : ""}
      <div class="field"><b>${domains.length ? domainCount(domains.length) : "No domains yet"}</b>
        <p class="soft">${kind === "allowed" ? "Each opens with all that ends in it: example.com opens www.example.com too." : "Each is blocked with all that ends in it. Leave out what other sites use too."}</p>
        <ul class="domains">${domains.map(d => `<li><span>${esc(d)}</span><button type="button" data-out="${esc(d)}" aria-label="Take out ${esc(d)}">${X}</button></li>`).join("")}</ul></div>
      ${from?.id && from.users.length ? `<p class="soft">${esc(usedBy(from))}. Saving changes it there too.</p>` : ""}
      <div class="keep"><button class="main">Save</button></div>
      ${from?.id && !within ? '<button type="button" class="plain danger" id="drop">Delete</button>' : ""}</form>`, {dirty, ...within && {back}});
    $("service-name").oninput = e => { name = e.target.value; };
    $("more-domains").oninput = e => { typed = e.target.value; };
    $("add-domains").onclick = () => typed.trim() ? take(typed) : $("more-domains").focus();
    $("upload").onclick = () => $("domain-file").click();
    $("domain-file").onchange = async e => {
      const file = e.target.files[0];
      if (!file) return;
      if (file.size > MOST_BYTES) return toast(`${file.name} is too big for a list of domains`);
      const text = await file.text();
      tapped = $("upload");
      take(text);
    };
    $("sheet-body").querySelector(".domains").onclick = e => {
      const b = e.target.closest("[data-out]");
      if (!b) return;
      const top = $("sheet").scrollTop;
      domains = domains.filter(d => d !== b.dataset.out);
      render();
      $("sheet").scrollTop = top;
    };
    $("service").onsubmit = async e => {
      e.preventDefault();
      if (!name.trim()) {
        $("service-name").focus();
        return toast("Give the service a name");
      }
      if (typed.trim() && !await take(typed, true)) return;
      if (!domains.length) return toast("Add at least one domain");
      tapped = $("service").querySelector(".keep button");
      change("service", {id: from?.id || null, kind, name, domains}, before => {
        if (within) return within.saved(before);
        closeSheet();
        toast(`${name.trim()} is saved`);
      });
    };
    if ($("drop")) $("drop").onclick = e => from.users.length ? toast(`${names(from.users)} ${from.users.length > 1 ? "use" : "uses"} this. Take it out there first.`)
      : sure(e.target, "Tap again to delete", () => change("remove", {kind, id: from.id}, () => { closeSheet(); toast(`${start.name} is deleted`); }));
  }
  render();
}

// All of a person's own from a file

async function restoreSheet(file) {
  if (!file) return;
  $("restore-file").value = "";
  let data;
  try {
    data = JSON.parse(await file.text());
  } catch {
    return toast(`${file.name} is not a file that this app has saved`);
  }
  if (!data?.["adguard-profiles"]) return toast(`${file.name} is not a file that this app has saved`);
  const count = list => (list || []).length;
  sheet("Restore from a file", `<p>${esc(file.name)} has ${plural(count(data.profiles), "profile")} and ${plural(count(data.allowed) + count(data.blocked), "service")}.</p>
    <p class="soft">They are added to those here. One that is here too becomes as it is in the file. Nothing is deleted.</p>
    <button class="main" id="go">Restore</button>`);
  $("go").onclick = () => change("restore", {file: data}, () => { closeSheet(); toast("Restored"); });
}

refresh();  // the last of the page's scripts: now it can begin
