// Notes which domains the recorded tabs ask for. Nothing leaves the browser.
//
// A recording is kept in storage.local under its id. Which tab adds to which recording
// is in storage.session, which Chrome empties when it closes: a recording is then paused.
// Chrome stops this program when it is idle and starts it for the next request, so both
// are read again at each start.

const KINDS = { main_frame: "page", sub_frame: "frame", xmlhttprequest: "data", stylesheet: "style", csp_report: "report" };
const EVERYWHERE = { urls: ["<all_urls>"] };

let recordings = {}; // id: {id, name, domains: {domain: what is known of it}}
let tabs = {}; // tab: id of its recording
const unsaved = new Set();
let saving = 0;

const ready = Promise.all([chrome.storage.local.get(), chrome.storage.session.get("tabs")]).then(([local, session]) => {
  recordings = local;
  tabs = session.tabs ?? {};
});

const keepTabs = () => chrome.storage.session.set({ tabs });
const tabsOf = (id) => Object.keys(tabs).filter((tab) => tabs[tab] === id).map(Number);

async function save() {
  clearTimeout(saving);
  saving = 0;
  const changed = Object.fromEntries([...unsaved].map((id) => [id, recordings[id]]));
  unsaved.clear();
  await chrome.storage.local.set(changed);
  for (const tab of Object.keys(tabs)) badge(Number(tab));
}

function saveSoon(id) {
  unsaved.add(id);
  saving ||= setTimeout(save, 500);
}

function badge(tab) {
  const recording = recordings[tabs[tab]];
  const text = recording ? String(Object.keys(recording.domains).length) : "";
  // The tab may have been closed since.
  chrome.action.setBadgeText({ tabId: tab, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId: tab, color: "#b3261e" }).catch(() => {});
}

const host = (url) => (url && url !== "null" ? new URL(url).hostname : "");

/** The recordings that a request belongs to. One without a tab comes from a site's
 * background program (a service worker): it belongs to those with a page of that site. */
function belongsTo({ tabId, initiator }) {
  if (tabId >= 0) return tabs[tabId] ? [tabs[tabId]] : [];
  const by = host(initiator);
  return [...new Set(Object.values(tabs))].filter((id) =>
    recordings[id].domains[by]?.kinds.some((kind) => kind === "page" || kind === "frame"));
}

chrome.webRequest.onBeforeRequest.addListener(async (request) => {
  await ready;
  const domain = host(request.url);
  if (!domain || !/^(http|ws)/.test(request.url)) return;
  for (const id of belongsTo(request)) {
    const now = new Date(request.timeStamp).toISOString();
    const row = (recordings[id].domains[domain] ??= { by: [], kinds: [], times: 0, background: 0, errors: {}, first: now });
    const add = (list, item) => item && !list.includes(item) && list.push(item);
    add(row.by, host(request.initiator));
    add(row.kinds, KINDS[request.type] ?? request.type);
    row.times += 1;
    if (request.tabId < 0) row.background += 1;
    row.last = now;
    saveSoon(id);
  }
}, EVERYWHERE);

chrome.webRequest.onErrorOccurred.addListener(async (request) => {
  await ready;
  if (request.error === "net::ERR_ABORTED") return; // the page itself no longer wanted it
  for (const id of belongsTo(request)) {
    const row = recordings[id].domains[host(request.url)];
    if (!row) continue;
    row.errors[request.error] = (row.errors[request.error] ?? 0) + 1;
    saveSoon(id);
  }
}, EVERYWHERE);

// A tab that a recorded page opens belongs to the recording too.
chrome.webNavigation.onCreatedNavigationTarget.addListener(async ({ sourceTabId, tabId }) => {
  await ready;
  if (!tabs[sourceTabId]) return;
  tabs[tabId] = tabs[sourceTabId];
  badge(tabId);
  await keepTabs();
});

chrome.webNavigation.onCommitted.addListener(async ({ tabId, frameId }) => {
  await ready;
  if (frameId === 0 && tabs[tabId]) badge(tabId); // Chrome clears it for each new page
});

chrome.tabs.onRemoved.addListener(async (tab) => {
  await ready;
  if (!tabs[tab]) return;
  delete tabs[tab];
  await keepTabs();
});

const actions = {
  view: () => ({ recordings: Object.values(recordings).map((r) => ({ ...r, tabs: tabsOf(r.id) })) }),

  /** Add a tab to the recording `id`, or to a new one called `name`. */
  async record({ tab, id, name }) {
    if (!id) {
      if (!name) return { error: "Give the recording a name." };
      const same = Object.values(recordings).find((r) => r.name.toLowerCase() === name.toLowerCase());
      if (same) return { error: `There is already a recording called ${same.name}. Continue that one below, or choose another name.` };
      id = crypto.randomUUID();
      recordings[id] = { id, name, domains: {} };
      unsaved.add(id);
    }
    tabs[tab] = id;
    await Promise.all([save(), keepTabs()]);
    await chrome.tabs.reload(tab, { bypassCache: true }); // what is in the cache is not asked for
  },

  async pause({ id }) {
    const were = tabsOf(id);
    for (const tab of were) delete tabs[tab];
    were.forEach(badge);
    await Promise.all([save(), keepTabs()]);
  },

  async remove({ id }) {
    await actions.pause({ id });
    delete recordings[id];
    await chrome.storage.local.remove(id);
  },
};

chrome.runtime.onMessage.addListener((message, _sender, answer) => {
  ready.then(() => actions[message.do](message)).then((result) => answer(result ?? {}), (error) => answer({ error: String(error) }));
  return true; // the answer comes later
});
