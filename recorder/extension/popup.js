// The page behind the extension's button. background.js records; this shows it.

const $ = (id) => document.getElementById(id);
let tab; // the one that this page was opened on

function make(kind, text = "", className = "") {
  const element = document.createElement(kind);
  element.textContent = text;
  element.className = className;
  return element;
}

function fail(text) {
  $("error").textContent = text;
  $("error").hidden = !text;
}

const send = (message) => chrome.runtime.sendMessage(message).catch((error) => ({ error: String(error) }));

/** Do what a button is for. Returns whether it worked; if not, the page says why. */
async function act(message, button) {
  fail("");
  button.disabled = true;
  const { error } = await send(message);
  button.disabled = false;
  if (error) fail(error);
  await show();
  return !error;
}

const count = (number, word) => `${number} ${word}${number === 1 ? "" : "s"}`;
const failed = (row) => Object.values(row.errors).reduce((a, b) => a + b, 0);

/** The recording stays, to go on with another day. */
async function saveFile(id) {
  const { recordings } = await send({ do: "view" });
  const { name, domains } = recordings.find((r) => r.id === id);
  const list = Object.entries(domains).map(([domain, row]) => ({ domain, ...row }));
  const file = new Blob([JSON.stringify({ "site-recording": 1, name, domains: list }, null, 1) + "\n"], { type: "application/json" });
  const link = make("a");
  link.href = URL.createObjectURL(file);
  link.download = `${name.toLowerCase().replace(/[^\p{L}\p{N}.]+/gu, "-").replace(/^[-.]+|[-.]+$/g, "") || "recording"}.json`;
  link.click();
}

function items(domains) {
  return Object.entries(domains).sort(([, a], [, b]) => b.first.localeCompare(a.first)).map(([domain, row]) => {
    const item = make("li");
    const say = (text, className = "soft") => item.append(make("div", text, className));
    item.append(make("b", domain));
    say(`${row.kinds.join(", ")} · ${count(row.times, "time")}`);
    if (row.by.length) say(`asked for by ${row.by.join(", ")}`);
    if (row.background) say(`${row.background} without a tab, matched by site`);
    if (failed(row)) say(`${failed(row)} failed: ${Object.keys(row.errors).join(", ")}`, "soft bad");
    return item;
  });
}

const web = ({ url }) => /^https?:/.test(url ?? "");

function stateOf({ tabs, domains }) {
  if (tabs.length) return `Recording ${tabs.includes(tab.id) ? "this tab" : "another tab"}${tabs.length > 1 ? ` and ${tabs.length - 1} more` : ""}`;
  const last = Object.values(domains).map((row) => row.last).sort().at(-1);
  return last ? `Paused. Last used ${new Date(last).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}` : "Paused";
}

function card(recording) {
  const { id, name, tabs } = recording;
  const box = make("section", "", `recording${tabs.length ? " on" : ""}`);
  box.id = id;
  const buttons = make("div", "", "buttons");
  const button = (text, action, className) => {
    const element = make("button", text, className);
    element.addEventListener("click", () => action(element));
    buttons.append(element);
  };
  if (!tabs.includes(tab.id) && web(tab)) {
    button(tabs.length ? "Record this tab too" : "Continue in this tab", (b) => act({ do: "record", id, tab: tab.id }, b));
  }
  if (tabs.length) {
    button("Pause", (b) => act({ do: "pause", id }, b));
    button("Done, save file", async (b) => { if (await act({ do: "pause", id }, b)) await saveFile(id); }, "main");
  } else {
    button("Save file", () => saveFile(id));
    button("Delete", (b) => {
      if (b.textContent === "Delete") b.textContent = "Delete for good?";
      else act({ do: "remove", id }, b);
    }, "bad");
  }
  box.append(make("h2", name), make("p", "", "state soft"), buttons, make("details"));
  const details = box.querySelector("details");
  details.open = tabs.includes(tab.id);
  details.append(make("summary"), make("ul"));
  return box;
}

let shape = "";

/** Show what there is. The buttons are made anew only when they change, so that a
 * recording that grows does not take one away from under the finger. */
async function show() {
  const { recordings, error } = await send({ do: "view" });
  if (error) return fail(error);
  const rank = (r) => (r.tabs.includes(tab.id) ? 0 : r.tabs.length ? 1 : 2);
  recordings.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  const now = JSON.stringify(recordings.map((r) => [r.id, r.tabs]));
  if (now !== shape) {
    shape = now;
    const recorded = recordings.some((r) => r.tabs.includes(tab.id));
    $("new").hidden = recorded || !web(tab);
    $("elsewhere").hidden = recorded || web(tab);
    $("recordings").replaceChildren(...recordings.map(card));
  }
  for (const recording of recordings) {
    const box = $(recording.id);
    box.querySelector(".state").textContent = stateOf(recording);
    box.querySelector("summary").textContent = count(Object.keys(recording.domains).length, "domain");
    const list = box.querySelector("ul");
    const { scrollTop } = list;
    list.replaceChildren(...items(recording.domains));
    list.scrollTop = scrollTop;
  }
}

$("new").addEventListener("submit", (event) => {
  event.preventDefault();
  act({ do: "record", name: $("name").value.trim(), tab: tab.id }, event.submitter);
});

(async () => {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (web(tab)) $("name").value = new URL(tab.url).hostname.replace(/^www\./, "");
  await show();
  chrome.storage.onChanged.addListener(show);
})();
