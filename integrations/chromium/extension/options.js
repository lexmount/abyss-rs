import { defaultName, diagnostic, statusText } from "./view.mjs";

const input = document.querySelector("#name");
const save = document.querySelector("#save");
const notice = document.querySelector("#notice");
const saved = document.querySelector("#saved");
let { proxyName = defaultName } = await chrome.storage.local.get("proxyName");
input.value = proxyName;

function showPage() {
  const page = ["policy", "documentation"].includes(location.hash.slice(1))
    ? location.hash.slice(1)
    : "proxies";
  for (const section of document.querySelectorAll("main section"))
    section.hidden = section.id !== page;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === "#" + page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  notice.hidden = page === "documentation" || !notice.textContent;
}
window.addEventListener("hashchange", showPage);
showPage();

function renderDomains(state) {
  const body = document.querySelector("#domains");
  body.replaceChildren();
  for (const pattern of state.domains ?? []) {
    const row = body.insertRow();
    row.insertCell().textContent = pattern;
    row.insertCell().textContent = pattern.startsWith("*.")
      ? "One subdomain label"
      : "Exact host";
  }
  const empty = document.querySelector("#empty");
  empty.hidden = Boolean(state.domains?.length);
  empty.textContent = state.domains
    ? "No host patterns in the broker policy."
    : "Policy unavailable.";
  const skipped = document.querySelector("#skipped");
  skipped.hidden = !state.skipped;
  skipped.textContent = `${state.skipped ?? 0} process-specific rules apply only to attributed traffic.`;
}

let reading = false;
async function refresh() {
  if (reading) return;
  reading = true;
  const buttons = document.querySelectorAll(".refresh");
  for (const button of buttons) button.disabled = true;
  try {
    const state = await chrome.runtime.sendMessage("inspect");
    document.body.dataset.tone =
      state.error || state.blocked ? "warning" : state.enabled ? "on" : "off";
    document.querySelector("#status").textContent = statusText(state);
    document.querySelector("#listener").textContent =
      state.listener ?? "Unavailable";
    const count = state.domains?.length;
    document.querySelector("#policy-link").textContent =
      count === undefined
        ? "View domains"
        : `${count} host pattern${count === 1 ? "" : "s"}`;
    renderDomains(state);
    notice.textContent = diagnostic(state);
  } catch (error) {
    notice.textContent = error.message;
  } finally {
    reading = false;
    showPage();
    for (const button of buttons) button.disabled = false;
  }
}
for (const button of document.querySelectorAll(".refresh"))
  button.onclick = refresh;
window.addEventListener("focus", refresh);
input.oninput = () => {
  input.setCustomValidity("");
  save.disabled = !input.value.trim() || input.value.trim() === proxyName;
  saved.textContent = "";
};
document.querySelector("#profile").onsubmit = async (event) => {
  event.preventDefault();
  const name = input.value.trim();
  if (!name) return;
  try {
    await chrome.storage.local.set({ proxyName: name });
    proxyName = name;
    input.value = name;
    save.disabled = true;
    saved.textContent = "Changes saved";
  } catch (error) {
    saved.textContent = error.message;
  }
};
await refresh();
