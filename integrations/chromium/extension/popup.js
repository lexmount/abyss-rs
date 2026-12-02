import { defaultName, diagnostic, statusText } from "./view.mjs";

const toggle = document.querySelector("#toggle");
const listener = document.querySelector("#listener");
const notice = document.querySelector("#notice");
let nextAction = "connect";

async function update(action) {
  toggle.disabled = true;
  try {
    const state = await chrome.runtime.sendMessage(action);
    document.querySelector("#status").textContent = statusText(state);
    document.body.dataset.tone =
      state.error || state.blocked ? "warning" : state.enabled ? "on" : "off";
    if (state.listener) listener.textContent = state.listener;
    else if (action !== "disconnect")
      listener.textContent = "Endpoint unavailable";
    notice.textContent = diagnostic(state);
    notice.hidden = !notice.textContent;
    const release = state.enabled || state.routingRequested || state.blocked;
    nextAction = release ? "disconnect" : "connect";
    toggle.textContent = state.blocked
      ? "Release setting"
      : release
        ? "Disconnect"
        : "Connect";
    toggle.classList.toggle("primary", !release);
  } catch (error) {
    notice.hidden = false;
    notice.textContent = error.message;
    toggle.textContent = "Retry";
    nextAction = "inspect";
  } finally {
    toggle.disabled = false;
  }
}

document.querySelector("#close").onclick = () => window.close();
document.querySelector("#manage").onclick = () =>
  chrome.runtime.openOptionsPage();
toggle.onclick = () => update(nextAction);
const { proxyName = defaultName } = await chrome.storage.local.get("proxyName");
document.querySelector("#name").textContent = proxyName;
await update("inspect");
