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
    const release = state.enabled || state.routingRequested;
    nextAction = release ? "disconnect" : "connect";
    toggle.textContent = release
      ? state.blocked
        ? "Release setting"
        : "Disconnect"
      : "Connect";
    toggle.disabled = Boolean(state.blocked && !release);
    toggle.title =
      nextAction === "connect" && !toggle.disabled
        ? "While connected, broker-selected domains use this proxy and other sites connect directly."
        : "";
    toggle.classList.toggle("primary", !release);
  } catch (error) {
    notice.hidden = false;
    notice.textContent = error.message;
    toggle.textContent = "Retry";
    nextAction = "inspect";
    toggle.disabled = false;
  }
}

document.querySelector("#close").onclick = () => window.close();
toggle.onclick = () => update(nextAction);
const { proxyName = defaultName } = await chrome.storage.local.get("proxyName");
document.querySelector("#name").textContent = proxyName;
await update("inspect");
