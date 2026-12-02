const toggle = document.querySelector("#toggle");
const status = document.querySelector("#status");
const detail = document.querySelector("#detail");
let enabled;

async function update(action) {
  toggle.disabled = true;
  try {
    const state = await chrome.runtime.sendMessage(action);
    enabled = state.enabled;
    status.textContent = state.blocked
      ? "Proxy controlled elsewhere"
      : state.error
        ? "Route needs attention"
        : enabled
          ? "Routing enabled"
          : "Routing disabled";
    detail.textContent =
      (state.error && enabled
        ? state.error + " Your last route is still active."
        : state.error) ||
      (state.blocked
        ? "Managed by Chromium policy or another extension."
        : enabled
          ? `${state.count} host pattern${state.count === 1 ? "" : "s"} via ${state.listener}.${state.skipped ? ` ${state.skipped} source-specific rule${state.skipped === 1 ? "" : "s"} excluded.` : ""}`
          : "Selected domains use your broker. Other sites connect directly while enabled.");
    const canDisconnect = enabled || state.routingRequested;
    toggle.textContent = canDisconnect
      ? "Disconnect"
      : state.blocked
        ? "Release proxy setting"
        : "Connect";
    toggle.onclick = () =>
      update(canDisconnect || state.blocked ? "disconnect" : "connect");
    toggle.disabled = false;
  } catch (error) {
    detail.textContent = error.message;
    toggle.textContent = "Retry";
    toggle.onclick = () => update("refresh");
    toggle.disabled = false;
  }
}

void update("refresh");
