export const defaultName = "Local Abyss broker";

export function statusText(state) {
  if (state.blocked) return "Proxy controlled elsewhere";
  if (state.error) return "Route needs attention";
  return state.enabled ? "Proxy connected" : "No proxy connected";
}

export function diagnostic(state) {
  if (state.error && state.enabled)
    return state.error + " Your last route is still active.";
  return (
    state.error ||
    state.unavailable ||
    (state.blocked ? "Managed by Chromium policy or another extension." : "")
  );
}
