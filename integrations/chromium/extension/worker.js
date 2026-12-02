import { routingScript } from "./pac.mjs";

const settings = chrome.proxy.settings;
const scope = "regular_only";
const alarm = "refresh-routing";
let queue = Promise.resolve();

async function route(action) {
  if (action === "disconnect") {
    await chrome.storage.local.remove("routingRequested");
    await settings.clear({ scope });
  }
  const current = await settings.get({ incognito: false });
  const enabled = current.levelOfControl === "controlled_by_this_extension";
  const blocked =
    !enabled && current.levelOfControl !== "controllable_by_this_extension";
  const { routingRequested = false } =
    await chrome.storage.local.get("routingRequested");
  if (
    action === "disconnect" ||
    (action === "refresh" && !enabled && !routingRequested) ||
    blocked
  ) {
    return { enabled, blocked, routingRequested };
  }

  try {
    const snapshot = await chrome.runtime.sendNativeMessage(
      "org.abyss.shared_proxy",
      { op: "routing" },
    );
    if (snapshot.error) throw new Error(snapshot.error);
    // An open extension page can discover the endpoint before Connect.
    // Background refreshes still leave disconnected profiles idle.
    if (action === "inspect" && !enabled && !routingRequested) {
      return { enabled, ...snapshot };
    }
    const data = routingScript(snapshot);
    if (!enabled || current.value.pacScript?.data !== data) {
      await settings.set({
        scope,
        value: { mode: "pac_script", pacScript: { data, mandatory: true } },
      });
    }
    const effective = await settings.get({ incognito: false });
    if (
      effective.levelOfControl !== "controlled_by_this_extension" ||
      effective.value.pacScript?.data !== data
    ) {
      throw new Error("Chromium could not apply the broker route.");
    }
    if (!routingRequested)
      await chrome.storage.local.set({ routingRequested: true });
    return {
      enabled: true,
      ...snapshot,
    };
  } catch (error) {
    if (action === "inspect" && !enabled && !routingRequested) {
      return { enabled, unavailable: error.message };
    }
    return {
      enabled:
        (await settings.get({ incognito: false })).levelOfControl ===
        "controlled_by_this_extension",
      routingRequested,
      error: error.message,
    };
  }
}

// The popup and the alarm can wake the worker together. Finish each setting
// transition before reading the next one so refresh cannot undo disconnect.
function run(action) {
  const result = queue.then(() => route(action));
  queue = result.catch(() => {});
  return result;
}

chrome.runtime.onMessage.addListener((action, sender, respond) => {
  if (
    !["popup.html", "options.html"].some(
      (file) => sender.url?.split("#")[0] === chrome.runtime.getURL(file),
    ) ||
    !["inspect", "connect", "disconnect"].includes(action)
  )
    return;
  run(action).then(respond, (error) => respond({ error: error.message }));
  return true;
});
chrome.alarms.onAlarm.addListener(({ name }) => {
  if (name === alarm) void run("refresh");
});
// Chromium can keep the profile's proxy setting but discard its alarms on
// restart. Reconcile the route immediately, even without an open popup.
async function restore() {
  if (!(await chrome.alarms.get(alarm))) {
    await chrome.alarms.create(alarm, { periodInMinutes: 1 });
  }
  await run("refresh");
}

chrome.runtime.onInstalled.addListener(restore);
chrome.runtime.onStartup.addListener(restore);
