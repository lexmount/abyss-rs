import { routingScript } from "./pac.mjs";

const settings = chrome.proxy.settings;
const scope = "regular_only";
const alarm = "refresh-routing";
let queue = Promise.resolve();

async function route(action) {
  let current = await settings.get({ incognito: false });
  if (action === "disconnect") {
    await settings.clear({ scope });
    current = await settings.get({ incognito: false });
  }
  const enabled = current.levelOfControl === "controlled_by_this_extension";
  const blocked =
    !enabled && current.levelOfControl !== "controllable_by_this_extension";
  if (action === "disconnect" || (action === "refresh" && !enabled)) {
    return { enabled: false, blocked };
  }
  if (blocked) return { enabled, blocked };

  try {
    const snapshot = await chrome.runtime.sendNativeMessage(
      "org.abyss.shared_proxy",
      { op: "routing" },
    );
    if (snapshot.error) throw new Error(snapshot.error);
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
    return {
      enabled: true,
      listener: snapshot.listener,
      count: snapshot.domains.length,
      skipped: snapshot.skipped,
    };
  } catch (error) {
    return { enabled, error: error.message };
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
    sender.url !== chrome.runtime.getURL("popup.html") ||
    !["refresh", "connect", "disconnect"].includes(action)
  )
    return;
  run(action).then(respond, (error) => respond({ error: error.message }));
  return true;
});
chrome.alarms.onAlarm.addListener(({ name }) => {
  if (name === alarm) void run("refresh");
});
chrome.alarms.create(alarm, { periodInMinutes: 1 });
