# Abyss terminal dashboard

Run `abyss tui` in an interactive terminal on Linux or macOS. Home lists the Agent identities the local broker has observed in the last minute. Traffic shows upload and download rates, totals and open connections. Routes selects a provider, credential and model for each assigned harness. Settings changes the broker's capture policy. The four pages use English and one fixed palette.

## Runtime boundaries

The dashboard attaches to the CLI-managed explicit broker through its existing startup identity and authenticated loopback API. Opening Home does not start services or change the trust store. A stopped broker is shown in the terminal and discovery continues while the dashboard is open.

Explicit HTTP proxy flows can lack source process metadata. The broker already identifies harnesses when producing Agent events. The event sink records the names of up to 64 recently observed harnesses in a process-local, most-recent-first list. It records the name before enqueueing the event for best-effort delivery, so a full delivery queue cannot hide an observed harness. A monotonic clock expires entries after 60 seconds. The authenticated traffic snapshot supplies the names alongside its existing flow and byte metadata. A broker restart clears the window and an older broker can still supply the traffic view. No event content is copied to the dashboard.

Terminal input and drawing run on the foreground thread. A background sampler reads the live broker. A separate command worker handles settings and model discovery, which can involve provider I/O. Imported catalog credentials stay inside the existing worker and import boundary. Browsing an empty catalog leaves the routing worker stopped. The UI uses the same commands as the noninteractive CLI for catalog import, selection and disable. A broker change invalidates in-flight replies and reloads the visible control page. Settings displays mixed context retention across the default policy and harness overrides as `Mixed`. Toggling it disables context retention across those scopes. Settings submits one field change through authenticated `PATCH /v1/hooks/config`. The broker applies it to the current policy under the same transaction lock as a full replacement and returns the committed policy. If another operator has removed a custom harness, the broker rejects a stale toggle before persisting it. Changing capture settings from the dashboard requires a broker that supports this method.

Route controls become available when the explicit ingress is running. A broker with stopped ingress remains visible through its authenticated traffic snapshot. A catalog path stays in the editor until the worker confirms the import or the user cancels it. Manual model entry belongs to the selected route and closes if its broker changes. Returning to a fresh sample loads a control page opened while data was stale.

Quitting or receiving a termination signal restores the terminal. Shutdown waits for any submitted write to finish. Users can switch to Home or Traffic during a lookup. Leaving the dashboard abandons outstanding reads and interrupts a write still waiting for another process to release the route startup lock.

## Verification

Unit tests check expiration, bounded recency, credential filtering and model choice. Run the CLI in a pseudoterminal against an isolated broker and model-route worker to exercise discovery, changing pages, capture settings, model selection, terminal resizing and exit. Run the repository Rust, SDK and broker checks plus real Codex and DSH traffic through the local runtime. Use the [Rust workflow](../.github/workflows/rust.yml) and [terminal black-box test](../scripts/blackbox_tui.py) to reproduce validation. The PR records the tested revision and live results.
