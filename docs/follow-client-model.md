# Following the client's model

## Problem

A model route bound a harness to a provider, a credential and one fixed model. Every routed request had its `model` field replaced. A user who routed Claude Code through a provider and then picked another model with `/model` still sent the route's model upstream. A request shaped for Opus 5.5 that reached a relay as Sonnet 4.6 was rejected with `422 The execution adapter rejected the Messages request before sending it upstream.` Switching models required editing the route or restarting the agent with a different `ANTHROPIC_MODEL`.

## Behavior

A selection now has three distinguishable states:

| State | Stored selection | Request handling |
| --- | --- | --- |
| Off | no entry for the harness | Destination, credential and model are untouched |
| Follow client | `{provider, credential}` | Destination and credential are replaced; the request keeps its own model |
| Fixed model | `{provider, credential, model}` | Destination, credential and model are replaced |

Saved routes from earlier releases always contain a model and therefore stay fixed. A model can still be pinned at any time to override the client.

## Design

`abyss-model-route` owns the contract. `Selection.model` is an `Option<String>` that is omitted from serialized state when absent, so the REST state, the durable per-user profile and the native dashboards see the same shape. An explicit `null` is accepted as the follow-client state. An explicit blank string is still rejected with `Enter a model name.` so that a typing error does not silently change the route's meaning.

`Catalog::resolve` returns `SelectedRoute.model` as `Option<&str>`. `Routes::decision` builds the same host, path, credential and proxy actions as before and appends `SetModel` only when the route pins a model. The existing gate that only routes POST calls whose body exposes a writable model is unchanged; it identifies model calls, not whether the model will be edited. An established Responses WebSocket already received its destination on the upgrade, so frames of a follow-client route need no edit and are allowed unchanged.

The CLI keeps one command for both states: `abyss model-route select <harness> <provider> <credential> [model]`. Without the positional model it sends `"model": null`, which the worker stores as a selection without a model. The terminal UI lists `Follow client` as the first row of the model step and shows the saved state as `provider / credential / Follow client` on the route list. Manual model entry still pins the typed model.

No broker, plugin protocol or provider credential handling changes. The broker still verifies that the credential is writable before routing.

## Compatibility and dependencies

- Durable profiles written by earlier workers deserialize unchanged as fixed routes.
- A worker from this change writes follow-client selections without a `model` key. An older worker cannot parse such a profile and does not start. Before downgrading, pin a model or disable the route, or clear the catalog.
- The desktop application consumes `abyss-model-route` as a pinned release artifact. Its dashboard change ([lexmount/AbyssApp#124](https://github.com/lexmount/AbyssApp/pull/124)) needs an endpoint release containing this change before its pin can advance. Merge and release this repository first.

## Validation

- Unit tests in `routing.rs` cover follow-client HTTP routing, pinning a model again, `null` and blank models, WebSocket frames and round-tripping the durable state. TUI tests cover the follow-client row and the three state labels.
- `scripts/blackbox_model_route_cli.py` selects a follow-client route and then a fixed route through the real CLI, broker and worker. `scripts/blackbox_tui.py` selects both states in a pseudoterminal.
- Live verification routes a real Claude Code session through the task broker and worker with the same proxy and CA environment that `abyss run -- claude` sets, switches between `claude-sonnet-4-6` and `claude-opus-5-5` with `/model` and confirms the model each upstream request carried. The task report records the results.
