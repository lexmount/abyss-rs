# Chromium routing through a shared broker

The unpacked Chromium extension in [integrations/chromium](../integrations/chromium/README.md)
attaches to the explicit HTTP listener of an already running broker. Its native
companion reads the configured startup handoff, obtains the bound listener from
the public proxy status API and reads the same persisted runtime policy as the
broker. This prototype requires a user-readable policy, startup information and
a loopback REST endpoint. Native ingress, CA trust, upstream routing, capture,
broker startup and shutdown remain under the operator's control.

The companion accepts one read-only routing query from the registered extension.
The response contains the explicit listener and a bounded projection of
destination host patterns. No token, upstream configuration or traffic leaves
the companion. Browser-applicable enabled rules with any action contribute
candidate hosts. Rules with source selectors do not match an unattributed
explicit flow. The worker installs a mandatory PAC in the regular profile:
matching hosts use the explicit proxy, others go directly. A wildcard matches
one label. Restrictive defaults cannot be represented and produce an error.
Chromium retains its own bypass rules, including loopback.

Chromium reports actual ownership of the proxy preference. A single local
boolean records the user's connection choice, so profile startup can reapply the
PAC if Chromium discarded it. Startup also restores the periodic refresh alarm.
Refresh checks proxy ownership before applying policy or listener changes. Failed refresh preserves the last applied route and surfaces an error.
Disconnect clears the extension's preference even when the companion is
unavailable. Clearing lets Chromium resolve the underlying preference, including
changes made while connected. Proxy selection affects new connections.

## Extension surfaces

The popup groups profile status, one shared broker row and links to the manager
and documentation. The popup and options header use the official
[product mark](https://abyss.lexmount.com/abyss-icon.svg). The extension icons
use the same layered artwork in Chromium-supported raster sizes. Chromium opens the manager as a full options tab. Its Proxies
view saves a display name in this profile's local extension storage. Its Routing
policy view shows the host patterns supplied by the same native snapshot used
to generate the PAC. Discovery for a disconnected profile reads the snapshot
without installing a proxy setting. The companion continues to own listener and
policy discovery; editing a label never changes the native configuration.

## Verification

Validation combines policy and PAC tests with the browser black-box scenario
in the integration README. A fresh profile loads the unpacked extension and its
native host. A local origin reachable through the shared broker distinguishes
explicit routing from the underlying setting. A second client sends framed
requests to the same process's transparent ingress before and after disconnect.
