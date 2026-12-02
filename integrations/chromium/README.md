# Abyss Proxy for Chromium

Connect a regular Chromium profile to the explicit listener of an existing
multi-ingress Abyss broker. The extension routes hosts selected by the
broker's persisted domain policy. Other hosts use DIRECT while connected,
including when your ordinary configuration uses a proxy. Disconnecting
releases the override and restores Chromium's current underlying setting.
Use a separate profile if you need other browsing to retain its usual proxy.

## Load the prototype on macOS

1. Start a multi-ingress broker with a loopback REST endpoint, a startup
   handoff file (the broker's `--startup-info-file` option), and both the
   transparent and explicit listeners enabled. See the [broker configuration
   example](../../docs/broker-multi-ingress.md). Prefer a dedicated fixed
   loopback explicit port for ongoing use.
2. From this directory, register the companion for **the browser you will use**.
   Run with Python 3.11 or later. Substitute the actual browser user-data
   directory (the parent of the profile path shown in `chrome://version`),
   the broker's startup JSON file and its active runtime-policy TOML file.

   ```sh
   python3 register.py \
     --user-data-dir "/path/to/chromium-user-data" \
     --startup-info "/path/to/startup.json" \
     --runtime-policy "/path/to/runtime-policy.toml"
   ```

   Keep this source directory and the Python interpreter available. Both
   broker files must be readable by your account. The companion uses
   the public status endpoint, checks the PID in the handoff, and selects
   `explicit_http` even when a transparent listener comes first.
3. In `chrome://extensions`, enable Developer mode, click **Load unpacked**
   and select the `extension` directory. Open **Abyss Proxy** and click
   **Connect**. The popup shows the broker name, explicit listener and connection status.
   Click **Disconnect** to restore the prior proxy.
4. Choose **Manage proxies** in the popup to open the settings tab. Edit the
   proxy name and choose **Save changes**. Open **Routing policy** to see the
   live host patterns and any excluded process-specific rules. **Refresh broker**
   reads the current endpoint and policy. The **Documentation** tab includes setup instructions.

The extension has no page access. The PAC matches exact domains and one-label
wildcards. Rules requiring process identity do not apply to explicit ingress.
The broker enforces its own TLS decisions and existing CA trust requirements.
Update policy using the broker's supported configuration path so the file
matches the effective policy. The extension refreshes on browser startup, popup open and on a
one-minute alarm. It remembers your connect/disconnect choice across restarts. If discovery fails, the previous PAC stays in place until
you disconnect. A stale or restarted listener can therefore require refresh.
Traffic content, bearer tokens and upstream credentials are never sent to the
extension. This prototype verifies browser routing; it does not parse AI websites.

To uninstall, remove the extension and delete the `org.abyss.shared_proxy.json`
and `org.abyss.shared_proxy.sh` files in the chosen user-data directory's
`NativeMessagingHosts` subdirectory.

## Exercise both listeners

From the repository root, using Python 3.11+ and Node 20+:

```sh
PYTHONPATH=integrations/chromium python3 -m unittest discover -s integrations/chromium/tests -v
node --test integrations/chromium/tests/pac.test.mjs
cargo build --locked --package abyss-broker
python3 -m venv .venv-chromium
.venv-chromium/bin/pip install playwright==1.58.0
.venv-chromium/bin/playwright install chromium
.venv-chromium/bin/python integrations/chromium/tests/browser_blackbox.py
```

The macOS black-box test uses an isolated browser profile, a real broker with
both listeners, a local HTTP origin, and a framed client for the macOS Network
Extension ingress. The previous profile proxy returns `previous`; the origin
behind the broker returns `secure`. Add `--interactive` to try the toggle
yourself, or `--chromium "/path/to/executable"` to use an existing Chromium
or Chrome for Testing installation. Close the trial browser to stop the test
broker and remove the temporary profile.
