"""Exercise the unpacked Chromium extension with both listeners of one real broker."""

import argparse
import contextlib
import json
import socketserver
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

INTEGRATION = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INTEGRATION.parents[1] / "scripts"))
sys.path.insert(0, str(INTEGRATION))
from blackbox_abyss_broker_transparent_upstream import request  # noqa: E402
from blackbox_abyss_broker_upstream import (  # noqa: E402
    Broker,
    LocalServer,
    NextHop,
    Origin,
    read_head,
)
from register import ORIGIN, register  # noqa: E402


class PreviousProxy(socketserver.BaseRequestHandler):
    def handle(self):
        head = read_head(self.request)
        self.server.requests.append(head.split(b"\r\n", 1)[0])
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nprevious"
        )


def exercise(root, chrome, screenshot, interactive):
    with contextlib.ExitStack() as stack:

        def server(handler):
            item = LocalServer(handler)
            stack.callback(item.close)
            return item

        previous, proxy = server(PreviousProxy), server(NextHop)
        proxy.origin, proxy.tls_origin = server(Origin), server(Origin)
        broker = Broker(root, proxy, transparent=True)
        stack.callback(lambda: broker.close() if not broker.log.closed else None)
        with (root / "broker-config.toml").open("a") as config:
            config.write(
                '\n[[proxy]]\nmode = "explicit"\nlisten_addr = "127.0.0.1:0"\n'
            )
        policy = broker.home / "runtime-policy.toml"
        with policy.open("a") as output:
            output.write(
                '\n[[mitm.tls_decryption.rules]]\nid = "browser-fixture"\naction = "passthrough"\ndestination_hosts = ["plain.invalid"]\n'
            )
        broker.restart()
        pid = broker.process.pid
        status = broker.request("GET", "/v1/proxy/status")
        assert status["process_id"] == pid
        native, explicit = status["ingresses"]
        assert (
            native["source"] == "macos_network_extension"
            and explicit["source"] == "explicit_http"
        )
        assert request(broker).endswith(b"secure")
        print(
            f"Shared broker PID {pid}, transparent flow passed, explicit {explicit['listen_addr']}",
            flush=True,
        )

        profile = root / "chromium"
        register(profile, root / "startup.json", policy)
        preferences = profile / "Default" / "Preferences"
        preferences.parent.mkdir()
        preferences.write_text(
            json.dumps(
                {
                    "proxy": {
                        "mode": "fixed_servers",
                        "server": f"127.0.0.1:{previous.server_address[1]}",
                    }
                }
            )
        )
        extension = INTEGRATION / "extension"
        playwright = stack.enter_context(sync_playwright())

        def launch():
            context = playwright.chromium.launch_persistent_context(
                str(profile),
                executable_path=chrome,
                channel="chromium",
                headless=not interactive,
                ignore_default_args=["--disable-extensions"],
                args=[
                    f"--load-extension={extension}",
                    f"--disable-extensions-except={extension}",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--host-resolver-rules=MAP *.invalid ~NOTFOUND",
                ],
            )
            stack.callback(context.close)
            return context

        context = launch()
        popup = context.new_page()
        popup.goto(ORIGIN + "popup.html")
        page = context.new_page()

        def visit(path, expected):
            page.goto("http://plain.invalid/" + path)
            expect(page.locator("body")).to_have_text(expected)

        visit("before", "previous")
        expect(popup.locator("#status")).to_have_text("No proxy connected")
        expect(popup.locator("#listener")).to_have_text(explicit["listen_addr"])
        with context.expect_page() as manager_page:
            popup.get_by_role("link", name="Manage proxies").click()
        manager = manager_page.value
        manager.wait_for_url(ORIGIN + "options.html#proxies")
        expect(manager.locator("#listener")).to_have_text(explicit["listen_addr"])
        expect(manager.locator("#status")).to_have_text("No proxy connected")
        manager.get_by_label("Proxy name").fill("My Abyss broker")
        manager.get_by_role("button", name="Save changes").click()
        expect(manager.locator("#saved")).to_have_text("Changes saved")
        manager.reload()
        expect(manager.get_by_label("Proxy name")).to_have_value("My Abyss broker")
        expect(manager.locator("#policy-link")).to_have_text("1 host pattern")
        if screenshot:
            folder = Path(screenshot).parent
            manager.screenshot(path=folder / "options.png")
        manager.locator("#policy-link").click()
        expect(manager.get_by_role("cell", name="plain.invalid")).to_be_visible()
        if screenshot:
            manager.screenshot(path=folder / "policy.png")
        manager.get_by_role("link", name="Documentation").click()
        expect(
            manager.get_by_role("heading", name="Register the broker")
        ).to_be_visible()
        with context.expect_page() as reopened_page:
            popup.get_by_role("link", name="Manage proxies").click()
        manager = reopened_page.value
        expect(manager.get_by_role("heading", name="Manage proxies")).to_be_visible()
        popup.reload()
        expect(popup.locator("#name")).to_have_text("My Abyss broker")
        expect(popup.locator("#status")).to_have_text("No proxy connected")
        expect(popup.locator("#listener")).to_have_text(explicit["listen_addr"])
        if screenshot:
            popup.locator("main").screenshot(path=folder / "popup-disconnected.png")
        visit("after-manage", "previous")
        popup.get_by_role("button", name="Connect", exact=True).click()
        expect(popup.locator("#status")).to_have_text("Proxy connected")
        expect(popup.locator("#listener")).to_have_text(explicit["listen_addr"])
        if screenshot:
            popup.locator("main").screenshot(path=screenshot)
        visit("enabled", "secure")
        assert any(item.startswith(b"GET /enabled ") for item in proxy.origin.requests)
        assert request(broker).endswith(b"secure")
        print(
            "Connected: popup discovery, browser origin payload and simultaneous transparent flow passed.",
            flush=True,
        )
        # Policy changes made through the live broker must reach the active PAC.
        original = broker.request("GET", "/v1/mitm/config")
        broker.request("PUT", "/v1/mitm/config", {"tls_decryption": {"rules": []}})
        manager.get_by_role("button", name="Refresh broker").click()
        expect(manager.locator("#policy-link")).to_have_text("0 host patterns")
        broker.request("PUT", "/v1/mitm/config", original)
        manager.get_by_role("button", name="Refresh broker").click()
        expect(manager.locator("#policy-link")).to_have_text("1 host pattern")
        print(
            "Management UI: native options tab, saved name, domain list and non-mutating offline discovery passed.",
            flush=True,
        )
        # Restart with routing enabled but its periodic wakeup removed.
        # Check the service worker directly: opening the popup would refresh it.
        assert popup.evaluate("chrome.alarms.clear('refresh-routing')")
        context.close()
        broker.request("PUT", "/v1/mitm/config", {"tls_decryption": {"rules": []}})
        context = launch()
        worker = (context.service_workers or [context.wait_for_event("serviceworker")])[
            0
        ]
        assert worker.evaluate("""async () => {
          for (let i = 0; i < 100; i++) {
            const pref = await chrome.proxy.settings.get({incognito: false});
            if (pref.levelOfControl === 'controlled_by_this_extension' &&
                !pref.value.pacScript.data.includes('plain.invalid') &&
                await chrome.alarms.get('refresh-routing')) return true;
            await new Promise(resolve => setTimeout(resolve, 100));
          }
          return false;
        }"""), "startup must restore the periodic alarm and current browser route"
        broker.request("PUT", "/v1/mitm/config", original)
        popup = context.new_page()
        popup.goto(ORIGIN + "popup.html")
        expect(popup.locator("#listener")).to_have_text(explicit["listen_addr"])
        expect(popup.locator("#name")).to_have_text("My Abyss broker")
        page = context.new_page()
        print(
            "Browser restart: restored missing alarm and updated retained PAC before opening popup.",
            flush=True,
        )
        # A saved PAC must still be releasable while discovery is unavailable.
        handoff = root / "startup.json"
        hidden = handoff.with_suffix(".hidden")
        handoff.rename(hidden)
        popup.reload()
        expect(popup.locator("#status")).to_have_text("Route needs attention")
        visit("cached", "secure")
        popup.get_by_role("button", name="Disconnect").click()
        expect(popup.locator("#status")).to_have_text("No proxy connected")
        visit("after", "previous")
        assert any(b"plain.invalid/after " in item for item in previous.requests)
        assert not any(
            item.startswith(b"GET /after ") for item in proxy.origin.requests
        )
        assert broker.process.poll() is None and broker.process.pid == pid
        assert request(broker).endswith(b"secure")
        print(
            "Disconnected: previous proxy served the browser; same broker PID and transparent flow passed.",
            flush=True,
        )
        popup.get_by_role("button", name="Connect", exact=True).click()
        expect(popup.locator("#status")).to_have_text("Route needs attention")
        visit("failed-connect", "previous")
        hidden.rename(handoff)
        popup.reload()
        expect(popup.locator("#status")).to_have_text("No proxy connected")
        print(
            "Unavailable companion data: retained active route, disconnect and failed connect preserved underlying proxy.",
            flush=True,
        )
        if interactive:
            popup.bring_to_front()
            print(
                "Use the popup to connect, then reload http://plain.invalid/probe in the other tab. Close the browser to exit.",
                flush=True,
            )
            context.wait_for_event("close", timeout=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", help="Path to Chromium or Chrome for Testing")
    parser.add_argument("--screenshot")
    parser.add_argument("--interactive", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="abyss-cr-", dir="/tmp") as directory:
        exercise(Path(directory), args.chromium, args.screenshot, args.interactive)
