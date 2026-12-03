"""Exercise scoped Web settings, event redaction and isolation using loopback fixtures."""

from contextlib import ExitStack
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import hmac
import http.client
import json

from blackbox_agent_parsing import Plugin
from blackbox_chatgpt_web_activity import (
    Broker,
    LocalServer,
    NextHop,
    Provider,
    example_turn,
    send_web_turn,
)


def verify():
    with ExitStack() as stack:
        root = Path(
            stack.enter_context(TemporaryDirectory(dir="/tmp", prefix="ab-web-"))
        )

        def server(handler):
            instance = LocalServer(handler)
            stack.callback(instance.close)
            return instance

        proxy = server(NextHop)
        proxy.origin = server(Provider)
        proxy.tls_origin = server(Provider)
        proxy.plain_hosts = {"chatgpt.com"}
        broker = Broker(root, proxy)
        stack.callback(broker.close)
        startup = json.loads((root / "startup.json").read_text())
        credential = hmac.new(
            broker.token_file.read_bytes().strip(),
            b"abyss.browser-observation.v1",
            hashlib.sha256,
        ).hexdigest()
        scope = "/v1/browser/observation"

        def call(method, path, body=None, code=200, credential=credential):
            client = http.client.HTTPConnection(startup["api_addr"], timeout=4)
            try:
                client.request(
                    method,
                    path,
                    body=json.dumps(body) if body else None,
                    headers={
                        "Authorization": "Bearer " + credential,
                        "Content-Type": "application/json",
                    },
                )
                response = client.getresponse()
                assert response.status == code, (path, code, response.status)
                data = response.read()
                return json.loads(data) if code == 200 else None
            finally:
                client.close()

        call("GET", scope, code=401, credential="incorrect")
        call("GET", "/v1/hooks/config", code=401)
        call("PATCH", scope, {"setting": "context", "enabled": True}, code=422)
        config = broker.request("GET", "/v1/hooks/config")
        config["harness_usage"]["enabled"] = True
        broker.request("PUT", "/v1/hooks/config", config)
        assert not call("GET", scope)["chatgpt"]

        def set_value(key, flag):
            result = call("PATCH", scope, {"setting": key, "enabled": flag})
            assert result[key] == flag

        set_value("chatgpt", True)
        sink = Plugin(startup["plugin_endpoint"], False)
        stack.callback(sink.close)
        for n, enabled in [(1, True), (2, False)]:
            set_value("text", enabled)
            fixture = example_turn(n)
            proxy.origin.turns = [fixture]
            events = sink.observe(partial(send_web_turn, broker, fixture[0]), 2)
            assert [e["side"] for e in events] == ["request", "response"]
            assert all(e["agent"]["name"] == "chatgpt-web" for e in events)
            texts = [
                entry["text"]
                for e in events
                for entry in (e.get("conversation") or {}).get("entries", [])
                if entry.get("text")
            ]
            assert texts == (
                [fixture[0]["messages"][0]["content"]["parts"][0], fixture[2]]
                if enabled
                else []
            )
            if not enabled:
                assert fixture[2] not in json.dumps(events)
        # A dashboard that was open before either browser edit must not revert them.
        call(
            "PUT",
            "/v1/hooks/config?preserve_web=true",
            config,
            credential=broker.token_file.read_text().strip(),
        )
        current = call("GET", scope)
        assert current["chatgpt"] and not current["text"]
        set_value("chatgpt", False)
        after = broker.request("GET", "/v1/hooks/config")
        for cfg in (config, after):
            del cfg["harness_usage"]["config"]["harnesses"]["chatgpt-web"]
        assert config == after
        broker.restart()
        fresh = broker.request("GET", "/v1/hooks/config")["harness_usage"]["config"][
            "harnesses"
        ]["chatgpt-web"]
        assert not fresh["enabled"] and not fresh["content"]["conversation_text"]


if __name__ == "__main__":
    verify()
    print(
        "PASS: Web-only credential, exact text on, metadata only when off, desktop isolation and durable broker settings"
    )
