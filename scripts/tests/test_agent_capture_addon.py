"""Addon hook tests using a minimal mitmproxy stub."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

_ADDON_PATH = _SCRIPTS_DIR / "agent_capture" / "addon.py"


class _Headers(dict):
    def items(self, multi: bool = False) -> list[tuple[str, str]]:
        return list(super().items())


class _Request:
    def __init__(
        self,
        method: str = "POST",
        host: str = "example.com",
        path: str = "/v1/messages?access_token=LEAK",
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> None:
        self.method = method
        self.host = host
        self.path = path
        self.scheme = "https"
        self.port = 443
        self.http_version = "HTTP/2.0"
        self.timestamp_start = 1.0
        self.headers = _Headers(headers or {})
        self._body = body

    def get_content(self) -> bytes:
        return self._body


class _Response:
    def __init__(self, status: int = 200, body: bytes = b'{"ok":true}') -> None:
        self.status_code = status
        self.headers = _Headers({"content-type": "application/json"})
        self.timestamp_start = 1.0
        self.timestamp_end = 1.1
        self._body = body

    def get_content(self) -> bytes:
        return self._body


class _Message:
    def __init__(self, content: bytes, is_text: bool = True) -> None:
        self.content = content
        self.is_text = is_text
        self.from_client = True
        self.type = 1
        self.timestamp = 1.2


class _WebSocket:
    def __init__(self) -> None:
        self.messages: list[_Message] = []


class _Flow:
    def __init__(
        self,
        request: _Request,
        response: _Response | None = None,
        error: Exception | None = None,
        websocket: _WebSocket | None = None,
    ) -> None:
        self.id = "flow-1"
        self.metadata: dict[str, Any] = {}
        self.request = request
        self.response = response
        self.error = error
        self.websocket = websocket


def _load_addon(directory: Path, extra_env: dict[str, str] | None = None):
    fake_mitmproxy = types.ModuleType("mitmproxy")
    fake_http = types.ModuleType("mitmproxy.http")
    fake_mitmproxy.http = fake_http
    fake_mitmproxy.ctx = types.SimpleNamespace(
        log=types.SimpleNamespace(error=lambda *args: None)
    )
    previous = {
        name: sys.modules.get(name)
        for name in ("mitmproxy", "mitmproxy.http", "agent_capture_addon_under_test")
    }
    sys.modules["mitmproxy"] = fake_mitmproxy
    sys.modules["mitmproxy.http"] = fake_http
    environment = {
        "AGENT_CAPTURE_DIR": str(directory),
        "AGENT_CAPTURE_HOSTS": "example.com",
    }
    environment.update(extra_env or {})
    old_environment = {key: __import__("os").environ.get(key) for key in environment}
    try:
        import os

        for key, value in environment.items():
            os.environ[key] = value
        specification = importlib.util.spec_from_file_location(
            "agent_capture_addon_under_test", _ADDON_PATH
        )
        assert specification is not None and specification.loader is not None
        module = importlib.util.module_from_spec(specification)
        sys.modules[specification.name] = module
        specification.loader.exec_module(module)
        return module
    finally:
        import os

        for key, value in old_environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        for name, value in previous.items():
            if value is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = value


class AddonHookTests(unittest.TestCase):
    def _records(self, directory: Path) -> list[dict[str, Any]]:
        path = directory / "exchanges.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()]

    def test_exchange_and_websocket_records_redact_path_and_body(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            module = _load_addon(directory)
            addon = module.addons[0]
            request = _Request(
                headers={"content-type": "application/json"},
                body=b'{"messages":[],"accessToken":"secret"}',
            )
            flow = _Flow(request, _Response())
            addon.request(flow)
            addon.response(flow)

            websocket = _WebSocket()
            ws_flow = _Flow(
                _Request(headers={"upgrade": "websocket"}),
                _Response(101, b""),
                websocket=websocket,
            )
            addon.request(ws_flow)
            addon.response(ws_flow)
            websocket.messages.append(_Message(b"api_key=FRAME-FORM-SECRET&x=1"))
            addon.websocket_message(ws_flow)
            addon.done()

            records = self._records(directory)
            exchange = next(item for item in records if item["kind"] == "model")
            frame = next(
                item for item in records if item["kind"] == "websocket_message"
            )
            self.assertNotIn("LEAK", exchange["path"])
            self.assertNotIn("secret", exchange["request"]["body"]["text"])
            self.assertNotIn("LEAK", frame["path"])
            self.assertNotIn("FRAME-FORM-SECRET", frame["body"]["text"])
            self.assertIn("x=1", frame["body"]["text"])

    def test_error_record_and_websocket_cap_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            module = _load_addon(directory, {"AGENT_CAPTURE_MAX_WS_FRAMES": "1"})
            addon = module.addons[0]
            flow = _Flow(_Request(), _Response(), error=RuntimeError("boom"))
            addon.request(flow)
            addon.error(flow)

            websocket = _WebSocket()
            ws_flow = _Flow(
                _Request(headers={"upgrade": "websocket"}),
                _Response(101, b""),
                websocket=websocket,
            )
            addon.request(ws_flow)
            addon.response(ws_flow)
            websocket.messages.append(_Message(b"one"))
            addon.websocket_message(ws_flow)
            websocket.messages.append(_Message(b"two"))
            addon.websocket_message(ws_flow)
            addon.done()

            records = self._records(directory)
            self.assertTrue(
                any(
                    item["kind"] == "model" and "boom" in (item.get("error") or "")
                    for item in records
                )
            )
            self.assertTrue(
                any(item["kind"] == "websocket_truncated" for item in records)
            )


if __name__ == "__main__":
    unittest.main()
