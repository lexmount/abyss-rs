"""Exercise the installed Codex binary with a disposable home and a local model fixture."""

import json
import os
import shutil
import socketserver
import subprocess

from blackbox_abyss_broker_upstream import read_head
from blackbox_request_blocking import exact


class ResponsesFixture(socketserver.BaseRequestHandler):
    def handle(self):
        head = read_head(self.request)
        headers = dict(
            line.lower().split(b":", 1)
            for line in head.split(b"\r\n")[1:]
            if b":" in line
        )
        body = exact(self.request, int(headers.get(b"content-length", b"0")))
        if not head.startswith(b"POST /v1/responses "):
            self.request.sendall(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            return
        marker = "CONNECTOR_CODEX_FIXTURE"
        assert marker.encode() in body
        item = {
            "id": "msg_fixture",
            "type": "message",
            "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": marker, "annotations": []}],
        }
        response = {
            "id": "resp_fixture",
            "object": "response",
            "model": "gpt-5.4",
            "status": "completed",
            "output": [item],
            "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
        }
        events = [
            (
                "response.created",
                {"response": {**response, "status": "in_progress", "output": []}},
            ),
            (
                "response.output_item.added",
                {
                    "output_index": 0,
                    "item": {**item, "status": "in_progress", "content": []},
                },
            ),
            (
                "response.output_text.delta",
                {
                    "item_id": item["id"],
                    "output_index": 0,
                    "content_index": 0,
                    "delta": marker,
                },
            ),
            ("response.output_item.done", {"output_index": 0, "item": item}),
            ("response.completed", {"response": response}),
        ]
        stream = "".join(
            f"event: {kind}\ndata: {json.dumps(dict(payload, type=kind, sequence_number=i))}\n\n"
            for i, (kind, payload) in enumerate(events)
        ).encode()
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n"
            + f"Content-Length: {len(stream)}\r\n\r\n".encode()
            + stream
        )


def real_codex(broker, plugin, receiver, control, row=None):
    binary = shutil.which("codex")
    if not binary:
        raise RuntimeError("Install Codex before using --codex")
    policy = broker.request("GET", "/v1/hooks/config")
    policy["harness_usage"]["enabled"] = True
    policy["harness_usage"]["config"]["content"]["conversation_text"] = False
    broker.request("PUT", "/v1/hooks/config", policy)
    if row is None:
        (row,) = control(
            plugin,
            {"op": "add", "url": f"https://localhost:{receiver.server_port}/codex"},
        )
    control(plugin, {"op": "set_enabled", "id": row["id"], "enabled": True})
    work = broker.directory / "codex-work"
    work.mkdir()
    home = broker.directory / "codex-home"
    home.mkdir()
    host, port = broker.address
    proxy = f"http://{host}:{port}"
    env = {
        k: os.environ[k]
        for k in ("PATH", "TMPDIR", "LANG", "SystemRoot")
        if k in os.environ
    }
    env.update(
        HOME=str(home),
        CODEX_HOME=str(home),
        HTTPS_PROXY=proxy,
        HTTP_PROXY=proxy,
        http_proxy=proxy,
        https_proxy=proxy,
        NO_PROXY="",
        no_proxy="",
        FIXTURE_KEY="test-only",
    )
    cmd = [
        binary,
        "exec",
        "--ephemeral",
        "--ignore-user-config",
        "--ignore-rules",
        "--skip-git-repo-check",
        "--sandbox",
        "read-only",
        "--json",
        "-c",
        'model_provider="fixture"',
        "-c",
        'model_providers.fixture.name="Local fixture"',
        "-c",
        'model_providers.fixture.base_url="http://plain.invalid/v1"',
        "-c",
        'model_providers.fixture.wire_api="responses"',
        "-c",
        'model_providers.fixture.env_key="FIXTURE_KEY"',
        "-m",
        "gpt-5.4",
        "Reply only with CONNECTOR_CODEX_FIXTURE. Do not use tools.",
    ]
    result = subprocess.run(
        cmd, cwd=work, env=env, timeout=60, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0 and "CONNECTOR_CODEX_FIXTURE" in result.stdout, (
        result.stderr[-1500:],
        result.stdout[-1500:],
    )
    matched = {}
    for _ in range(6):
        path, _, status, frame = receiver.received.get(timeout=10)
        event = frame["event"]
        assert "CONNECTOR_CODEX_FIXTURE" not in json.dumps(frame)
        if (
            path == "/codex"
            and status == 204
            and frame["type"] == "agent_event"
            and event["agent"]["name"] == "codex"
        ):
            matched[event["event_id"]] = event["side"]
        if set(matched.values()) == {"request", "response"}:
            print(
                f"PASS real Codex CLI -> test broker -> standalone connector plugin -> HTTPS: {len(matched)} event IDs, request and response. No personal credentials."
            )
            return set(matched)
    raise AssertionError("Missing Codex request or response at HTTPS receiver")
