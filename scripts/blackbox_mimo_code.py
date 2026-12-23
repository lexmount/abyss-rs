#!/usr/bin/env python3
"""Replay a recorded MiMo Code session through the explicit proxy and plugin socket."""

import http.client
import json
import tempfile
from contextlib import ExitStack, closing
from functools import partial
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop
from blackbox_agent_parsing import Plugin

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "crates/abyss-agent-hook/tests/fixtures/mimo_code/exchanges.jsonl"
)


class RecordedProvider(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        exchange = self.server.exchange
        assert self.path == exchange["path"]
        assert json.loads(body) == exchange["request"]
        for name, value in exchange["headers"].items():
            assert self.headers[name] == value
        stream = exchange["response"].encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(stream)))
        self.end_headers()
        self.wfile.write(stream)

    def log_message(self, *_args):
        pass


def send(broker, exchange):
    with closing(http.client.HTTPConnection(*broker.address, timeout=8)) as client:
        client.request(
            "POST",
            "http://plain.invalid" + exchange["path"],
            json.dumps(exchange["request"]),
            exchange["headers"],
        )
        response = client.getresponse()
        assert response.status == 200
        assert response.read() == exchange["response"].encode()


def recorded_reply(exchange):
    """Tool calls, text and usage that the provider streamed to the CLI."""
    calls, text, usage = {}, "", {}
    for line in exchange["response"].splitlines():
        if not line.startswith("data: {"):
            continue
        chunk = json.loads(line.removeprefix("data: "))
        usage = chunk.get("usage") or usage
        for choice in chunk["choices"]:
            text += choice["delta"].get("content") or ""
            for part in choice["delta"].get("tool_calls", []):
                call = calls.setdefault(part["index"], {"arguments": ""})
                call["id"] = part.get("id", call.get("id"))
                call["name"] = part["function"].get("name", call.get("name"))
                call["arguments"] += part["function"].get("arguments", "")
    return (
        [(c["id"], c["name"], json.loads(c["arguments"])) for c in calls.values()],
        text,
        usage,
    )


def check(exchange, request, response):
    calls, text, usage = recorded_reply(exchange)
    for side, event in (("request", request), ("response", response)):
        assert event["side"] == side
        assert event["agent"] == {"name": "mimo-code", "version": "0.1.18"}, event
        assert event["session_id"] == exchange["headers"]["x-session-affinity"]
    entries = response["conversation"]["entries"]
    assert [
        (e["call_id"], e["name"], json.loads(e["text"]))
        for e in entries
        if e["role"] == "tool_call"
    ] == calls
    assert "".join(e["text"] for e in entries if e["role"] == "assistant") == text
    sent = [m for m in exchange["request"]["messages"] if m["role"] == "tool"]
    assert [
        (e["call_id"], e["text"])
        for e in request["conversation"]["entries"]
        if e["role"] == "tool_result"
    ] == [(m["tool_call_id"], m["content"]) for m in sent]
    tokens, cached = (
        request["token_usage"],
        usage["prompt_tokens_details"]["cached_tokens"],
    )
    assert tokens["cache_read_tokens"] == cached
    assert tokens["input_tokens"] == usage["prompt_tokens"] - cached
    assert response["token_usage"]["output_tokens"] == usage["completion_tokens"]


def main():
    exchanges = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    with ExitStack() as stack:
        origin = stack.enter_context(closing(LocalServer(RecordedProvider)))
        proxy = stack.enter_context(closing(LocalServer(NextHop)))
        proxy.origin = proxy.tls_origin = origin
        root = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="mimo-code-"))
        )
        broker = stack.enter_context(closing(Broker(root, proxy)))
        policy = broker.request("GET", "/v1/hooks/config")
        policy["harness_usage"]["enabled"] = True
        broker.request("PUT", "/v1/hooks/config", policy)
        endpoint = json.loads((root / "startup.json").read_text())["plugin_endpoint"]
        plugin = stack.enter_context(closing(Plugin(endpoint, False)))
        for exchange in exchanges:
            origin.exchange = exchange
            check(exchange, *plugin.observe(partial(send, broker, exchange), 2))


if __name__ == "__main__":
    main()
    print("PASS: MiMo Code session, tool calls/results, replies and streaming usage")
