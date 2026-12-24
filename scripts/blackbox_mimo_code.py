#!/usr/bin/env python3
"""Replay a recorded MiMo Code session through the explicit proxy and plugin socket."""

import json
import tempfile
from contextlib import ExitStack, closing
from functools import partial
from pathlib import Path

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop
from blackbox_agent_parsing import Plugin
from recorded_provider import RecordedProvider, recorded_chat_reply, send

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "crates/abyss-agent-hook/tests/fixtures/mimo_code/exchanges.jsonl"
)


def check(exchange, request, response):
    calls, text, usage = recorded_chat_reply(exchange)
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
