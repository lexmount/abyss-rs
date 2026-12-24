#!/usr/bin/env python3
"""Replay recorded Pi sessions through the explicit proxy and plugin socket."""

import json
import tempfile
from contextlib import ExitStack, closing
from copy import deepcopy
from functools import partial
from pathlib import Path

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop
from blackbox_agent_parsing import Plugin
from blackbox_mimo_code import RecordedProvider, send

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "crates/abyss-agent-hook/tests/fixtures/pi/exchanges.jsonl"
)


def recorded_usage(exchange):
    """(uncached input, cached input, output) tokens the provider streamed to Pi."""
    usage = {}
    for line in exchange["response"].splitlines():
        if line.startswith("data: {"):
            event = json.loads(line.removeprefix("data: "))
            for holder in (event, event.get("response"), event.get("message")):
                usage.update((holder or {}).get("usage") or {})
    if "cache_read_input_tokens" in usage:
        cached, uncached = usage["cache_read_input_tokens"], usage["input_tokens"]
        return uncached, cached, usage["output_tokens"]
    total = usage.get("prompt_tokens", usage.get("input_tokens"))
    output = usage.get("completion_tokens", usage.get("output_tokens"))
    details = usage.get("prompt_tokens_details") or usage["input_tokens_details"]
    return total - details["cached_tokens"], details["cached_tokens"], output


def texts(event, role):
    entries = event["conversation"]["entries"]
    return [entry["text"] for entry in entries if entry["role"] == role]


def check(index, exchange, request, response):
    headers = exchange["headers"]
    agent = {"name": "pi"}
    if headers["user-agent"].startswith("pi/"):
        agent["version"] = "1.11.0"
        session = headers.get("session-id") or headers["x-session-affinity"]
    else:
        # With a Claude sign-in Pi presents Claude Code and names no session.
        session = request["session_id"]
        assert session.startswith("flow-")
    for side, event in (("request", request), ("response", response)):
        assert event["side"] == side
        assert event.get("turn_id") is None
        found = {key: value for key, value in event["agent"].items() if value}
        assert found == agent, event["agent"]
        assert event["session_id"] == session, event["session_id"]
    # Each session reads one file per turn, then answers from its content.
    file, fact = [("alpha.txt", "LANTERN-5093"), ("beta.txt", "MAPLE-12")][
        index % 4 // 2
    ]
    if index % 2 == 0:
        [arguments] = texts(response, "tool_call")
        assert json.loads(arguments)["path"].endswith(file)
    else:
        assert fact in texts(request, "tool_result")[-1]
        assert fact in "".join(texts(response, "assistant"))
    tokens = request["token_usage"]
    assert (
        tokens["input_tokens"],
        tokens["cache_read_tokens"],
        response["token_usage"]["output_tokens"],
    ) == recorded_usage(exchange)


def check_tool_session_ids(observe, chat, messages):
    """Probe existing protocol fallbacks with synthetic edits to the replay."""
    chat = deepcopy(chat)
    for name in ("session_id", "x-client-request-id", "x-session-affinity"):
        del chat["headers"][name]
    function = chat["request"]["messages"][-2]["tool_calls"][0]["function"]
    function["arguments"] = json.dumps({"session_id": "tool"})
    chat["request"]["prompt_cache_key"] = "cache"
    chat["request"]["metadata"] = {"session_id": "body"}
    request, response = observe(chat)
    assert request["session_id"].startswith("flow-")
    assert request["session_id"] == response["session_id"]

    messages = deepcopy(messages)
    tool = messages["request"]["messages"][-2]["content"][0]
    tool["input"]["session_id"] = "tool"
    affinity = messages["headers"].pop("x-session-affinity")
    request, response = observe(messages)
    assert request["session_id"].startswith("flow-")
    assert request["session_id"] == response["session_id"]

    messages["request"]["metadata"] = {
        "user_id": json.dumps({"session_id": "metadata"})
    }
    for extra, expected in [
        ({}, None),
        ({"session_id": "alias"}, "alias"),
        ({"x-session-affinity": affinity}, affinity),
        ({"x-session-affinity": affinity, "session-id": "explicit"}, "explicit"),
    ]:
        headers = {**messages["headers"], **extra}
        request, response = observe({**messages, "headers": headers})
        assert request["session_id"] == response["session_id"]
        if expected is None:
            assert request["session_id"].startswith("flow-")
        else:
            assert request["session_id"] == expected, request["session_id"]
        assert request.get("turn_id") is None and response.get("turn_id") is None


def main():
    exchanges = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    with ExitStack() as stack:
        origin = stack.enter_context(closing(LocalServer(RecordedProvider)))
        proxy = stack.enter_context(closing(LocalServer(NextHop)))
        proxy.origin = proxy.tls_origin = origin
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="pi-")))
        broker = stack.enter_context(closing(Broker(root, proxy)))
        policy = broker.request("GET", "/v1/hooks/config")
        policy["harness_usage"]["enabled"] = True
        broker.request("PUT", "/v1/hooks/config", policy)
        endpoint = json.loads((root / "startup.json").read_text())["plugin_endpoint"]
        plugin = stack.enter_context(closing(Plugin(endpoint, False)))

        def observe(exchange):
            origin.exchange = exchange
            return plugin.observe(partial(send, broker, exchange), 2)

        for index, exchange in enumerate(exchanges):
            check(index, exchange, *observe(exchange))
        check_tool_session_ids(observe, exchanges[1], exchanges[9])


if __name__ == "__main__":
    main()
    print("PASS: Pi identity, sessions, tools, replies and usage per protocol")
