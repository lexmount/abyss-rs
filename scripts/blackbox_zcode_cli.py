#!/usr/bin/env python3
"""Replay recorded ZCode CLI sessions through the explicit proxy and plugin socket.

The fixture holds one resumed session per wire format. The desktop host sends the
same headers with another title, so a request with that title is replayed too.
"""

import hashlib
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
    / "crates/abyss-agent-hook/tests/fixtures/zcode_cli/exchanges.jsonl"
)

AGENT = {"name": "zcode-cli", "version": "0.18.4"}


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


def chunks(exchange):
    for line in exchange["response"].splitlines():
        if line.startswith("data: {"):
            yield json.loads(line.removeprefix("data: "))


def messages_reply(exchange):
    """Tool calls, text and (input, cached, output) tokens of a Messages stream."""
    blocks, usage = {}, {}
    for event in chunks(exchange):
        usage |= event.get("message", {}).get("usage", {}) | event.get("usage", {})
        if event["type"] == "content_block_start":
            blocks[event["index"]] = event["content_block"] | {"json": "", "said": ""}
        elif event["type"] == "content_block_delta":
            delta, block = event["delta"], blocks[event["index"]]
            block["json"] += delta.get("partial_json", "")
            block["said"] += delta.get("text", "")
    calls = [
        (b["id"], b["name"], json.loads(b["json"]))
        for b in blocks.values()
        if b["type"] == "tool_use"
    ]
    text = "".join(b["said"] for b in blocks.values())
    cached = usage.get("cache_read_input_tokens", 0)
    return calls, text, (usage["input_tokens"], cached, usage["output_tokens"])


def chat_reply(exchange):
    """Tool calls, text and (input, cached, output) tokens of a Chat stream."""
    calls, text, usage = {}, "", {}
    for chunk in chunks(exchange):
        usage = chunk.get("usage") or usage
        for choice in chunk["choices"]:
            text += choice["delta"].get("content") or ""
            for part in choice["delta"].get("tool_calls", []):
                call = calls.setdefault(part["index"], {"arguments": ""})
                call["id"] = part.get("id", call.get("id"))
                call["name"] = part["function"].get("name", call.get("name"))
                call["arguments"] += part["function"].get("arguments", "")
    cached = usage["prompt_tokens_details"]["cached_tokens"]
    return (
        [(c["id"], c["name"], json.loads(c["arguments"])) for c in calls.values()],
        text,
        (usage["prompt_tokens"] - cached, cached, usage["completion_tokens"]),
    )


def responses_reply(exchange):
    """Tool calls, text and (input, cached, output) tokens of a Responses stream."""
    done = next(e for e in chunks(exchange) if e["type"] == "response.completed")
    output, usage = done["response"]["output"], done["response"]["usage"]
    cached = usage["input_tokens_details"]["cached_tokens"]
    return (
        [
            (i["call_id"], i["name"], json.loads(i["arguments"]))
            for i in output
            if i["type"] == "function_call"
        ],
        "".join(
            part["text"]
            for i in output
            if i["type"] == "message"
            for part in i["content"]
        ),
        (usage["input_tokens"] - cached, cached, usage["output_tokens"]),
    )


REPLIES = {
    "/v1/chat/completions": chat_reply,
    "/v1/responses": responses_reply,
    "/v1/messages": messages_reply,
}


def tool_results(exchange):
    """IDs of the tool results the CLI sent back, in order."""
    for message in exchange["request"].get("input", []):
        if message.get("type") == "function_call_output":
            yield message["call_id"]
    for message in exchange["request"].get("messages", []):
        if message["role"] == "tool":
            yield message["tool_call_id"]
        elif isinstance(message["content"], list):
            for block in message["content"]:
                if block["type"] == "tool_result":
                    yield block["tool_use_id"]


def check(exchange, request, response, session_id):
    calls, text, usage = REPLIES[exchange["path"]](exchange)
    for side, event in (("request", request), ("response", response)):
        assert event["side"] == side
        assert event["agent"] == AGENT, event["agent"]
        assert event["session_id"] == session_id
        assert event["turn_id"] == exchange["headers"]["x-query-id"]
    entries = response["conversation"]["entries"]
    assert [
        (e["call_id"], e["name"], json.loads(e["text"]))
        for e in entries
        if e["role"] == "tool_call"
    ] == calls
    assert "".join(e["text"] for e in entries if e["role"] == "assistant") == text
    assert [
        e["call_id"]
        for e in request["conversation"]["entries"]
        if e["role"] == "tool_result"
    ] == list(tool_results(exchange))
    tokens = request["token_usage"]
    observed = (
        tokens["input_tokens"],
        tokens["cache_read_tokens"],
        response["token_usage"]["output_tokens"],
    )
    assert observed == usage, (observed, usage)


def main():
    exchanges = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    assert {e["path"] for e in exchanges} == set(REPLIES)
    desktop = exchanges[0] | {
        "headers": exchanges[0]["headers"] | {"x-title": "Z Code@electron"}
    }
    other = exchanges[0] | {
        "headers": exchanges[0]["headers"]
        | {"user-agent": "opencode/latest/1.19.4/cli"}
    }
    with ExitStack() as stack:
        origin = stack.enter_context(closing(LocalServer(RecordedProvider)))
        proxy = stack.enter_context(closing(LocalServer(NextHop)))
        proxy.origin = proxy.tls_origin = origin
        root = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="zcode-cli-"))
        )
        broker = stack.enter_context(closing(Broker(root, proxy)))
        policy = broker.request("GET", "/v1/hooks/config")
        policy["harness_usage"]["enabled"] = True
        broker.request("PUT", "/v1/hooks/config", policy)
        endpoint = json.loads((root / "startup.json").read_text())["plugin_endpoint"]
        plugin = stack.enter_context(closing(Plugin(endpoint, False)))

        def observe(exchange, session_id):
            origin.exchange = exchange
            events = plugin.observe(partial(send, broker, exchange), 2)
            check(exchange, *events, session_id)

        # An event of the unobserved call would arrive before the recorded ones.
        origin.exchange = desktop
        send(broker, desktop)
        for exchange in exchanges:
            observe(exchange, exchange["headers"]["x-session-id"])

        # Keep the same recorded response while varying only request identity.
        messages = next(e for e in exchanges if e["path"] == "/v1/messages")
        headers = messages["headers"].copy()
        session = headers.pop("x-session-id")
        observe(messages | {"headers": headers}, session)
        body = messages["request"].copy()
        del body["metadata"]
        anonymous = messages | {"headers": headers, "request": body}
        wire = "\0".join(("POST", "plain.invalid", messages["path"], json.dumps(body)))
        observe(anonymous, "flow-" + hashlib.sha256(wire.encode()).hexdigest()[:16])

        # A disabled harness is silent. The other client's events would follow
        # any event of the disabled call.
        harnesses = policy["harness_usage"]["config"]["harnesses"]
        harnesses.setdefault("zcode-cli", {})["enabled"] = False
        broker.request("PUT", "/v1/hooks/config", policy)
        origin.exchange = exchanges[0]
        send(broker, exchanges[0])
        origin.exchange = other
        events = plugin.observe(partial(send, broker, other), 2)
        assert [e["agent"]["name"] for e in events] == ["opencode"] * 2, events


if __name__ == "__main__":
    main()
    print(
        "PASS: ZCode CLI sessions, request-only fallback, turns, tools, replies, usage and capture switch"
    )
