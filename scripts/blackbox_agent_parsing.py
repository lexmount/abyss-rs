#!/usr/bin/env python3
"""Compare streaming and inspected Agent events through real broker/plugin sockets."""

import base64
import concurrent.futures
import gzip
import hashlib
import http.client
import json
import socket
import socketserver
import struct
import tempfile
from pathlib import Path

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop, read_head
from blackbox_request_blocking import (
    exact,
    read_frame,
    request,
    websocket_read,
    websocket_send,
    write_frame,
)

FREEBUFF_RECORDING = (
    Path(__file__).resolve().parent.parent
    / "crates/abyss-agent-hook/tests/fixtures/freebuff/byok-chat-completions.json"
)


class Provider(socketserver.BaseRequestHandler):
    def handle(self):
        head = read_head(self.request)
        headers = dict(
            line.lower().split(b":", 1)
            for line in head.split(b"\r\n")[1:]
            if b":" in line
        )
        if b"upgrade" in headers:
            accept = base64.b64encode(
                hashlib.sha1(
                    headers[b"sec-websocket-key"].strip()
                    + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                ).digest()
            )
            self.request.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                + accept
                + b"\r\n\r\n"
            )
            for _ in range(2):
                opcode, data = websocket_read(self.request)
                assert opcode == 1
                payload = json.loads(data)
                self.server.messages.append(payload)
                response = json.dumps(
                    {
                        "type": "response.completed",
                        "response": response_for(
                            "/v1/responses",
                            payload["input"],
                            getattr(self.server, "response_model", "provider-model"),
                        ),
                    }
                ).encode()
                self.request.sendall(
                    b"\x81\x7e" + struct.pack(">H", len(response)) + response
                )
            return
        data = exact(self.request, int(headers.get(b"content-length", b"0")))
        self.server.bodies.append(data)
        path = head.split(b" ", 2)[1].decode()
        response = json.dumps(
            response_for(
                path, "answer", getattr(self.server, "response_model", "provider-model")
            )
        ).encode()
        coding = b""
        if b"content-encoding" in headers:
            assert json.loads(gzip.decompress(data))
            response = gzip.compress(response)
            coding = b"Content-Encoding: gzip\r\n"
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + coding
            + f"Content-Length: {len(response)}\r\nConnection: close\r\n\r\n".encode()
            + response
        )


def response_for(path, text, model="provider-model"):
    common = {"id": f"response-{text}", "model": model}
    if path.endswith("responses"):
        common.update(
            output=[
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": text}],
                }
            ],
            usage={"input_tokens": 3, "output_tokens": 2},
        )
    elif path.endswith("chat/completions"):
        common.update(
            choices=[{"message": {"role": "assistant", "content": text}}],
            usage={"prompt_tokens": 3, "completion_tokens": 2},
        )
    else:
        common.update(
            content=[{"type": "text", "text": text}],
            usage={"input_tokens": 3, "output_tokens": 2},
        )
    return common


class Plugin:
    def __init__(self, endpoint, inspect):
        self.inspect = inspect
        self.contexts = []
        self.stream = socket.socket(socket.AF_UNIX)
        self.stream.settimeout(10)
        self.stream.connect(endpoint)
        write_frame(
            self.stream,
            {
                "type": "plugin_hello",
                "protocol_version": 1,
                "plugin_id": "parsing-parity",
                "capabilities": ["agent_events"]
                + (["agent_request"] if inspect else []),
            },
        )
        assert read_frame(self.stream)["type"] == "broker_hello"

    def observe(self, send, count):
        events = []
        with concurrent.futures.ThreadPoolExecutor() as pool:
            pending = pool.submit(send)
            while len(events) < count:
                message = read_frame(self.stream)
                if message["type"] == "inspect_request":
                    assert self.inspect
                    context = message["context"]
                    self.contexts.append(context)
                    write_frame(
                        self.stream,
                        {
                            "type": "inspect_response",
                            "request_id": context["request_id"],
                            "decision": {"action": "allow"},
                        },
                    )
                else:
                    assert message["type"] == "agent_event", message
                    event = message["event"]
                    event.pop("observed_at")
                    events.append(event)
            pending.result(timeout=5)
        return events

    def close(self):
        self.stream.close()


def websocket_turns(broker):
    with broker.connect("plain.invalid:80") as stream:
        stream.sendall(
            b"GET /v1/responses HTTP/1.1\r\nHost: plain.invalid\r\nOriginator: codex_cli_rs\r\nSession-Id: parsing-parity\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        assert b"101" in read_head(stream)
        for text in ["first", "second"]:
            websocket_send(
                stream,
                json.dumps(
                    {"type": "response.create", "model": "requested", "input": text}
                ).encode(),
            )
            opcode, data = websocket_read(stream)
            assert opcode == 1 and json.loads(data)["type"] == "response.completed"
        websocket_send(stream, b"", opcode=8)


def check_client_sessions(broker, plugin):
    """Publish different clients' calls to one provider without mixing identities."""
    body = json.dumps(
        {"model": "requested", "messages": [{"role": "user", "content": "amber"}]}
    )

    def send():
        client = http.client.HTTPConnection(*broker.address, timeout=5)
        try:
            client.request(
                "POST", "http://plain.invalid:80/v1/chat/completions", body, headers
            )
            response = client.getresponse()
            assert response.status == 200
            assert json.load(response)["choices"][0]["message"]["content"] == "answer"
        finally:
            client.close()

    for agent, headers, session in [
        (
            "droid",
            {"User-Agent": "factory-cli/1.38.1", "X-Session-Id": "droid-session"},
            "droid-session",
        ),
        (
            "crush",
            {
                "User-Agent": "Charm-Crush/v1.1.0 (https://charm.land/crush)",
                "X-Session-Id": "crush-session",
            },
            "crush-session",
        ),
        (
            "deepseek-harness",
            {
                "User-Agent": "deepseek-harness/0.2.0",
                "X-DeepSeek-Harness-Session-Id": "dsh-session",
            },
            "dsh-session",
        ),
        # Goose sends no User-Agent; its session header identifies it.
        ("goose", {"Agent-Session-Id": "20261222_1"}, "20261222_1"),
        # A subagent has its own ID. The next parent turn retains the original.
        ("goose", {"Agent-Session-Id": "20261222_2"}, "20261222_2"),
        ("goose", {"Agent-Session-Id": "20261222_1"}, "20261222_1"),
        (
            "kilocode-cli",
            {
                "User-Agent": "ai/6.0.235",
                "X-KiloCode-EditorName": "Kilo CLI 7.10.0",
                "X-KiloCode-TaskId": "kilocode-cli-session",
                "X-Session-Id": "other",
            },
            "kilocode-cli-session",
        ),
        (
            "kilocode-cli",
            {"User-Agent": "Kilo-Code/7.10.0", "X-Session-Id": "kilocode-cli-session"},
            "kilocode-cli-session",
        ),
        (
            "kilocode-cli",
            {
                "User-Agent": "kilo/latest/7.10.0/cli",
                "X-OpenCode-Session": "kilocode-cli-session",
                "X-OpenCode-Request": "msg_1",
            },
            "kilocode-cli-session",
        ),
        # Kilo's OpenAI provider keeps the OpenCode product of its upstream.
        (
            "kilocode-cli",
            {
                "User-Agent": "opencode/7.10.0 (linux 6.12; x64)",
                "X-Session-Id": "kilocode-cli-session",
                "X-Title": "Kilo Code",
            },
            "kilocode-cli-session",
        ),
        (
            "opencode",
            {
                "User-Agent": "opencode/latest/1.19.4/cli",
                "X-Session-Id": "opencode-session",
            },
            "opencode-session",
        ),
    ]:
        events = plugin.observe(send, 2)
        assert [event["side"] for event in events] == ["request", "response"]
        for event, text in zip(events, ["amber", "answer"]):
            assert event["agent"]["name"] == agent
            assert event["session_id"] == session
            assert event.get("turn_id") == headers.get("X-OpenCode-Request")
            assert event["conversation"]["entries"][0]["text"] == text


def check_droid_responses_session(broker, plugin):
    """Droid's Responses prompt_cache_key is its session; other clients' is not."""
    body = json.dumps(
        {"model": "requested", "input": "amber", "prompt_cache_key": "droid-cache-key"}
    )

    def send():
        client = http.client.HTTPConnection(*broker.address, timeout=5)
        try:
            client.request("POST", "http://plain.invalid:80/v1/responses", body, headers)
            response = client.getresponse()
            assert response.status == 200
            json.load(response)
        finally:
            client.close()

    for agent, product in [("droid", "factory-cli/1.38.1"), ("codex", "codex_cli_rs/0.1.0")]:
        headers = {"User-Agent": product}
        events = plugin.observe(send, 2)
        assert [event["side"] for event in events] == ["request", "response"]
        for event in events:
            assert event["agent"]["name"] == agent
            assert (event["session_id"] == "droid-cache-key") == (agent == "droid")


CONTINUE_SYSTEM = (
    "You are an agent in the Continue CLI. Given the user's prompt, you should use"
    " the tools available to you to answer the user's question.\n<env>\n"
    "Working directory: /home/dev/lantern\nIs directory a git repo: false\n</env>"
)


def check_continue(broker, plugin):
    """Check Continue CLI attribution and shared session handling."""

    def send(messages, headers):
        body = json.dumps({"model": "requested", "messages": messages})
        client = http.client.HTTPConnection(*broker.address, timeout=5)
        try:
            client.request(
                "POST",
                "http://plain.invalid:80/v1/chat/completions",
                body,
                {"User-Agent": "OpenAI/JS 5.23.2", **headers},
            )
            response = client.getresponse()
            assert response.status == 200
            json.load(response)
        finally:
            client.close()

    system = {"role": "system", "content": CONTINUE_SYSTEM}
    first = [system, {"role": "user", "content": "Read notes.txt"}]
    resumed = first + [
        {"role": "assistant", "content": "The window is in December."},
        {"role": "user", "content": "Now count marker.txt"},
    ]
    for messages in [first, resumed]:
        events = plugin.observe(lambda: send(messages, {}), 2)
        request, response = events
        assert [event["side"] for event in events] == ["request", "response"]
        assert {event["agent"]["name"] for event in events} == {"continue-cli"}
        assert request["session_id"] == response["session_id"]
        assert request["session_id"].startswith("flow-")

    events = plugin.observe(lambda: send(first, {"session-id": "from-header"}), 2)
    assert {event["session_id"] for event in events} == {"from-header"}

    events = plugin.observe(lambda: send(first, {"Originator": "codex_cli_rs"}), 2)
    assert {event["agent"]["name"] for event in events} == {"codex"}

    events = plugin.observe(lambda: send(first, {"Agent-Session-Id": "20261222_3"}), 2)
    assert {event["agent"]["name"] for event in events} == {"goose"}
    assert {event["session_id"] for event in events} == {"20261222_3"}


def check_freebuff(broker, plugin):
    """Check the shared flow fallback and explicit sessions for Freebuff BYOK."""
    exchanges = json.loads(FREEBUFF_RECORDING.read_text())["exchanges"]
    opening, follow_up = exchanges[0], exchanges[1]
    other = json.loads(json.dumps(opening["request"]))
    other["messages"][1]["content"][0]["text"] = "Explain this codebase"
    sessions = []
    for exchange, request_body, explicit_session in [
        (opening, opening["request"], None),
        (follow_up, follow_up["request"], None),
        (opening, other, None),
        (opening, opening["request"], "explicit-session"),
    ]:
        body = json.dumps(request_body)
        headers = {
            "User-Agent": exchange["user_agent"],
            "Content-Type": "application/json",
        }
        if explicit_session:
            headers["Session-Id"] = explicit_session

        def send():
            client = http.client.HTTPConnection(*broker.address, timeout=5)
            try:
                client.request(
                    "POST", "http://plain.invalid:80/v1/chat/completions", body, headers
                )
                assert client.getresponse().status == 200
            finally:
                client.close()

        events = plugin.observe(send, 2)
        assert [event["side"] for event in events] == ["request", "response"]
        assert all(event["agent"]["name"] == "freebuff" for event in events), events
        assert events[0]["session_id"] == events[1]["session_id"]
        if explicit_session:
            assert events[0]["session_id"] == explicit_session, events[0]
        else:
            assert events[0]["session_id"].startswith("flow-"), events[0]
            sessions.append(events[0]["session_id"])
        if exchange is follow_up:
            entries = events[0]["conversation"]["entries"]
            calls = [e["call_id"] for e in entries if e["role"] == "tool_call"]
            results = [e["call_id"] for e in entries if e["role"] == "tool_result"]
            assert len(calls) == 4 and calls == results, entries
            assert events[1]["token_usage"]["output_tokens"] == 2
    assert len(set(sessions)) == 3, sessions


def check_mistral_vibe(broker, plugin):
    """Check Vibe's agent and helper calls on its two provider backends."""
    session = {"x-affinity": "vibe-root", "x-vibe-session-id": "vibe-session"}
    metadata = {
        "metadata": {"call_source": "vibe_code", "session_id": "vibe-session"},
    }
    dsh = {"X-DeepSeek-Harness-Session-Id": "dsh-session"}
    for agent, headers, extra, name, session_id in [
        ("Mistral-Vibe/3.2.8", session, {}, "mistral-vibe", "vibe-session"),
        ("python-httpx2/2.16.0", session, {}, "mistral-vibe", "vibe-session"),
        (
            "mistral-client-python/Mistral-Vibe/3.2.8",
            {"x-affinity": "vibe-root"},
            metadata,
            "mistral-vibe",
            "vibe-session",
        ),
        (
            "mistral-client-python/3.5.0",
            {},
            metadata,
            "mistral-vibe",
            "vibe-session",
        ),
        # Another client on the same route keeps its own identity and session.
        ("deepseek-harness/0.2.0", dsh, metadata, "deepseek-harness", "dsh-session"),
    ]:
        body = json.dumps(
            {
                "model": "requested",
                "messages": [{"role": "user", "content": "amber"}],
                **extra,
            }
        )

        def send():
            client = http.client.HTTPConnection(*broker.address, timeout=5)
            try:
                client.request(
                    "POST",
                    "http://plain.invalid:80/v1/chat/completions",
                    body,
                    {"User-Agent": agent, **headers},
                )
                response = client.getresponse()
                assert response.status == 200
                json.load(response)
            finally:
                client.close()

        events = plugin.observe(send, 2)
        assert [event["side"] for event in events] == ["request", "response"]
        for event, text in zip(events, ["amber", "answer"]):
            assert event["agent"]["name"] == name
            assert event["session_id"] == session_id
            assert event["conversation"]["entries"][0]["text"] == text


def checks(broker, origin, endpoint):
    policy = broker.request("GET", "/v1/hooks/config")
    policy["harness_usage"]["enabled"] = True
    broker.request("PUT", "/v1/hooks/config", policy)
    cases = [
        ("/v1/responses", {"input": "hello", "previous_response_id": "prior"}),
        (
            "/v1/chat/completions",
            {"messages": [{"role": "user", "content": "hello"}]},
        ),
        (
            "/v1/messages",
            {
                "messages": [{"role": "user", "content": "hello"}],
                "thread": {"type": "continue", "previous_message_id": "prior"},
            },
        ),
        (
            "/api/organizations/org/chat_conversations/conversation-1/completion",
            {"prompt": "hello"},
        ),
    ]
    baseline = []
    for inspected in [False, True]:
        plugin = Plugin(endpoint, inspected)
        try:
            check_client_sessions(broker, plugin)
            check_droid_responses_session(broker, plugin)
            check_continue(broker, plugin)
            check_freebuff(broker, plugin)
            check_mistral_vibe(broker, plugin)
            current = []
            for path, content in cases:
                content = dict(content, model=" requested ")
                for compressed in [False, True]:
                    wire = json.dumps(content).encode()
                    headers = b"Session-Id: parsing-parity\r\n"
                    if compressed:
                        wire = gzip.compress(wire)
                        headers += b"Content-Encoding: gzip\r\n"

                    def send():
                        response = request(broker, wire, headers, path)
                        assert response.startswith(b"HTTP/1.1 200"), response
                        assert origin.bodies[-1] == wire

                    events = plugin.observe(send, 2)
                    assert [event["side"] for event in events] == [
                        "request",
                        "response",
                    ]
                    current.append(events)
                    if inspected:
                        context = plugin.contexts[-1]
                        assert context["agent"]["model"] == "requested"
                        assert context["json"] == content
            current.append(plugin.observe(lambda: websocket_turns(broker), 4))
            if inspected:
                messages = [
                    context for context in plugin.contexts if context["websocket"]
                ]
                assert [context["sequence"] for context in messages] == [1, 2]
                assert [
                    context["agent"]["conversation"]["entries"][0]["text"]
                    for context in messages
                ] == ["first", "second"]
                assert current == baseline, "inspection changed normalized Agent events"
            else:
                assert not plugin.contexts
                baseline = current
        finally:
            plugin.close()


def main():
    origin, tls_origin, proxy = (
        LocalServer(Provider),
        LocalServer(Provider),
        LocalServer(NextHop),
    )
    origin.bodies, origin.messages = [], []
    proxy.origin, proxy.tls_origin = origin, tls_origin
    try:
        with tempfile.TemporaryDirectory(prefix="abyss-parsing-") as temporary:
            directory = Path(temporary)
            broker = Broker(directory, proxy)
            try:
                endpoint = json.loads((directory / "startup.json").read_text())[
                    "plugin_endpoint"
                ]
                checks(broker, origin, endpoint)
            except BaseException:
                print((directory / "broker.log").read_text()[-12000:])
                raise
            finally:
                broker.close()
        print(
            "PASS: Crush, Continue CLI, Droid, DSH, Freebuff, Goose, Kilo Code, Mistral Vibe and OpenCode attribution, Droid Responses sessions, Freebuff session fallback, inspected/streaming event parity across four HTTP dialects, gzip requests/responses and two WebSocket turns"
        )
    finally:
        proxy.close()
        origin.close()
        tls_origin.close()


if __name__ == "__main__":
    main()
