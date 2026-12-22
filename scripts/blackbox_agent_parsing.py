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
        replay = getattr(self.server, "stream_response", None)
        if replay is None:
            response = json.dumps(
                response_for(
                    path, "answer", getattr(self.server, "response_model", "provider-model")
                )
            ).encode()
            content_type = b"application/json"
        else:
            response = replay
            content_type = b"text/event-stream"
        coding = b""
        if b"content-encoding" in headers:
            assert json.loads(gzip.decompress(data))
            response = gzip.compress(response)
            coding = b"Content-Encoding: gzip\r\n"
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: " + content_type + b"\r\n"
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


def check_crush(broker, plugin):
    """Publish two clients' calls to the same provider without mixing identities."""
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

    for agent, product, session_header in [
        ("crush", "Charm-Crush/v1.1.0 (https://charm.land/crush)", "X-Session-Id"),
        ("deepseek-harness", "deepseek-harness/0.2.0", "X-DeepSeek-Harness-Session-Id"),
    ]:
        headers = {"User-Agent": product, session_header: f"{agent}-session"}
        events = plugin.observe(send, 2)
        assert [event["side"] for event in events] == ["request", "response"]
        for event, text in zip(events, ["amber", "answer"]):
            assert event["agent"]["name"] == agent
            assert event["session_id"] == f"{agent}-session"
            assert event["conversation"]["entries"][0]["text"] == text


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
            check_crush(broker, plugin)
            check_continue(broker, plugin)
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


def command_code_cli(broker, origin, endpoint):
    """Replay a recorded Command Code 1.100.1 tool call and tool-result follow-up.

    The fixtures are the CLI's real Chat Completions requests and the model's
    real streamed replies. Only the system prompt was cut to its scratchpad
    block, the tool list to `read_file`, and the local project path renamed.
    """
    fixtures = Path(__file__).parent / "fixtures/command-code-cli"
    headers = {
        "User-Agent": "command-code/1.100.1 ai-sdk/openai-compatible/2.0.96 "
        "ai-sdk/provider-utils/4.0.69 runtime/node.js/24",
        "Content-Type": "application/json",
    }

    def send(payload, response):
        conn = http.client.HTTPConnection(*broker.address, timeout=10)
        try:
            conn.request(
                "POST", "http://plain.invalid/v1/chat/completions", json.dumps(payload), headers
            )
            forwarded = conn.getresponse()
            assert forwarded.status == 200 and forwarded.read() == response
        finally:
            conn.close()

    # Uncached prompt, cached prefix and output exactly as llama.cpp reported them.
    usage = {"call": (15387, 0, 43), "result": (77, 15387, 20)}
    plugin = Plugin(endpoint, False)
    try:
        exchanges = {}
        for name in ["call", "result"]:
            payload = json.loads((fixtures / f"tool-{name}.json").read_bytes())
            origin.stream_response = (fixtures / f"tool-{name}.sse").read_bytes()
            sent, received = plugin.observe(lambda: send(payload, origin.stream_response), 2)
            for event in [sent, received]:
                assert event["agent"]["name"] == "command-code-cli"
                assert event["agent"]["version"] == "1.100.1"
                assert event["session_id"] == "584f529b-42ad-4e9f-8cc0-3b92c98a3ff1"
            assert sent["side"] == "request" and received["side"] == "response"
            assert sent["response_id"] == received["response_id"]
            assert (
                sent["token_usage"]["input_tokens"],
                sent["token_usage"]["cache_read_tokens"],
                received["token_usage"]["output_tokens"],
            ) == usage[name]
            exchanges[name] = (sent, received)
        def entry(event, role):
            return next(e for e in event["conversation"]["entries"] if e["role"] == role)

        call = entry(exchanges["call"][1], "tool_call")
        result = entry(exchanges["result"][0], "tool_result")
        answer = entry(exchanges["result"][1], "assistant")
        assert call["name"] == "read_file"
        assert call["call_id"] == result["call_id"] == "J9asE2mV9hOXNIf2xwpI214Vvz3rJxKv"
        assert "azurite-7248" in result["text"] and "azurite-7248" in answer["text"]
    finally:
        origin.stream_response = None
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
                command_code_cli(broker, origin, endpoint)
            except BaseException:
                print((directory / "broker.log").read_text()[-12000:])
                raise
            finally:
                broker.close()
        print(
            "PASS: Crush, Continue CLI, Command Code CLI and DSH attribution, inspected/streaming event parity across four HTTP dialects, gzip requests/responses and two WebSocket turns"
        )
    finally:
        proxy.close()
        origin.close()
        tls_origin.close()


if __name__ == "__main__":
    main()
