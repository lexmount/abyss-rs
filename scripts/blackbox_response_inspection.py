#!/usr/bin/env python3
"""Exercise a response-only Python SDK plugin through real HTTP and WebSocket relays."""

import base64
import concurrent.futures
import gzip
import hashlib
import json
import socket
import socketserver
import sys
import tempfile
import threading
from pathlib import Path

from blackbox_request_blocking import (
    Broker,
    LocalServer,
    NextHop,
    Plugin,
    exact,
    read_all,
    read_frame,
    read_head,
    request,
    websocket_read,
    websocket_send,
    write_frame,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdks/python"))
from abyss_sdk.plugin import BrokerPlugin, ResponseDecision

REASON = "response-inspection-test-policy"
DENIED = "PRIVATE_OUTPUT"
ALLOWED = "PUBLIC_OUTPUT"


def open_responses(client):
    client.sendall(
        b"GET /v1/responses HTTP/1.1\r\nHost: plain.invalid\r\nOriginator: codex_cli_rs\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    assert b"101" in read_head(client)


def document(text):
    return {
        "id": "resp_fixture",
        "model": "fixture",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text}],
            }
        ],
        "usage": {"input_tokens": 2, "output_tokens": 1, "total_tokens": 3},
    }


def frame(value):
    data = json.dumps(value).encode()
    length = len(data)
    return (
        b"\x81"
        + (bytes([length]) if length < 126 else b"\x7e" + length.to_bytes(2, "big"))
        + data
    )


def response_wire(text):
    data = gzip.compress(json.dumps(document(text)).encode(), mtime=0)
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        + f"{len(data):x}\r\n".encode()
        + data
        + b"\r\n0\r\nX-Test: retained\r\n\r\n"
    )


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        head = read_head(self.request)
        headers = {
            key.lower(): value.strip()
            for line in head.split(b"\r\n")[1:]
            if b":" in line
            for key, value in [line.split(b":", 1)]
        }
        if b"upgrade" in headers:
            accept = base64.b64encode(
                hashlib.sha1(
                    headers[b"sec-websocket-key"]
                    + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                ).digest()
            )
            self.request.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                + accept
                + b"\r\n\r\n"
            )
            while True:
                opcode, payload = websocket_read(self.request)
                if opcode in (9, 10):
                    continue
                if opcode != 1:
                    return
                envelope = json.loads(payload)
                if envelope.get("input") == "fifo-a":
                    opcode, raw = websocket_read(self.request)
                    assert opcode == 1 and json.loads(raw)["input"] == "fifo-b"
                    for lane in ("a", "b"):
                        self.request.sendall(
                            frame(
                                {
                                    "type": "response.completed",
                                    "response": document("fifo-" + lane),
                                }
                            )
                        )
                    self.request.sendall(b"\x88\x02\x03\xe8")
                    return
                if envelope.get("input") == "parallel-a":
                    opcode, raw = websocket_read(self.request)
                    second = json.loads(raw)
                    assert opcode == 1 and second["input"] == "parallel-b"
                    for lane, text in (("a", "output-a"), ("b", "output-b")):
                        self.request.sendall(
                            frame(
                                {
                                    "stream_id": lane,
                                    "type": "response.output_text.delta",
                                    "delta": text,
                                }
                            )
                        )
                    for lane in ("a", "b"):
                        self.request.sendall(
                            frame(
                                {
                                    "stream_id": lane,
                                    "type": "response.completed",
                                    "response": document("output-" + lane),
                                }
                            )
                        )
                    continue
                if envelope.get("type") == "session.update":
                    self.request.sendall(frame({"type": "session.updated"}))
                    continue
                if envelope.get("input") == "one":
                    assert self.server.release_sse.wait(4)
                text = DENIED if b"case-b" in payload else ALLOWED
                self.request.sendall(
                    frame({"type": "response.output_text.delta", "delta": text})
                )
                terminal = (
                    "response.done"
                    if envelope.get("input", "").startswith("done-")
                    else "response.completed"
                )
                self.request.sendall(
                    frame({"type": terminal, "response": document(text)})
                )
        elif head.split(b" ", 2)[1] in (
            b"/download",
            b"/v1/responses-assets/archive",
            b"/v1/messages/batches/test/results",
        ):
            self.request.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc"
            )
            if self.server.release_sse.wait(4):
                self.request.sendall(b"def")
        else:
            body = exact(self.request, int(headers[b"content-length"]))
            if b"wire-limit" in body:
                # Only the final framing byte exceeds the broker's 16 MiB retention limit.
                limit = 16 * 1024 * 1024
                end = b"\r\n0\r\n\r\n"
                size = limit + 1 - len(f"{limit - 1:x}\r\n".encode()) - len(end)
                payload = json.dumps(document(ALLOWED)).encode().ljust(size)
                self.request.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    + f"{size:x}\r\n".encode()
                    + payload
                    + end
                )
                return
            self.request.sendall(
                response_wire(DENIED if b"case-b" in body else ALLOWED)
            )


def compatible_completion(broker):
    with broker.connect("plain.invalid:80") as client:
        open_responses(client)
        websocket_send(client, b'{"type":"response.create","input":"done-case-a"}')
        assert json.loads(websocket_read(client)[1])["delta"] == ALLOWED
        assert json.loads(websocket_read(client)[1])["type"] == "response.done"
        websocket_send(client, b'{"type":"response.create","input":"done-case-b"}')
        opcode, data = websocket_read(client)
        assert opcode == 8 and REASON.encode() in data and DENIED.encode() not in data
    print(
        "PASS response.done completes both allowed and blocked turns on an open socket",
        flush=True,
    )


def observe_completed_exchanges(broker, endpoint):
    config = broker.request("GET", "/v1/hooks/config")
    config["harness_usage"]["enabled"] = True
    broker.request("PUT", "/v1/hooks/config", config)
    plugin = Plugin(endpoint, capabilities=["agent_response", "agent_events"])
    try:
        with concurrent.futures.ThreadPoolExecutor() as pool:
            for decision in ["allow", "block"]:
                client = pool.submit(
                    request, broker, b'{"model":"fixture","input":"audit-test"}'
                )
                frames = []
                for _ in range(3):
                    frame = read_frame(plugin.stream)
                    frames.append(frame)
                    if frame["type"] == "inspect_agent_response":
                        reply = {"action": decision}
                        if decision == "block":
                            reply["reason"] = REASON
                        write_frame(
                            plugin.stream,
                            {
                                "type": "inspect_response",
                                "request_id": frame["context"]["request_id"],
                                "decision": reply,
                            },
                        )
                assert client.result(timeout=5).startswith(
                    b"HTTP/1.1 200" if decision == "allow" else b"HTTP/1.1 403"
                )
                assert [f["type"] for f in frames] == [
                    "inspect_agent_response",
                    "agent_event",
                    "agent_event",
                ]
                events = [f["event"] for f in frames[1:]]
                assert [e["side"] for e in events] == ["request", "response"]
                assert [e["event_id"] for e in events] == [
                    e["event_id"] for e in frames[0]["context"]["events"]
                ]
        response = request(broker, b'{"model":"fixture","input":"wire-limit"}')
        assert response.startswith(b"HTTP/1.1 413") and ALLOWED.encode() not in response
        events = [read_frame(plugin.stream)["event"] for _ in range(2)]
        assert [e["side"] for e in events] == ["request", "response"]
        assert events[0]["conversation"]["entries"][0]["text"] == "wire-limit"
        assert events[1]["conversation"]["entries"][0]["text"] == ALLOWED
    finally:
        plugin.close()
    print(
        "PASS one audit event per side after both allowed and blocked decisions",
        flush=True,
    )


CONTINUE_INSTRUCTIONS = (
    "You are an agent in the Continue CLI. Use the tools.\n<env>\n"
    "Working directory: /home/dev/lantern\n</env>"
)


def continue_body_identity(broker, endpoint):
    """Recognize a gzip-encoded Continue CLI upload that has no client header."""
    body = gzip.compress(
        json.dumps(
            {
                "model": "fixture",
                "instructions": CONTINUE_INSTRUCTIONS,
                "input": [{"role": "user", "content": "continue-response"}],
            }
        ).encode(),
        mtime=0,
    )

    def send():
        with socket.create_connection(broker.address, timeout=12) as stream:
            stream.sendall(
                b"POST http://plain.invalid:80/v1/responses HTTP/1.1\r\n"
                b"Host: plain.invalid\r\nUser-Agent: OpenAI/JS 5.23.2\r\n"
                b"Content-Type: application/json\r\nContent-Encoding: gzip\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            return read_all(stream)

    plugin = Plugin(endpoint, capabilities=["agent_response", "agent_events"])
    try:
        with concurrent.futures.ThreadPoolExecutor() as pool:
            client = pool.submit(send)
            inspected = read_frame(plugin.stream)
            assert inspected["type"] == "inspect_agent_response", inspected
            write_frame(
                plugin.stream,
                {
                    "type": "inspect_response",
                    "request_id": inspected["context"]["request_id"],
                    "decision": {"action": "allow"},
                },
            )
            assert client.result(timeout=5).startswith(b"HTTP/1.1 200")
            events = [read_frame(plugin.stream)["event"] for _ in range(2)]
        for event in inspected["context"]["events"] + events:
            assert event["agent"]["name"] == "continue-cli", event["agent"]
            assert event["session_id"].startswith("flow-"), event["session_id"]
    finally:
        plugin.close()
    print(
        "PASS a compressed Continue CLI upload is recognized from its body for response inspection",
        flush=True,
    )


def parallel_responses(broker, endpoint):
    first_waiting, release = threading.Event(), threading.Event()
    observer = Plugin(endpoint, capabilities=["agent_events"])

    def inspect(ctx):
        lane = ctx.stream_id
        entries = {
            e.side: [v.text for v in e.conversation.entries]
            for e in ctx.events
            if e.conversation
        }
        assert entries == {
            "request": ["parallel-" + lane],
            "response": ["output-" + lane],
        }, entries
        if lane == "a":
            first_waiting.set()
            assert release.wait(4)
            return ResponseDecision.block(REASON)
        assert first_waiting.wait(3)
        return ResponseDecision.allow()

    inspector = BrokerPlugin(
        "parallel-trial", endpoint, on_agent_response=inspect, agent_events=False
    ).connect()
    with concurrent.futures.ThreadPoolExecutor() as pool:
        reader = pool.submit(next, inspector, None)
        try:
            with broker.connect("plain.invalid:80") as client:
                open_responses(client)
                for lane in ("a", "b"):
                    websocket_send(
                        client,
                        json.dumps(
                            {
                                "type": "response.create",
                                "stream_id": lane,
                                "input": "parallel-" + lane,
                            }
                        ).encode(),
                    )
                for kind in ("response.output_text.delta", "response.completed"):
                    opcode, payload = websocket_read(client)
                    msg = json.loads(payload)
                    assert opcode == 1 and (msg["stream_id"], msg["type"]) == (
                        "b",
                        kind,
                    )
                # Ordinary observation of both complete turns is independent of the held decision.
                events = [read_frame(observer.stream)["event"] for _ in range(4)]
                assert [
                    (e["side"], e["conversation"]["entries"][0]["text"]) for e in events
                ] == [
                    ("request", "parallel-a"),
                    ("response", "output-a"),
                    ("request", "parallel-b"),
                    ("response", "output-b"),
                ]
                release.set()
                opcode, data = websocket_read(client)
                assert (
                    opcode == 8 and REASON.encode() in data and b"output-a" not in data
                )
        finally:
            release.set()
            inspector.close_stream()
            observer.close()
            reader.result(timeout=5)
    print(
        "PASS independent named streams deliver the allowed response while the other decision waits",
        flush=True,
    )


def same_stream_order(broker, endpoint):
    plugin = Plugin(endpoint, capabilities=["agent_response"])
    try:
        with broker.connect("plain.invalid:80") as client:
            open_responses(client)
            for lane in ("a", "b"):
                websocket_send(
                    client,
                    json.dumps(
                        {"type": "response.create", "input": "fifo-" + lane}
                    ).encode(),
                )
            turns = {}
            for _ in range(2):
                ctx = read_frame(plugin.stream)["context"]
                turns[ctx["events"][0]["conversation"]["entries"][0]["text"]] = ctx[
                    "request_id"
                ]
            for lane, decision in (
                ("b", {"action": "block", "reason": REASON}),
                ("a", {"action": "allow"}),
            ):
                write_frame(
                    plugin.stream,
                    {
                        "type": "inspect_response",
                        "request_id": turns["fifo-" + lane],
                        "decision": decision,
                    },
                )
            opcode, data = websocket_read(client)
            assert opcode == 1 and json.loads(data)["response"] == document("fifo-a")
            opcode, data = websocket_read(client)
            assert (
                opcode == 8
                and int.from_bytes(data[:2], "big") == 1008
                and REASON.encode() in data
            )
    finally:
        plugin.close()
    print(
        "PASS reverse decisions on the default stream preserve delivery order before provider close",
        flush=True,
    )


def exercise(broker, endpoint, origin):
    observe_completed_exchanges(broker, endpoint)
    continue_body_identity(broker, endpoint)
    parallel_responses(broker, endpoint)
    same_stream_order(broker, endpoint)
    seen = []

    def inspect(context):
        entries = {
            event.side: [entry.text for entry in event.conversation.entries]
            for event in context.events
            if event.conversation
        }
        seen.append((context, entries))
        return (
            ResponseDecision.block(REASON)
            if DENIED in entries.get("response", [])
            else ResponseDecision.allow()
        )

    stream = BrokerPlugin(
        "trial-response-inspector",
        endpoint,
        on_agent_response=inspect,
        agent_events=False,
    ).connect()
    with concurrent.futures.ThreadPoolExecutor() as pool:
        reader = pool.submit(next, stream, None)
        try:
            for websocket in (False, True):
                for case, expected in [("case-a", ALLOWED), ("case-b", DENIED)]:
                    payload = json.dumps(
                        {"type": "response.create", "model": "fixture", "input": case}
                    ).encode()
                    if websocket:
                        with broker.connect("plain.invalid:80") as client:
                            open_responses(client)
                            websocket_send(client, payload)
                            opcode, data = websocket_read(client)
                            if expected == DENIED:
                                assert (
                                    opcode == 8
                                    and b"abyss-broker" in data
                                    and REASON.encode() in data
                                    and DENIED.encode() not in data
                                ), (opcode, data)
                            else:
                                assert (
                                    opcode == 1 and json.loads(data)["delta"] == ALLOWED
                                )
                                assert (
                                    json.loads(websocket_read(client)[1])["type"]
                                    == "response.completed"
                                )
                    else:
                        data = request(broker, payload)
                        if expected == DENIED:
                            assert (
                                data.startswith(b"HTTP/1.1 403")
                                and REASON.encode() in data
                                and b"abyss-broker" in data
                                and DENIED.encode() not in data
                            ), data
                        else:
                            assert data == response_wire(ALLOWED), data
                    context, entries = seen[-1]
                    assert (
                        expected in entries["response"] and case in entries["request"]
                    ), entries
                    assert context.path.endswith(
                        "/v1/responses"
                    ) and context.status == (101 if websocket else 200)
                    assert all(event.agent.name == "codex" for event in context.events)
                    print(
                        f"PASS {'WebSocket' if websocket else 'HTTP/1'} {case}: {entries}",
                        flush=True,
                    )
            assert len({ctx.request_id for ctx, _ in seen}) == len(seen) == 4
            # Two harmless requests may be written before the first reply. Both
            # completed turns must have their own callback and request entries.
            with broker.connect("plain.invalid:80") as client:
                open_responses(client)
                websocket_send(client, b'{"type":"session.update"}')
                assert (
                    json.loads(websocket_read(client)[1])["type"] == "session.updated"
                )
                for case in ("one", "case-b"):
                    websocket_send(
                        client,
                        json.dumps({"type": "response.create", "input": case}).encode(),
                    )
                origin.release_sse.set()
                assert json.loads(websocket_read(client)[1])["delta"] == ALLOWED
                assert (
                    json.loads(websocket_read(client)[1])["type"]
                    == "response.completed"
                )
                opcode, data = websocket_read(client)
                assert (
                    opcode == 8
                    and REASON.encode() in data
                    and DENIED.encode() not in data
                )
                origin.release_sse.clear()
                assert sorted(entries["request"] for _, entries in seen[4:]) == [
                    ["case-b"],
                    ["one"],
                ]
            print(
                "PASS consecutive WebSocket turns have independent callbacks",
                flush=True,
            )
            payload = b'{"model":"fixture","input":"case-a"}'
            assert request(broker, payload, path="/vendor/custom") == response_wire(
                ALLOWED
            )
            assert seen[-1][0].path == "/vendor/custom" and len(seen) == 7
            for path in (
                "/download",
                "/v1/responses-assets/archive",
                "/v1/messages/batches/test/results",
            ):
                with broker.connect("plain.invalid:80") as client:
                    client.sendall(
                        f"GET {path} HTTP/1.1\r\nHost: plain.invalid\r\nOriginator: codex_cli_rs\r\n\r\n".encode()
                    )
                    client.settimeout(2)
                    assert b"200 OK" in read_head(client)
                    assert exact(client, 3) == b"abc"
                    origin.release_sse.set()
                    assert exact(client, 3) == b"def"
                    origin.release_sse.clear()
            assert len(seen) == 7
            print(
                "PASS ordinary download streams immediately and JSON-only model route is inspected",
                flush=True,
            )
            compatible_completion(broker)
            assert [entries["request"] for _, entries in seen[-2:]] == [
                ["done-case-a"],
                ["done-case-b"],
            ]
        finally:
            broker.close()
            reader.result(timeout=5)


def main():
    origin, proxy = LocalServer(Origin), LocalServer(NextHop)
    tls_origin = LocalServer(Origin)
    proxy.tls_origin = tls_origin
    proxy.origin = origin
    try:
        with tempfile.TemporaryDirectory(prefix="abyss-response-") as tmp:
            directory = Path(tmp)
            broker = Broker(directory, proxy)
            try:
                exercise(
                    broker,
                    json.loads((directory / "startup.json").read_text())[
                        "plugin_endpoint"
                    ],
                    origin,
                )
            finally:
                if not broker.log.closed:
                    broker.close()
    finally:
        proxy.close()
        origin.close()
        tls_origin.close()


if __name__ == "__main__":
    main()
