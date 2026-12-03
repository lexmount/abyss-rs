#!/usr/bin/env python3
"""Exercise a response-only Python SDK plugin through real HTTP and WebSocket relays."""

import base64
import concurrent.futures
import gzip
import hashlib
import json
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
            closing_trial = False
            waiting_for_detail = False
            while True:
                opcode, payload = websocket_read(self.request)
                if opcode in (9, 10):
                    if opcode == 10 and payload == b"beat":
                        self.server.heartbeat_pong.set()
                    continue
                if opcode != 1:
                    if closing_trial and opcode == 8:
                        self.server.early_close.set()
                    return
                assert not closing_trial, (
                    "the queued request reached upstream before close"
                )
                envelope = json.loads(payload)
                if envelope.get("input") == "wait-for-registration":
                    self.request.sendall(
                        frame({"type": "response.output_text.delta", "delta": ALLOWED})
                    )
                    # The proxy forwards this ping only after it has read the second create.
                    assert websocket_read(self.request)[0] == 9
                    self.server.queued_before_disconnect.set()
                    assert self.server.resume_after_disconnect.wait(10)
                    self.request.sendall(
                        frame(
                            {
                                "type": "response.completed",
                                "response": document(ALLOWED),
                            }
                        )
                    )
                    continue
                if envelope.get("input") == "wait-for-detail":
                    waiting_for_detail = True
                    self.server.detail_pending.set()
                    continue
                if waiting_for_detail:
                    assert envelope["type"] == "trial.detail"
                    waiting_for_detail = False
                if envelope.get("input") == "hold-until-close":
                    closing_trial = True
                    continue
                if envelope.get("type") == "session.update":
                    self.request.sendall(frame({"type": "session.updated"}))
                    continue
                if envelope.get("input") in ("one", "close-during-allow"):
                    assert self.server.release_sse.wait(4)
                    closing_trial = envelope.get("input") == "close-during-allow"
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
                if envelope.get("input", "").startswith("heartbeat-"):
                    # Data after the terminal frame must stay behind the held reply.
                    assert self.server.heartbeat_started.wait(3)
                    self.request.sendall(frame({"type": "session.updated"}) + b"\x89\x04beat")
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
                    + f"{size:x}\r\n".encode() + payload + end
                )
                return
            self.request.sendall(
                response_wire(DENIED if b"case-b" in body else ALLOWED)
            )


def queued_plugin_disconnect(broker, endpoint, origin):
    with broker.connect("plain.invalid:80") as client:
        open_responses(client)
        websocket_send(
            client, b'{"type":"response.create","input":"wait-for-registration"}'
        )
        assert json.loads(websocket_read(client)[1])["delta"] == ALLOWED
        plugin = BrokerPlugin(
            "temporary-inspector",
            endpoint,
            on_agent_response=lambda _: ResponseDecision.allow(),
            agent_events=False,
        ).connect()
        try:
            websocket_send(client, b'{"type":"response.create","input":"second"}')
            websocket_send(client, b"queued", opcode=9)
            assert origin.queued_before_disconnect.wait(3)
        finally:
            plugin.close_stream()
        # An independently completed model call proves that the next plan is empty.
        for _ in range(3):
            if request(broker, b'{"input":"probe"}') == response_wire(ALLOWED):
                break
        else:
            raise AssertionError("temporary plugin still participates in new calls")
        origin.resume_after_disconnect.set()
        opcode, data = websocket_read(client)
        while opcode == 10:
            opcode, data = websocket_read(client)
        assert opcode == 1 and json.loads(data)["type"] == "response.completed"
        opcode, data = websocket_read(client)
        assert opcode == 8 and b"inspection_unavailable" in data
    print("PASS queued create keeps its selected plugin through disconnect", flush=True)


def close_while_plugin_decides(broker, origin, endpoint):
    origin.early_close.clear()
    observer = Plugin(endpoint, capabilities=["agent_events"])
    try:
        with broker.connect("plain.invalid:80") as client:
            open_responses(client)
            websocket_send(
                client, b'{"type":"response.create","input":"close-during-allow"}'
            )
            websocket_send(client, b'{"type":"response.create","input":"queued"}')
            websocket_send(client, b"ready", opcode=9)
            assert websocket_read(client)[0] == 10
            origin.release_sse.set()
            assert origin.decision_started.wait(3)
            websocket_send(client, b"", opcode=8)
            assert origin.early_close.wait(3)
            records = [read_frame(observer.stream)["event"] for _ in range(2)]
            assert [e["side"] for e in records] == ["request", "response"]
            assert records[0]["conversation"]["entries"][0]["text"] == "close-during-allow"
            assert records[1]["conversation"]["entries"][0]["text"] == ALLOWED
    finally:
        origin.finish_decision.set()
        observer.close()
        origin.release_sse.clear()
    print(
        "PASS client close cancels queued inference while a plugin decides", flush=True
    )


def provider_heartbeat(broker, origin):
    for case in ("case-a", "case-b"):
        for event in (origin.heartbeat_started, origin.heartbeat_release, origin.heartbeat_pong):
            event.clear()
        with broker.connect("plain.invalid:80") as client:
            open_responses(client)
            websocket_send(client, json.dumps({"type": "response.create", "input": "heartbeat-" + case}).encode())
            try:
                assert websocket_read(client) == (9, b"beat"), "response data preceded the decision"
                websocket_send(client, b"beat", opcode=10)
                assert origin.heartbeat_pong.wait(2), "provider heartbeat stalled during decision"
            finally:
                origin.heartbeat_release.set()
            if case == "case-b":
                opcode, data = websocket_read(client)
                assert opcode == 8 and REASON.encode() in data
            else:
                for kind in ("response.output_text.delta", "response.completed", "session.updated"):
                    opcode, data = websocket_read(client)
                    assert opcode == 1 and json.loads(data)["type"] == kind
                websocket_send(client, b'{"type":"response.create","input":"again"}')
                assert json.loads(websocket_read(client)[1])["delta"] == ALLOWED
                assert json.loads(websocket_read(client)[1])["type"] == "response.completed"
    print("PASS provider heartbeat during inspection preserves ordered delivery and connection reuse", flush=True)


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


def queued_auxiliary_message(broker, origin):
    with broker.connect("plain.invalid:80") as client:
        open_responses(client)
        websocket_send(client, b'{"type":"response.create","input":"one"}')
        websocket_send(client, b'{"type":"response.create","input":"wait-for-detail"}')
        websocket_send(client, b'{"type":"trial.detail"}')
        # The first origin reply is gated, so the pong proves both data frames
        # reached the relay before either create can complete.
        websocket_send(client, b"ready", opcode=9)
        assert websocket_read(client)[0] == 10
        origin.release_sse.set()
        for _ in range(2):
            assert json.loads(websocket_read(client)[1])["delta"] == ALLOWED
            assert json.loads(websocket_read(client)[1])["type"] == "response.completed"
        origin.release_sse.clear()
    print(
        "PASS queued auxiliary data reaches its turn before the response terminates",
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
    print("PASS one audit event per side after both allowed and blocked decisions", flush=True)


def late_request_inspector(broker, endpoint, origin, seen):
    origin.detail_pending.clear()
    with broker.connect("plain.invalid:80") as client:
        open_responses(client)
        websocket_send(client, b'{"type":"response.create","input":"wait-for-detail"}')
        assert origin.detail_pending.wait(3)
        plugin = Plugin(endpoint, handler=lambda _: True)
        try:
            websocket_send(client, b'{"type":"trial.detail"}')
            assert json.loads(websocket_read(client)[1])["delta"] == ALLOWED
            assert json.loads(websocket_read(client)[1])["type"] == "response.completed"
            assert len(plugin.contexts) == 1
            context, entries = seen[-1]
            assert entries["request"] == ["wait-for-detail"]
            assert context.related_request_id is None
        finally:
            plugin.close()
    print("PASS a later auxiliary request ID does not replace a missing create ID", flush=True)


def exercise(broker, endpoint, origin):
    observe_completed_exchanges(broker, endpoint)
    queued_plugin_disconnect(broker, endpoint, origin)
    seen = []

    def inspect(context):
        entries = {
            event.side: [entry.text for entry in event.conversation.entries]
            for event in context.events
            if event.conversation
        }
        seen.append((context, entries))
        if any(text.startswith("heartbeat-") for text in entries.get("request", [])):
            origin.heartbeat_started.set()
            assert origin.heartbeat_release.wait(4)
        if "close-during-allow" in entries.get("request", []):
            origin.decision_started.set()
            assert origin.finish_decision.wait(5)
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
                assert [entries["request"] for _, entries in seen[4:]] == [
                    ["one"],
                    ["case-b"],
                ]
            print(
                "PASS consecutive WebSocket turns have independent callbacks",
                flush=True,
            )
            with broker.connect("plain.invalid:80") as client:
                open_responses(client)
                websocket_send(
                    client, b'{"type":"response.create","input":"hold-until-close"}'
                )
                websocket_send(client, b'{"type":"response.create","input":"queued"}')
                websocket_send(client, b"", opcode=8)
                assert origin.early_close.wait(3)
            print(
                "PASS client close reaches upstream while the next turn is queued",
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
            queued_auxiliary_message(broker, origin)
            assert [entries["request"] for _, entries in seen[-2:]] == [
                ["one"],
                ["wait-for-detail"],
            ]
            late_request_inspector(broker, endpoint, origin, seen)
            compatible_completion(broker)
            assert [entries["request"] for _, entries in seen[-2:]] == [
                ["done-case-a"],
                ["done-case-b"],
            ]
            provider_heartbeat(broker, origin)
            close_while_plugin_decides(broker, origin, endpoint)
            # A cancelled agent connection does not retire the plugin's IPC stream.
            assert request(broker, b'{"input":"case-b"}').startswith(b"HTTP/1.1 403")
            assert seen[-1][1]["request"] == ["case-b"]
        finally:
            broker.close()
            reader.result(timeout=5)


def main():
    origin, proxy = LocalServer(Origin), LocalServer(NextHop)
    origin.heartbeat_started = threading.Event()
    origin.heartbeat_release = threading.Event()
    origin.heartbeat_pong = threading.Event()
    origin.detail_pending = threading.Event()
    origin.early_close = threading.Event()
    origin.queued_before_disconnect = threading.Event()
    origin.resume_after_disconnect = threading.Event()
    origin.decision_started = threading.Event()
    origin.finish_decision = threading.Event()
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
