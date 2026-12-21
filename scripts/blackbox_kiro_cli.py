#!/usr/bin/env python3
"""Exercise Kiro's binary response framing through a real broker and plugin."""

import concurrent.futures
import gzip
import json
import socket
import socketserver
import struct
import tempfile
import zlib
from pathlib import Path

from blackbox_abyss_broker_upstream import (
    Broker,
    LocalServer,
    NextHop,
    read_all,
    read_head,
)
from blackbox_agent_parsing import Plugin
from blackbox_request_blocking import Plugin as ResponsePlugin
from blackbox_request_blocking import exact, read_frame

HOST = "runtime.us-east-1.kiro.dev"


def frame(kind, payload):
    headers = b""
    for name, value in [(b":message-type", b"event"), (b":event-type", kind)]:
        headers += bytes([len(name)]) + name + struct.pack(">BH", 7, len(value)) + value
    data = headers + json.dumps(payload).encode()
    prelude = struct.pack(">II", 16 + len(data), len(headers))
    message = prelude + struct.pack(">I", zlib.crc32(prelude)) + data
    return message + struct.pack(">I", zlib.crc32(message))


REPLY = (
    frame(b"assistantResponseEvent", {"content": "kiro "})
    + frame(b"meteringEvent", {"usage": 2})
    + frame(b"assistantResponseEvent", {"content": "answer"})
    + frame(b"messageMetadataEvent", {"utteranceId": "turn-1"})
)


class Provider(socketserver.BaseRequestHandler):
    def handle(self):
        head = read_head(self.request)
        size = next(
            int(line.split(b":", 1)[1])
            for line in head.lower().split(b"\r\n")
            if line.startswith(b"content-length:")
        )
        self.server.bodies.append(exact(self.request, size))
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.amazon.eventstream\r\n"
            + f"Content-Length: {len(REPLY)}\r\nConnection: close\r\n\r\n".encode()
            + REPLY
        )


def send(broker, origin, source="KIRO_CLI", compressed=False):
    message = {"origin": source, "modelId": "auto", "content": "kiro prompt"}
    state = {"currentMessage": {"userInputMessage": message}, "conversationId": "c1"}
    body = json.dumps({"conversationState": state}).encode()
    if compressed:
        body = gzip.compress(body)
    with socket.create_connection(broker.address, timeout=10) as stream:
        stream.sendall(
            f"POST http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\n".encode()
            + b"User-Agent: aws-sdk-rust/1.6.0 md/appVersion-3.13.0 app/AmazonQ-For-CLI\r\n"
            + b"X-Amz-Target: AmazonCodeWhispererStreamingService.GenerateAssistantResponse\r\n"
            + b"Content-Type: application/x-amz-json-1.0\r\nAuthorization: Bearer fixture\r\n"
            + (b"Content-Encoding: gzip\r\n" if compressed else b"")
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        assert read_all(stream).split(b"\r\n\r\n", 1)[1] == REPLY
        assert origin.bodies[-1] == body


def response_selection(broker, origin, endpoint):
    plugin = ResponsePlugin(endpoint, capabilities=["agent_response"])
    try:
        # These requests must pass without waiting for a response decision.
        for source in ["CLI", "AI_EDITOR"]:
            send(broker, origin, source)
        with concurrent.futures.ThreadPoolExecutor() as pool:
            client = pool.submit(send, broker, origin, compressed=True)
            frame = read_frame(plugin.stream)
            context = frame["context"]
            plugin.reply(context, True)
            client.result(timeout=5)
            assert frame["type"] == "inspect_agent_response"
            assert context["harness"] == "kiro-cli"
            assert [event["side"] for event in context["events"]] == [
                "request",
                "response",
            ]
    finally:
        plugin.close()


def checks(broker, origin, endpoint):
    policy = broker.request("GET", "/v1/hooks/config")
    usage = policy["harness_usage"]
    usage["enabled"] = True
    for inspect, retain in [(False, True), (True, True), (False, False)]:
        usage["config"]["harnesses"]["kiro-cli"] = {
            "content": {"conversation_text": retain}
        }
        broker.request("PUT", "/v1/hooks/config", policy)
        plugin = Plugin(endpoint, inspect)
        try:
            events = plugin.observe(lambda: send(broker, origin), 2)
            assert [event["side"] for event in events] == ["request", "response"]
            for event, role, text in zip(
                events, ["user", "assistant"], ["kiro prompt", "kiro answer"]
            ):
                assert event["agent"]["name"] == "kiro-cli"
                assert event["agent"]["version"] == "3.13.0"
                assert event["session_id"] == "c1" and event["response_id"] == "turn-1"
                assert "Bearer fixture" not in json.dumps(event)
                (entry,) = event["conversation"]["entries"]
                assert entry["role"] == role
                assert entry["text"] == (text if retain else "")
                assert ("conversation_text" in event.get("omitted", [])) != retain
            if inspect:
                assert plugin.contexts[0]["harness"]["id"] == "kiro-cli"
                assert plugin.contexts[0]["agent"]["model"] == "auto"
        finally:
            plugin.close()


def main():
    origin, proxy = LocalServer(Provider), LocalServer(NextHop)
    origin.bodies = []
    proxy.origin = proxy.tls_origin = origin
    proxy.plain_hosts = (HOST,)
    try:
        with tempfile.TemporaryDirectory(prefix="abyss-kiro-") as temporary:
            directory = Path(temporary)
            broker = Broker(directory, proxy)
            try:
                startup = json.loads((directory / "startup.json").read_text())
                checks(broker, origin, startup["plugin_endpoint"])
                response_selection(broker, origin, startup["plugin_endpoint"])
            finally:
                broker.close()
    finally:
        proxy.close()
        origin.close()
    print("PASS: Kiro CLI relay, inspection, attribution and content omission")


if __name__ == "__main__":
    main()
