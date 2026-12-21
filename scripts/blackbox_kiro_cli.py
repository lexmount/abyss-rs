#!/usr/bin/env python3
"""Exercise Kiro's binary and Responses dialects through a real broker and plugin."""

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


RESPONSES_REPLY = (
    b'data: {"type":"response.output_text.delta","delta":"kiro "}\n\n'
    b'data: {"type":"response.output_text.delta","delta":"answer"}\n\n'
    b'data: {"type":"response.completed","response":{"id":"turn-2"}}\n\n'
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
        if b"/v1/responses" in head.split(b"\r\n", 1)[0]:
            reply, media_type = RESPONSES_REPLY, "text/event-stream"
        else:
            reply, media_type = REPLY, "application/vnd.amazon.eventstream"
        self.request.sendall(
            f"HTTP/1.1 200 OK\r\nContent-Type: {media_type}\r\n".encode()
            + f"Content-Length: {len(reply)}\r\nConnection: close\r\n\r\n".encode()
            + reply
        )


def send(broker, origin, source="KIRO_CLI", compressed=False, responses=False):
    prompt = "<session_context>\nclock\n</session_context>\n\nkiro prompt"
    if responses:
        path = "/v1/responses"
        headers = b"X-Amzn-Kiro-Origin: KIRO_CLI\r\nContent-Type: application/json\r\n"
        payload = {
            "origin": source,
            "model": "auto",
            "metadata": {
                "kiro:conversation_id": "child",
                "kiro:root_conversation_id": "c1",
            },
            "input": [
                {
                    "role": "user",
                    "content": prompt,
                }
            ],
        }
    else:
        path = "/"
        headers = (
            b"X-Amz-Target: AmazonCodeWhispererStreamingService.GenerateAssistantResponse\r\n"
            b"Content-Type: application/x-amz-json-1.0\r\n"
        )
        message = {"origin": source, "modelId": "auto", "content": prompt}
        state = {
            "currentMessage": {"userInputMessage": message},
            "conversationId": "child",
            "rootConversationId": "c1",
        }
        payload = {"conversationState": state}
    body = json.dumps(payload).encode()
    if compressed:
        body = gzip.compress(body)
    with socket.create_connection(broker.address, timeout=10) as stream:
        stream.sendall(
            f"POST http://{HOST}{path} HTTP/1.1\r\nHost: {HOST}\r\n".encode()
            + b"User-Agent: aws-sdk-rust/1.6.0 md/appVersion-3.13.0 app/AmazonQ-For-CLI\r\n"
            + headers
            + b"Authorization: Bearer fixture\r\n"
            + (b"Content-Encoding: gzip\r\n" if compressed else b"")
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        assert read_all(stream).split(b"\r\n\r\n", 1)[1] == (
            RESPONSES_REPLY if responses else REPLY
        )
        assert origin.bodies[-1] == body


def response_selection(broker, origin, endpoint):
    plugin = ResponsePlugin(endpoint, capabilities=["agent_response"])
    try:
        # These requests must pass without waiting for a response decision.
        for source in ["CLI", "AI_EDITOR"]:
            send(broker, origin, source)
            send(broker, origin, source, responses=True)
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


def checks(broker, origin, endpoint, responses):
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
            events = plugin.observe(
                lambda: send(broker, origin, responses=responses), 2
            )
            assert [event["side"] for event in events] == ["request", "response"]
            for event, role, text in zip(
                events, ["user", "assistant"], ["kiro prompt", "kiro answer"]
            ):
                assert event["agent"]["name"] == "kiro-cli"
                assert event["agent"]["version"] == "3.13.0"
                assert event["session_id"] == "c1" and event["response_id"] == (
                    "turn-2" if responses else "turn-1"
                )
                assert "Bearer fixture" not in json.dumps(event)
                entries = event["conversation"]["entries"]
                if role == "user":
                    assert entries[0]["role"] == "system"
                    assert entries[0]["text"] == ("clock" if retain else "")
                entry = entries[-1]
                assert entry["role"] == role
                assert entry["text"] == (text if retain else "")
                assert ("conversation_text" in event.get("omitted", [])) != retain
            if inspect:
                assert plugin.contexts[0]["harness"]["id"] == "kiro-cli"
                agent = plugin.contexts[0]["agent"]
                assert agent["model"] == "auto"
                assert agent["protocol"] == (
                    "openai_responses"
                    if responses
                    else "aws_generate_assistant_response"
                )
                assert [item["text"] for item in agent["conversation"]["entries"]] == [
                    "clock",
                    "kiro prompt",
                ]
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
                for responses in [False, True]:
                    checks(broker, origin, startup["plugin_endpoint"], responses)
                response_selection(broker, origin, startup["plugin_endpoint"])
            finally:
                broker.close()
    finally:
        proxy.close()
        origin.close()
    print("PASS: Kiro CLI relay, inspection, attribution and content omission")


if __name__ == "__main__":
    main()
