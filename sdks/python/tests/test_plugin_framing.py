"""Plugin frame boundaries shared by every SDK."""

import json
import socket
import struct
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from abyss_sdk.plugin import BrokerPluginError
from abyss_sdk.plugin.framing import read_json_frame, write_json_frame
from abyss_sdk.plugin.transport import SocketTransport

FIXTURE = (
    Path(__file__).resolve().parents[3]
    / "specs/broker-plugin-protocol/v1/fixtures/inspect-request.json"
)


class PluginFramingTests(unittest.TestCase):
    def test_v1_frame_above_former_limit(self) -> None:
        sender, receiver = socket.socketpair()
        with sender, receiver, ThreadPoolExecutor(max_workers=1) as executor:
            sender.settimeout(10)
            receiver.settimeout(10)
            text = "x" * (16 * 1024 * 1024 + 1)
            writing = executor.submit(write_json_frame, SocketTransport(sender), {"text": text})
            self.assertEqual(read_json_frame(SocketTransport(receiver)), {"text": text})
            writing.result(timeout=10)

    def test_rejects_above_64_mib_without_reading_body(self) -> None:
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.settimeout(2)
            sender.sendall(struct.pack(">I", 64 * 1024 * 1024 + 1))
            with self.assertRaisesRegex(BrokerPluginError, "exceeds maximum 67108864"):
                read_json_frame(SocketTransport(receiver))

    def test_request_inspector_rejects_above_256_mib_before_reading_body(self) -> None:
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.settimeout(2)
            sender.sendall(struct.pack(">I", 256 * 1024 * 1024 + 1))
            with self.assertRaisesRegex(BrokerPluginError, "exceeds maximum 268435456"):
                read_json_frame(SocketTransport(receiver), large_requests=True)

    def test_mixed_subscriptions_only_extend_request_frames(self) -> None:
        sender, receiver = socket.socketpair()
        with sender, receiver, patch("abyss_sdk.plugin.framing.MAX_JSON_FRAME_BYTES", 16):
            for kind in ("agent_event", "inspect_agent_response", "broker_close"):
                payload = ('{"type":"' + kind + '"}').encode()
                sender.sendall(struct.pack(">I", len(payload)) + payload)
                with self.assertRaisesRegex(BrokerPluginError, "only inspect_request"):
                    read_json_frame(SocketTransport(receiver), large_requests=True)

    def test_request_stream_survives_adjacent_frames(self) -> None:
        sender, receiver = socket.socketpair()
        with sender, receiver:
            self._request_metadata(sender)
            body = b' {"input":"hello"}\n'
            sender.sendall(struct.pack(">I", len(body)) + body)
            agent = json.loads(FIXTURE.read_text())["context"]["agent"]
            write_json_frame(SocketTransport(sender), agent)
            write_json_frame(SocketTransport(sender), {"type": "broker_close"})
            stream = SocketTransport(receiver)
            message = read_json_frame(stream, large_requests=True)
            self.assertEqual(message["type"], "inspect_request")
            context = message["context"]
            self.assertEqual(context["body"]["content"].encode(), body)
            self.assertEqual(context["json"], {"input": "hello"})
            self.assertEqual(context["agent"], agent)
            self.assertEqual(read_json_frame(stream), {"type": "broker_close"})

    def test_invalid_request_parts(self) -> None:
        for parts, enabled in (
            (b"", False),
            (struct.pack(">I", 512_000_001), True),
            (struct.pack(">I", 2) + b"{}" + struct.pack(">I", 528_000_001), True),
            (
                struct.pack(">I", 2) + b"{}" + struct.pack(">I", 23) + b'{"type":"broker_close"}',
                True,
            ),
            (struct.pack(">I", 2) + b"{}", True),
            (struct.pack(">I", 1) + b"\xff", True),
        ):
            sender, receiver = socket.socketpair()
            with sender, receiver:
                self._request_metadata(sender)
                sender.sendall(parts)
                sender.shutdown(socket.SHUT_WR)
                with self.assertRaises(BrokerPluginError):
                    read_json_frame(SocketTransport(receiver), large_requests=enabled)

    @staticmethod
    def _request_metadata(sender: socket.socket) -> None:
        value = json.loads(FIXTURE.read_text())["context"]
        value.update(body={"encoding": "utf8", "content": ""}, json=None, agent=None)
        write_json_frame(
            SocketTransport(sender),
            {"type": "inspect_request_stream", "parse_json": True, "context": value},
        )
