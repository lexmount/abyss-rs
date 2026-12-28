"""Shared v1 action fixtures and callback input semantics."""

import json
import os
import socket
import struct
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from multiprocessing.connection import Listener
from pathlib import Path
from threading import Event

from abyss_sdk.plugin import (
    AgentEventStream,
    AgentRequestContext,
    BrokerPlugin,
    BrokerPluginError,
    ModifyAction,
    RequestDecision,
    ResponseDecision,
)

FIXTURES = Path(__file__).resolve().parents[3] / "specs/broker-plugin-protocol/v1/fixtures"


class InspectionTests(unittest.TestCase):
    def test_source_entry_preserves_script_and_module_shapes(self) -> None:
        for entry in [
            {"kind": "script", "path": "/opt/agent.js"},
            {"kind": "module", "runtime": "python", "name": "agent.main"},
        ]:
            value = json.loads((FIXTURES / "inspect-request.json").read_text())["context"]
            value["source_process"] = {
                "pid": 42,
                "pid_version": None,
                "name": None,
                "executable_path": None,
                "application_id": None,
                "entry_point": entry,
                "working_directory": None,
            }
            context = AgentRequestContext.from_dict(value)
            self.assertEqual(context.source_process.entry_point, entry)

    def test_actions_match_wire_contract_without_context_snapshot(self) -> None:
        expected = json.loads((FIXTURES / "inspect-response-modify.json").read_text())["decision"]
        decision = RequestDecision.modify(
            [
                ModifyAction.set_auth_token("fixture-token"),
                ModifyAction.set_auth_token("fixture-token", scheme="bearer"),
                ModifyAction.remove_auth_token(),
                ModifyAction.set_model("example-model"),
                ModifyAction.remove_model(),
            ]
        )
        self.assertEqual(decision.to_dict(), expected)
        self.assertNotIn("fixture-token", repr(decision))
        self.assertEqual(RequestDecision.allow().to_dict(), {"action": "allow"})
        self.assertEqual(
            RequestDecision.block("policy").to_dict(), {"action": "block", "reason": "policy"}
        )

    def test_falsey_callable_still_decides_requests(self) -> None:
        from abyss_sdk.plugin.framing import read_json_frame, write_json_frame
        from abyss_sdk.plugin.transport import SocketTransport

        class Policy:
            def __bool__(self):
                return False

            def __call__(self, context):
                return RequestDecision.block("policy")

        sender, receiver = socket.socketpair()
        with sender, receiver:
            sender.settimeout(2)
            peer = SocketTransport(sender)
            stream = AgentEventStream(SocketTransport(receiver), inspect=Policy())
            write_json_frame(peer, json.loads((FIXTURES / "inspect-request.json").read_text()))
            write_json_frame(peer, {"type": "broker_close", "code": 100, "reason": "done"})
            self.assertIsNone(next(stream, None))
            self.assertEqual(read_json_frame(peer)["decision"]["action"], "block")

    def test_invalid_request_parts_never_trigger_a_decision(self) -> None:
        from abyss_sdk.plugin.framing import write_json_frame
        from abyss_sdk.plugin.transport import SocketTransport

        calls = []

        def decide(context):
            calls.append(context.request_id)
            return RequestDecision.allow()

        bad_fields = {
            "numeric_id": {"request_id": 23},
            "no_path": {"path": None},
            "bad_headers": {"headers": 4},
            "bad_pair": {"headers": [["key", 1]]},
            "bad_ws": {"websocket": "false"},
            "bad_sequence": {"sequence": 0},
            "bad_harness": {"harness": {"id": "codex"}},
            "bad_source": {"source_process": {"pid": 1}},
            "bad_auth": {"auth_token_writable": "no"},
            "unexpected": {"unexpected": True},
        }
        for invalid in (
            *bad_fields,
            "request_id",
            "path",
            "utf16",
            "protocol",
            "attachments",
            "item_id",
            "call_id",
            "name",
            "position",
            "content_base64",
            "model",
            "extra",
            "number",
            "tools",
        ):
            value = json.loads((FIXTURES / "inspect-request.json").read_text())["context"]
            body = value["body"]["content"].encode()
            value["body"]["content"] = ""
            value["json"] = None
            agent, value["agent"] = value["agent"], None
            if invalid in bad_fields:
                value.update(bad_fields[invalid])
            elif invalid in ("request_id", "path"):
                del value[invalid]
            elif invalid == "number":
                body = b'{"x":NaN}'
            elif invalid == "tools":
                agent["tools"] = float("inf")
            elif invalid == "extra":
                agent["extra"] = True
            elif invalid == "protocol":
                agent["protocol"] = None
            elif invalid in ("item_id", "name", "call_id"):
                agent["conversation"]["entries"][0][invalid] = None
            elif invalid in ("content_base64", "position"):
                attachment = {
                    "position": 0,
                    "media_type": "image/png",
                    "byte_size": 1,
                    "sha256": "test",
                }
                attachment[invalid] = 2**32 if invalid == "position" else None
                agent["attachments"] = [attachment]
            elif invalid == "attachments":
                agent["attachments"] = {}
            elif invalid == "model":
                agent["model"] = 5
            projection = json.dumps(agent).encode("utf-16" if invalid == "utf16" else "utf-8")
            sender, receiver = socket.socketpair()
            with sender, receiver:
                receiver.settimeout(2)
                stream = AgentEventStream(SocketTransport(receiver), inspect=decide)
                write_json_frame(
                    SocketTransport(sender),
                    {"type": "inspect_request_stream", "parse_json": True, "context": value},
                )
                for part in (body, projection):
                    sender.sendall(struct.pack(">I", len(part)) + part)
                with self.assertRaises(BrokerPluginError):
                    next(stream)
                self.assertFalse(calls)

    def test_context_exposes_token_without_including_it_in_repr(self) -> None:
        value = json.loads((FIXTURES / "inspect-request.json").read_text())["context"]
        value["auth_token"] = "private-credential"
        context = AgentRequestContext.from_dict(value)
        self.assertEqual(context.auth_token, "private-credential")
        self.assertNotIn("private-credential", repr(context))
        with self.assertRaises(FrozenInstanceError):
            context.auth_token = "changed"

    @unittest.skipUnless(os.name == "nt", "requires a Windows Named Pipe")
    def test_response_callback_writes_while_the_pipe_reader_waits(self) -> None:
        from uuid import uuid4

        fixture = json.loads((FIXTURES / "inspect-agent-response.json").read_text())
        endpoint = rf"\\.\pipe\abyss-response-{uuid4()}"
        release = Event()

        def decide(ctx):
            if ctx.stream_id == "a" and not release.wait(5):
                raise TimeoutError("second decision did not reach the broker")
            return ResponseDecision.allow()

        def send(pipe, message):
            payload = json.dumps(message).encode()
            pipe.send_bytes(struct.pack(">I", len(payload)) + payload)

        with Listener(endpoint, family="AF_PIPE") as server, ThreadPoolExecutor() as pool:
            client = BrokerPlugin(
                "pipe-inspection", endpoint, on_agent_response=decide, agent_events=False
            )
            session = pool.submit(client.run)
            with server.accept() as pipe:
                self.assertEqual(json.loads(pipe.recv_bytes()[4:])["type"], "plugin_hello")
                send(pipe, {"type": "broker_hello", "protocol_version": 1})
                for stream in ["a", "b"]:
                    fixture["context"].update(request_id=stream, stream_id=stream)
                    send(pipe, fixture)
                try:
                    self.assertTrue(pipe.poll(5), "waiting for input must leave the pipe writable")
                    self.assertEqual(json.loads(pipe.recv_bytes()[4:])["request_id"], "b")
                finally:
                    release.set()
                self.assertTrue(pipe.poll(5))
                self.assertEqual(json.loads(pipe.recv_bytes()[4:])["request_id"], "a")
                send(pipe, {"type": "broker_close", "code": 100, "reason": "done"})
                self.assertEqual(session.result(timeout=5).code, 100)
