#!/usr/bin/env python3
"""Check real broker event delivery, permission boundaries and receiver authentication."""

import json
import os
import ssl
import subprocess
import sys
from contextlib import ExitStack, closing
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop
from blackbox_agent_parsing import Provider
from blackbox_request_blocking import request
from connector_plugin_fixture import ConnectorPlugin, check_backend_isolation

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdks/python"))
from abyss_sdk.plugin.framing import read_json_frame, write_json_frame
from abyss_sdk.plugin.transport import connect_plugin_transport


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        token = self.headers.get("Authorization")
        permitted = self.path != "/protected" or token == "Bearer connector-fixture"
        status = 204 if permitted else 401
        frame = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.received.put((self.path, token, status, frame))
        self.send_response(status)
        self.end_headers()

    def log_message(self, *args):
        pass


def control(plugin, body=None, *, expected=200, credential=None, path="/v1/connectors"):
    token = credential or json.loads(plugin.ready.read_text())["token"]
    context = ssl.create_default_context(
        cadata=json.loads(plugin.ready.read_text())["certificate_pem"]
    )
    conn = HTTPSConnection(plugin.api, context=context, timeout=30)
    try:
        conn.request(
            "GET" if body is None else "POST",
            path,
            body=json.dumps(body) if body is not None else None,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        response = conn.getresponse()
        data = response.read()
        assert response.status == expected, (response.status, expected, data)
        if expected == 200:
            assert b"connector-fixture" not in data
            return json.loads(data)
    finally:
        conn.close()


def emit(broker, marker):
    body = json.dumps({"model": "test-model", "input": marker}).encode()
    assert request(broker, body, b"Session-Id: connector-test\r\n").startswith(
        b"HTTP/1.1 200"
    )


def deliveries(receiver, expected, reference):
    rows = [receiver.received.get(timeout=8) for _ in range(len(expected) * 2)]
    for destination in expected:
        frames = [row[3] for row in rows if row[:3] == destination]
        assert [frame["type"] for frame in frames] == ["agent_event", "agent_event"]
        assert frames == reference
        events = [frame["event"] for frame in frames]
        assert [event["side"] for event in events] == ["request", "response"]
        for event in events:
            assert event["session_id"] == "connector-test"
            assert "auth_token" not in event
            assert not any(h.get("value") == "Bearer private" for h in event["headers"])


def windows_operator_rotation(plugin, saved):
    # Exercise the documented SYSTEM-to-operator provisioning and a subsequent
    # rotation using only disposable files and unassigned fixture account SIDs.
    directory = plugin.directory / "connector-control"
    previous_sid = None
    for rid in (1001, 1002):
        sid = f"S-1-5-21-123456789-123456789-123456789-{rid}"
        old_token = json.loads(plugin.ready.read_text())["token"]
        plugin.close()
        directory.rename(plugin.directory / f"retired-{rid}")
        plugin.restart(ABYSS_CONNECTOR_OPERATOR_SID=sid)
        control(plugin, credential=old_token, expected=401)
        assert control(plugin) == [saved]
        command = (
            "$ErrorActionPreference='Stop';"
            "$acl=[System.IO.File]::GetAccessControl($env:TEST_TOKEN_PATH);"
            "foreach ($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {"
            "if ($rule.AccessControlType -eq 'Allow' -and "
            "($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadData)) "
            "{ $rule.IdentityReference.Value } }"
        )
        readers = subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            env=dict(os.environ, TEST_TOKEN_PATH=str(plugin.ready)),
            text=True,
        ).splitlines()
        assert sid in readers and previous_sid not in readers
        previous_sid = sid


def check(broker, plugin, receiver):
    for method in ("GET", "POST"):
        with closing(HTTPConnection(broker.api, timeout=5)) as connection:
            connection.request(
                method,
                "/v1/connectors",
                headers={"Authorization": "Bearer " + broker.token},
            )
            assert connection.getresponse().status == 404, (
                "connector route unexpectedly exists on broker"
            )
    policy = broker.request("GET", "/v1/hooks/config")
    policy["harness_usage"]["enabled"] = True
    broker.request("PUT", "/v1/hooks/config", policy)
    base = f"https://localhost:{receiver.server_port}"
    control(plugin, credential=broker.token, expected=401)
    control(plugin, {"op": "add", "url": "http://localhost"}, expected=400)
    control(
        plugin,
        {"op": "add", "url": base, "callbacks": ["inspect_request"]},
        expected=422,
    )
    public = control(plugin, {"op": "add", "url": base + "/public"})[-1]
    assert public["callbacks"] == ["agent_event"] and not public["enabled"]
    for token in ("connector-fixture", "invalid"):
        control(
            plugin,
            {
                "op": "add",
                "url": base + "/protected",
                "auth": {"kind": "bearer", "token": token},
            },
        )
    for row in control(plugin):
        control(plugin, {"op": "set_enabled", "id": row["id"], "enabled": True})
    anonymous = ("/public", None, 204)
    valid = ("/protected", "Bearer connector-fixture", 204)
    invalid = ("/protected", "Bearer invalid", 401)
    endpoint = json.loads((broker.directory / "startup.json").read_text())[
        "plugin_endpoint"
    ]
    with closing(connect_plugin_transport(endpoint)) as local:
        write_json_frame(
            local,
            {
                "type": "plugin_hello",
                "plugin_id": "connector-reference",
                "protocol_version": 1,
                "capabilities": ["agent_events"],
            },
        )
        assert read_json_frame(local)["type"] == "broker_hello"
        for capture in (True, False):
            policy["harness_usage"]["config"]["content"]["conversation_text"] = capture
            broker.request("PUT", "/v1/hooks/config", policy)
            marker = "fixture-content-parity"
            emit(broker, marker)
            frames = [read_json_frame(local), read_json_frame(local)]
            assert (marker in json.dumps(frames)) == capture
            deliveries(receiver, [anonymous, valid, invalid], frames)
        control(plugin, {"op": "set_enabled", "id": public["id"], "enabled": False})
        emit(broker, "anonymous disabled")
        deliveries(
            receiver, [valid, invalid], [read_json_frame(local), read_json_frame(local)]
        )
    for row in control(plugin):
        if row["id"] != public["id"]:
            control(plugin, {"op": "delete", "id": row["id"]})
    plugin.restart()
    assert control(plugin) == [public]
    emit(broker, "disabled or deleted after restart")
    try:
        receiver.received.get(timeout=0.4)
    except Empty:
        pass
    else:
        raise AssertionError("disabled or deleted connector received an event")
    if os.name == "nt":
        windows_operator_rotation(plugin, public)
    control(plugin, {"op": "delete", "id": public["id"]})
    assert control(plugin) == []
    (broker.home / "connectors/registry.json").write_text("invalid json")
    try:
        plugin.restart()
    except RuntimeError:
        assert plugin.process.poll() != 0 and not plugin.ready.exists()
    else:
        raise AssertionError("corrupt registry must prevent connector startup")
    assert broker.request("GET", "/v1/proxy/status")["lifecycle"] == "running"
    emit(broker, "proxy still available")


def main():
    with ExitStack() as cleanup:
        directory = Path(cleanup.enter_context(TemporaryDirectory()))
        oauth = "--oauth" in sys.argv[1:]
        live = oauth or "--codex" in sys.argv[1:]
        handler = Provider
        if live:
            from connector_codex_fixture import ResponsesFixture, real_codex

            handler = ResponsesFixture
        origin, tls_origin, proxy = (
            LocalServer(handler),
            LocalServer(handler),
            LocalServer(NextHop),
        )
        for server in (origin, tls_origin, proxy):
            cleanup.callback(server.close)
        origin.bodies, origin.messages = [], []
        proxy.origin, proxy.tls_origin = origin, tls_origin
        cleanup.enter_context(
            patch.dict(
                os.environ, {"SSL_CERT_FILE": str(directory / "ca/abyss-root-ca.pem")}
            )
        )
        broker = Broker(directory, proxy, origin_sans="DNS:localhost")
        cleanup.callback(broker.close)
        receiver_type = Receiver
        if oauth:
            from connector_oauth_fixture import OAuthReceiver, authorize

            receiver_type = OAuthReceiver
        receiver = ThreadingHTTPServer(("127.0.0.1", 0), receiver_type)
        cleanup.callback(receiver.server_close)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(broker.origin_cert, directory / "origin.key")
        receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
        receiver.received = Queue()
        if oauth:
            receiver.public_events = Queue()
        Thread(target=receiver.serve_forever, daemon=True).start()
        cleanup.callback(receiver.shutdown)
        name = (
            "abyss-connector-plugin.exe"
            if os.name == "nt"
            else "abyss-connector-plugin"
        )
        exe = Path(
            os.environ.get(
                "ABYSS_CONNECTOR_BINARY",
                Path(__file__).resolve().parents[1] / "target/debug" / name,
            )
        )
        with ConnectorPlugin(
            exe,
            directory / "startup.json",
            dict(os.environ, ABYSS_HOME=str(broker.home)),
        ) as plugin:
            if live:
                row = authorize(plugin, broker, receiver, control) if oauth else None
                event_ids = real_codex(broker, plugin, receiver, control, row)
                if oauth:
                    assert receiver.generation == 1
                    assert {
                        receiver.public_events.get(timeout=10) for _ in event_ids
                    } == event_ids
                    records = json.loads(
                        (broker.home / "connectors/registry.json").read_text()
                    )
                    persisted = next(
                        record for record in records if record["id"] == row["id"]
                    )
                    assert persisted["oauth"]["refresh_token"] == "fixture-refresh-1"
                    print(
                        "PASS explicit anonymous and OAuth delivery of the same Codex events, no anonymous Authorization header, browser consent, PKCE, cancellation and persisted refresh"
                    )
                return
            check_backend_isolation(plugin, control)
            check(broker, plugin, receiver)
    print(
        "PASS: HTTPS event envelopes, capture boundary, auth, fan-out and management without backend delivery"
    )


if __name__ == "__main__":
    main()
