#!/usr/bin/env python3
"""Check real broker event delivery, permission boundaries and receiver authentication."""

from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Empty, Queue
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop
from blackbox_agent_parsing import Provider
from blackbox_request_blocking import request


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


def control(broker, body=None, *, expected=200, credential=None):
    token = (
        credential
        or (broker.directory / "token.connectors/management.token").read_text()
    )
    conn = HTTPConnection(broker.api, timeout=5)
    try:
        conn.request(
            "GET" if body is None else "POST",
            "/v1/connectors",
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


def deliveries(receiver, expected):
    rows = [receiver.received.get(timeout=8) for _ in range(len(expected) * 2)]
    for destination in expected:
        frames = [row[3] for row in rows if row[:3] == destination]
        assert [frame["type"] for frame in frames] == ["agent_event", "agent_event"]
        events = [frame["event"] for frame in frames]
        assert [event["side"] for event in events] == ["request", "response"]
        for event in events:
            assert event["session_id"] == "connector-test"
            assert "auth_token" not in event
            assert not any(h.get("value") == "Bearer private" for h in event["headers"])
    if len(expected) > 1:
        # All subscribers receive exactly the same normalized event.
        for side in ("request", "response"):
            events = [r[3] for r in rows if r[3]["event"]["side"] == side]
            assert all(event == events[0] for event in events)


def check(broker, receiver):
    policy = broker.request("GET", "/v1/hooks/config")
    policy["harness_usage"]["enabled"] = True
    broker.request("PUT", "/v1/hooks/config", policy)
    base = f"https://localhost:{receiver.server_port}"
    control(broker, credential=broker.token, expected=401)
    control(broker, {"op": "add", "url": "http://localhost"}, expected=400)
    control(
        broker,
        {"op": "add", "url": base, "callbacks": ["inspect_request"]},
        expected=422,
    )
    public = control(broker, {"op": "add", "url": base + "/public"})[-1]
    assert public["callbacks"] == ["agent_event"] and not public["enabled"]
    for token in ("connector-fixture", "invalid"):
        control(
            broker,
            {
                "op": "add",
                "url": base + "/protected",
                "auth": {"kind": "bearer", "token": token},
            },
        )
    for row in control(broker):
        control(broker, {"op": "set_enabled", "id": row["id"], "enabled": True})
    anonymous = ("/public", None, 204)
    valid = ("/protected", "Bearer connector-fixture", 204)
    invalid = ("/protected", "Bearer invalid", 401)
    emit(broker, "all enabled")
    deliveries(receiver, [anonymous, valid, invalid])
    control(broker, {"op": "set_enabled", "id": public["id"], "enabled": False})
    emit(broker, "anonymous disabled")
    deliveries(receiver, [valid, invalid])
    control(broker, {"op": "delete", "id": public["id"]})
    for row in control(broker):
        control(broker, {"op": "delete", "id": row["id"]})
    emit(broker, "all deleted")
    try:
        receiver.received.get(timeout=0.4)
    except Empty:
        pass
    else:
        raise AssertionError("disabled or deleted connector received an event")
    assert control(broker) == []


def main():
    with ExitStack() as cleanup:
        directory = Path(cleanup.enter_context(TemporaryDirectory()))
        origin, tls_origin, proxy = (
            LocalServer(Provider),
            LocalServer(Provider),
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
        receiver = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        cleanup.callback(receiver.server_close)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(broker.origin_cert, directory / "origin.key")
        receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
        receiver.received = Queue()
        Thread(target=receiver.serve_forever, daemon=True).start()
        cleanup.callback(receiver.shutdown)
        check(broker, receiver)
    print(
        "PASS: HTTPS event envelopes, capture boundary, auth, fan-out, disable and delete"
    )


if __name__ == "__main__":
    main()
