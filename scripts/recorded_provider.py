"""Replay recorded model exchanges and decode the streamed Chat reply for tests."""

import http.client
import json
from contextlib import closing
from http.server import BaseHTTPRequestHandler


class RecordedProvider(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        exchange = self.server.exchange
        assert self.path == exchange["path"]
        assert json.loads(body) == exchange["request"]
        for name, value in exchange["headers"].items():
            assert self.headers[name] == value
        stream = exchange["response"].encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(stream)))
        self.end_headers()
        self.wfile.write(stream)

    def log_message(self, *_args):
        pass


def send(broker, exchange):
    with closing(http.client.HTTPConnection(*broker.address, timeout=8)) as client:
        client.request(
            "POST",
            "http://plain.invalid" + exchange["path"],
            json.dumps(exchange["request"]),
            exchange["headers"],
        )
        response = client.getresponse()
        assert response.status == 200
        assert response.read() == exchange["response"].encode()


def chunks(exchange):
    for line in exchange["response"].splitlines():
        if line.startswith("data: {"):
            yield json.loads(line.removeprefix("data: "))


def recorded_chat_reply(exchange):
    """Tool calls, text and raw provider usage of a Chat stream."""
    calls, text, usage = {}, "", {}
    for chunk in chunks(exchange):
        usage = chunk.get("usage") or usage
        for choice in chunk["choices"]:
            text += choice["delta"].get("content") or ""
            for part in choice["delta"].get("tool_calls", []):
                call = calls.setdefault(part["index"], {"arguments": ""})
                call["id"] = part.get("id", call.get("id"))
                call["name"] = part["function"].get("name", call.get("name"))
                call["arguments"] += part["function"].get("arguments", "")
    return (
        [(c["id"], c["name"], json.loads(c["arguments"])) for c in calls.values()],
        text,
        usage,
    )
