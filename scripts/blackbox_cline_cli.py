#!/usr/bin/env python3
"""Replay minimized Cline CLI tool traffic through the explicit proxy and plugin socket."""

import http.client
import json
import tempfile
from contextlib import ExitStack, closing
from functools import partial
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop
from blackbox_agent_parsing import Plugin

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cline-cli"
PATH = "/api/v1/chat/completions"


class RecordedProvider(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        case = self.server.case
        assert self.path == PATH and json.loads(body) == case["request"]
        for name, value in self.server.headers.items():
            assert self.headers[name] == value
        stream = (FIXTURES / case["response"]).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(stream)))
        self.end_headers()
        self.wfile.write(stream)

    def log_message(self, *_args):
        pass


def exchange(broker, case, headers):
    with closing(http.client.HTTPConnection(*broker.address, timeout=8)) as client:
        client.request(
            "POST", "http://plain.invalid" + PATH, json.dumps(case["request"]), headers
        )
        response = client.getresponse()
        assert response.status == 200
        assert response.read() == (FIXTURES / case["response"]).read_bytes()


def main():
    fixture = json.loads((FIXTURES / "session.json").read_text())
    headers = fixture["headers"]
    with ExitStack() as stack:
        origin = stack.enter_context(closing(LocalServer(RecordedProvider)))
        proxy = stack.enter_context(closing(LocalServer(NextHop)))
        proxy.origin = proxy.tls_origin = origin
        root = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="cline-cli-"))
        )
        broker = stack.enter_context(closing(Broker(root, proxy)))
        policy = broker.request("GET", "/v1/hooks/config")
        policy["harness_usage"]["enabled"] = True
        broker.request("PUT", "/v1/hooks/config", policy)
        endpoint = json.loads((root / "startup.json").read_text())["plugin_endpoint"]
        plugin = stack.enter_context(closing(Plugin(endpoint, False)))
        pairs = []
        for case in fixture["exchanges"]:
            origin.case, origin.headers = case, headers
            request, response = plugin.observe(
                partial(exchange, broker, case, headers), 2
            )
            for side, event in (("request", request), ("response", response)):
                assert event["side"] == side and event["agent"]["name"] == "cline-cli"
                assert event["agent"]["version"] == headers["x-client-version"]
                assert event["session_id"] == headers["x-task-id"]
                assert event["response_id"] == case["id"] and not event.get("turn_id")
                assert event["llm"]["model"] == case.get("model", fixture["model"])
            # Cline's gateway counts cache reads and writes inside prompt_tokens.
            usage = request["token_usage"]
            written = case.get("cache_write_tokens", 0)
            assert usage["total_tokens"] == case["prompt_tokens"]
            assert usage["cache_read_tokens"] == case["cached_tokens"]
            assert usage["cache_write_tokens"] == written
            assert usage["input_tokens"] == (
                case["prompt_tokens"] - case["cached_tokens"] - written
            )
            assert response["token_usage"]["output_tokens"] == case["completion_tokens"]
            pairs.append(
                (
                    request["conversation"]["entries"],
                    response["conversation"]["entries"],
                )
            )

        # The third exchange replays Cline's recorded api.cline.bot stream for
        # its gateway usage shape; the tool loop is the first two.
        first, followup = pairs[:2]
        assert any(
            e["role"] == "user" and fixture["prompt"] in e["text"] for e in first[0]
        )
        call = next(e for e in first[1] if e["role"] == "tool_call")
        assert call["name"] == fixture["tool"] and fixture["file"] in call["text"]
        result = next(e for e in followup[0] if e["role"] == "tool_result")
        assert (
            result["call_id"] == call["call_id"] and fixture["marker"] in result["text"]
        )
        assert any(
            e["role"] == "tool_call"
            and e["name"] == "submit_and_exit"
            and fixture["marker"] in e["text"]
            for e in followup[1]
        )


if __name__ == "__main__":
    main()
    print("PASS: Cline CLI native task, tool call/result and streaming usage")
