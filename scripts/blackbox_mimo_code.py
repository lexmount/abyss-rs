#!/usr/bin/env python3
"""Replay a recorded MiMo Code session through the explicit proxy and plugin socket."""

import json
from pathlib import Path

from recorded_stream import chat_reply, check_reply, replay

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "crates/abyss-agent-hook/tests/fixtures/mimo_code/exchanges.jsonl"
)


def check(exchange, request, response):
    for side, event in (("request", request), ("response", response)):
        assert event["side"] == side
        assert event["agent"] == {"name": "mimo-code", "version": "0.1.18"}, event
        assert event["session_id"] == exchange["headers"]["x-session-affinity"]
    check_reply(chat_reply(exchange), request, response)
    sent = [m for m in exchange["request"]["messages"] if m["role"] == "tool"]
    assert [
        (e["call_id"], e["text"])
        for e in request["conversation"]["entries"]
        if e["role"] == "tool_result"
    ] == [(m["tool_call_id"], m["content"]) for m in sent]


def main():
    exchanges = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    with replay() as (observe, _, _, _):
        for exchange in exchanges:
            check(exchange, *observe(exchange))


if __name__ == "__main__":
    main()
    print("PASS: MiMo Code session, tool calls/results, replies and streaming usage")
