#!/usr/bin/env python3
"""Replay recorded ZCode CLI sessions through the explicit proxy and plugin socket.

The fixture holds one resumed session per wire format. The desktop host sends the
same headers with another title, so a request with that title is replayed too.
"""

import hashlib
import json
from pathlib import Path

from recorded_stream import REPLIES, check_exchange, replay, send

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "crates/abyss-agent-hook/tests/fixtures/zcode_cli/exchanges.jsonl"
)

AGENT = {"name": "zcode-cli", "version": "0.18.4"}


def check(exchange, request, response, session_id):
    for side, event in (("request", request), ("response", response)):
        assert event["side"] == side
        assert event["agent"] == AGENT, event["agent"]
        assert event["session_id"] == session_id
        assert event["turn_id"] == exchange["headers"]["x-query-id"]
    check_exchange(exchange, request, response)


def main():
    exchanges = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    assert {e["path"] for e in exchanges} == set(REPLIES)
    desktop = exchanges[0] | {
        "headers": exchanges[0]["headers"] | {"x-title": "Z Code@electron"}
    }
    other = exchanges[0] | {
        "headers": exchanges[0]["headers"]
        | {"user-agent": "opencode/latest/1.19.4/cli"}
    }
    with replay() as (observe, broker, origin, policy):
        # An event of the unobserved call would arrive before the recorded ones.
        origin.exchange = desktop
        send(broker, desktop)
        for exchange in exchanges:
            check(exchange, *observe(exchange), exchange["headers"]["x-session-id"])

        # Keep the same recorded response while varying only request identity.
        messages = next(e for e in exchanges if e["path"] == "/v1/messages")
        headers = messages["headers"].copy()
        session = headers.pop("x-session-id")
        without_header = messages | {"headers": headers}
        check(without_header, *observe(without_header), session)
        body = messages["request"].copy()
        del body["metadata"]
        anonymous = messages | {"headers": headers, "request": body}
        wire = "\0".join(("POST", "plain.invalid", messages["path"], json.dumps(body)))
        fallback = "flow-" + hashlib.sha256(wire.encode()).hexdigest()[:16]
        check(anonymous, *observe(anonymous), fallback)

        # A disabled harness is silent. The other client's events would follow
        # any event of the disabled call.
        harnesses = policy["harness_usage"]["config"]["harnesses"]
        harnesses.setdefault("zcode-cli", {})["enabled"] = False
        broker.request("PUT", "/v1/hooks/config", policy)
        origin.exchange = exchanges[0]
        send(broker, exchanges[0])
        events = observe(other)
        assert [e["agent"]["name"] for e in events] == ["opencode"] * 2, events


if __name__ == "__main__":
    main()
    print(
        "PASS: ZCode CLI sessions, request-only fallback, turns, tools, replies, usage and capture switch"
    )
