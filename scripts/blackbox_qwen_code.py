#!/usr/bin/env python3
"""Replay recorded Qwen Code sessions through the explicit proxy and plugin socket.

The fixture holds one resumed session per wire format. On Anthropic Messages the
CLI presents Claude Code's product, so a Claude Code request with the same body
is replayed as a control.
"""

import json
from pathlib import Path

from recorded_stream import chat_reply, check_reply, replay, chunks, send

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "crates/abyss-agent-hook/tests/fixtures/qwen_code/exchanges.jsonl"
)


def messages_reply(exchange):
    """Tool calls, text and (input, cached, output) tokens of a Messages stream."""
    blocks, usage = {}, {}
    for event in chunks(exchange):
        usage |= event.get("message", {}).get("usage", {}) | event.get("usage", {})
        if event["type"] == "content_block_start":
            blocks[event["index"]] = event["content_block"] | {"json": "", "said": ""}
        elif event["type"] == "content_block_delta":
            delta, block = event["delta"], blocks[event["index"]]
            block["json"] += delta.get("partial_json", "")
            block["said"] += delta.get("text", "")
    calls = [
        (b["id"], b["name"], json.loads(b["json"]))
        for b in blocks.values()
        if b["type"] == "tool_use"
    ]
    text = "".join(b["said"] for b in blocks.values())
    cached = usage.get("cache_read_input_tokens", 0)
    return calls, text, (usage["input_tokens"], cached, usage["output_tokens"])


def responses_reply(exchange):
    """Tool calls, text and (input, cached, output) tokens of a Responses stream."""
    done = next(e for e in chunks(exchange) if e["type"] == "response.completed")
    output, usage = done["response"]["output"], done["response"]["usage"]
    cached = usage["input_tokens_details"]["cached_tokens"]
    return (
        [
            (i["call_id"], i["name"], json.loads(i["arguments"]))
            for i in output
            if i["type"] == "function_call"
        ],
        "".join(
            part["text"]
            for i in output
            if i["type"] == "message"
            for part in i["content"]
        ),
        (usage["input_tokens"] - cached, cached, usage["output_tokens"]),
    )


REPLIES = {
    "/v1/chat/completions": chat_reply,
    "/v1/responses": responses_reply,
    "/v1/messages": messages_reply,
}


def session(exchange):
    """The session the CLI put in the request body, or the Messages fallback."""
    body = exchange["request"]
    if "metadata" in body:
        return body["metadata"]["sessionId"]
    if "prompt_cache_key" in body:
        return body["prompt_cache_key"].removeprefix("qwen-code:")
    return "anthropic-unattributed-plain-invalid"


def tool_results(exchange):
    """IDs of the tool results the CLI sent back, in order."""
    for message in exchange["request"].get("input", []):
        if message["type"] == "function_call_output":
            yield message["call_id"]
    for message in exchange["request"].get("messages", []):
        if message["role"] == "tool":
            yield message["tool_call_id"]
        elif isinstance(message["content"], list):
            for block in message["content"]:
                if block["type"] == "tool_result":
                    yield block["tool_use_id"]


def check(exchange, agent, request, response):
    for side, event in (("request", request), ("response", response)):
        assert event["side"] == side
        assert event["agent"] == agent, event["agent"]
        assert event["session_id"] == session(exchange), event["session_id"]
        assert event.get("turn_id") == exchange["request"].get("metadata", {}).get(
            "promptId"
        )
    check_reply(REPLIES[exchange["path"]](exchange), request, response)
    assert [
        e["call_id"]
        for e in request["conversation"]["entries"]
        if e["role"] == "tool_result"
    ] == list(tool_results(exchange))


def main():
    exchanges = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    assert {e["path"] for e in exchanges} == set(REPLIES)
    gateway = next(e for e in exchanges if e["path"] == "/v1/messages")
    claude = gateway | {
        "headers": gateway["headers"]
        | {"user-agent": "claude-cli/2.1.357 (external, cli)"}
    }
    qwen_code = {"name": "qwen-code", "version": "0.31.0"}
    claude_code = {"name": "claude-code", "version": "2.1.357"}
    with replay() as (observe, broker, origin, policy):
        for exchange in exchanges:
            check(exchange, qwen_code, *observe(exchange))
        check(claude, claude_code, *observe(claude))

        # A disabled Qwen Code is silent; it does not become Claude Code.
        harnesses = policy["harness_usage"]["config"]["harnesses"]
        harnesses.setdefault("qwen-code", {})["enabled"] = False
        broker.request("PUT", "/v1/hooks/config", policy)
        origin.exchange = gateway
        send(broker, gateway)
        # Any event of the disabled call would arrive before these two.
        check(claude, claude_code, *observe(claude))


if __name__ == "__main__":
    main()
    print("PASS: Qwen Code sessions, tools, replies and usage, apart from Claude Code")
