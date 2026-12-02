#!/usr/bin/env python3
"""Compare two recorded branches and an evidence gap on a real SQLite backend."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from query_backend_e2e import Scenario, require


def call(name, key):
    return {"role": "tool_call", "name": name, "call_id": key, "text": "{}"}


def events():
    # Two branches share the same user-only root. Each second request replays
    # its first tool call. The selected exchange ID identifies the branch.
    rows = []
    user = {"role": "user", "text": "check inventory and confirm order"}
    for index, (tip, parent, replay, output) in enumerate([
        ("root", None, [], [{"role": "assistant", "text": "Ready"}]),
        ("good-first", "root", [], [call("find", "a")]),
        ("bad-first", "root", [], [call("confirm", "b")]),
        ("good", "good-first", [call("find", "a")], [call("confirm", "c")]),
        ("bad", "bad-first", [call("confirm", "b")], [call("find", "d")]),
        ("gap", "good-first", [], None),
        ("dangling", "missing-parent", [call("find", "a")], [call("confirm", "g")]),
        ("inferred", None, [call("find", "a")], [call("confirm", "h")]),
        ("orphan", None, [{"role": "tool_result", "text": "unkeyed result"}], [call("find", "e"), call("confirm", "f")]),
        ("mixed", None, [{"role": "tool_result", "call_id": key, "text": "ok"} for key in ("a", "unobserved")],
         [call("confirm", "i")]),
        ("results", None, [{"role": "tool_result", "call_id": "a", "text": "ok"}], [call("confirm", "j")]),
    ]):
        for side, entries in [("request", [user, *replay]), ("response", output)]:
            event = {
                "event_id": f"{tip}-{side}", "response_id": tip,
                "previous_response_id": parent,
                "observed_at": f"2026-10-01T00:00:{index:02d}Z",
                "device": {"host_name": "trajectory-test", "platform": "linux", "os_version": "test"},
                "agent": {"name": "fixture", "version": "test"},
                "session_id": "inventory-trial", "event_type": side,
                "llm": {"provider": "openai", "model": "fixture"},
                "token_usage": dict.fromkeys(("input_tokens", "output_tokens", "cache_read_tokens",
                                              "cache_write_tokens", "reasoning_tokens", "total_tokens"), 0),
            }
            if entries is not None:
                event["conversation"] = {"entries": entries, "completeness": "complete"}
            rows.append(event)
    return rows


class TrajectoryScenario(Scenario):
    def verify(self):
        rows = events()
        require(self.http("/v1/agent-usage/events", {"events": rows})["accepted"] == len(rows), "seed")
        require(self.http("/v1/agent-usage/events", {"events": rows})["duplicates"] == len(rows), "retries")
        self.cli("profile", "add", "trial", "--endpoint", self.endpoint, "--auth", "bearer",
                 "--token-env", "QUERY_E2E_TOKEN")
        pk = self.cli("sessions", "list")["data"][0]["session_pk"]
        expected = self.directory / "expected.json"
        expected.write_text('["find", "confirm"]\n')
        for tip, status, code in [("good", "passed", 0), ("bad", "mismatch", 11),
                                  ("gap", "indeterminate", 12), ("root", "indeterminate", 12),
                                  ("orphan", "indeterminate", 12), ("dangling", "indeterminate", 12),
                                  ("inferred", "passed", 0), ("mixed", "indeterminate", 12),
                                  ("results", "passed", 0)]:
            proc = subprocess.run([self.query, "sessions", "check-trajectory", pk, "--branch", tip,
                                   "--expected", str(expected)], env=self.environment, capture_output=True,
                                  text=True, check=False, timeout=30)
            require(proc.returncode == code, f"{tip} exit {proc.returncode}, {proc.stderr}, {proc.stdout}")
            data = json.loads(proc.stdout)["data"]
            require(data["status"] == status and data["branch"] == tip, f"{tip} verdict")
            if tip in ("good", "inferred", "results"):
                require(data["steps"] == 2, "one call per emitted step")
            if tip in ("orphan", "dangling", "mixed"):
                event = self.cli("events", "get", data["event_pk"])["data"]
                require(event["event_id"] == f"{tip}-request", "link the request with missing ancestry")
            if tip == "bad":
                require(data["step"] == 1 and data["actual"] == "confirm" and data["expected"] == "find",
                        "identify first deviation")
                require(data["evidence_url"] == self.endpoint + "/v1/agent-usage/events/" + data["event_pk"],
                        "evidence URL")
                event = self.cli("events", "get", data["event_pk"])["data"]
                require(event["event_id"] == "bad-first-response" and
                        event["conversation"]["entries"][data["entry_index"]]["name"] == "confirm",
                        "evidence points to the actual recorded call")
            print(json.dumps(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--query", type=Path, required=True)
    parser.add_argument("--backend", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="query-trajectory-") as directory:
        TrajectoryScenario(args.query, args.backend, Path(directory)).run()


if __name__ == "__main__":
    main()
