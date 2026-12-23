"""Crush-only matrix planning, isolation and independent native evidence."""

from __future__ import annotations

import io
import json
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.agent_e2e_ci.model import ContractError
from scripts.agent_e2e_ci.process import CommandResult, CommandRunner
from scripts.agent_matrix_ci.catalog import MatrixCatalog
from scripts.agent_matrix_ci.cli import MatrixApplication
from scripts.agent_matrix_ci.clients import HeadlessClient
from scripts.agent_matrix_ci.crush import CrushClient, stream_usage
from scripts.agent_matrix_ci.crush_view import wait_for_title

ROOT = Path(__file__).resolve().parents[2]


def stream(*frames: dict) -> str:
    return "".join("data: " + json.dumps(frame) + "\n\n" for frame in frames)


class CrushMatrixTests(unittest.TestCase):
    def test_crush_only_plan_and_workflow(self):
        plan = subprocess.check_output(
            [
                sys.executable,
                "-m",
                "scripts.agent_matrix_ci",
                "plan",
                "--harness",
                "crush",
            ],
            cwd=ROOT,
            env=HeadlessClient.base_environment(),
            timeout=30,
            text=True,
        )
        cases = json.loads(plan)["include"]
        self.assertEqual({case["harness"] for case in cases}, {"crush"})
        self.assertEqual(len(cases), 19)
        live = [
            case
            for case in cases
            if case["secret"] != "CLAUDE_CODE_API_KEY" and case["provider"] != "glm"
        ]
        self.assertEqual(len(live), 15)
        self.assertEqual(
            {case["provider"] for case in live}, {"openai", "deepseek", "kimi", "qwen"}
        )
        workflows = ROOT / ".github/workflows"
        workflow = (workflows / "agent-model-batch.yml").read_text()
        self.assertIn("inputs.harness != 'crush'", workflow)
        self.assertIn("if: inputs.harness == 'crush'", workflow)
        self.assertIn("bash scripts/ci/install_crush.sh", workflow)
        self.assertIn("xxhash", workflow)
        installer = (ROOT / "scripts/ci/install_crush.sh").read_text()
        self.assertRegex(installer, r"digest=[0-9a-f]{64}\n")
        self.assertLess(
            installer.index("sha256sum --check"), installer.index("tar -xzf")
        )

    def test_config_both_roles_use_one_route_and_only_a_key_reference(self):
        for case in MatrixCatalog().cases(harness="crush"):
            with self.subTest(case=case.id), tempfile.TemporaryDirectory() as root:
                workspace = Path(root) / "workspace"
                workspace.mkdir()
                stack = SimpleNamespace(
                    proxy_url="http://127.0.0.1:1", ca_certificate="fixture"
                )
                args, env = HeadlessClient(case, CommandRunner()).invocation(
                    workspace, stack, "fixture-key"
                )
                self.assertEqual(args[:2], ["crush", "run"])
                self.assertIn("--debug", args)
                self.assertEqual(env["CRUSH_CLIENT_SERVER"], "false")
                if case.protocol == "chat":
                    self.assertEqual(env["GODEBUG"], "http2client=0")
                else:
                    self.assertNotIn("GODEBUG", env)
                self.assertEqual(env["MATRIX_PROVIDER_KEY"], "fixture-key")
                home = Path(env["HOME"])
                self.assertEqual(home.parent, workspace.parent)
                self.assertEqual(Path(args[-1]), home / "state")
                config = (home / "crush.json").read_text()
                self.assertNotIn("fixture-key", config)
                value = json.loads(config)
                self.assertTrue(value["options"]["disable_default_providers"])
                self.assertIn("bash", value["options"]["disabled_tools"])
                self.assertNotIn("view", value["options"]["disabled_tools"])
                hook = value["hooks"]["PreToolUse"][0]
                self.assertNotIn("matcher", hook)
                self.assertEqual(hook["on_error"], "deny")
                self.assertIn(
                    str(workspace / "probe.txt"), shlex.split(hook["command"])
                )
                provider = value["providers"]["matrix"]
                types = {
                    "responses": "openai",
                    "chat": "openai-compat",
                    "messages": "anthropic",
                }
                self.assertEqual(provider["type"], types[case.protocol])
                self.assertEqual(provider["base_url"], case.base_url)
                self.assertEqual(provider["api_key"], "$MATRIX_PROVIDER_KEY")
                for role in ("small", "large"):
                    self.assertEqual(
                        value["models"][role],
                        {"provider": "matrix", "model": case.model},
                    )

    def test_chat_and_responses_final_usage_including_title_limit(self):
        chat = stream(
            {"usage": None},
            {
                "usage": {
                    "prompt_tokens": 11,
                    "completion_tokens": 4,
                    "prompt_tokens_details": {"cached_tokens": 3},
                    "completion_tokens_details": {"reasoning_tokens": 2},
                }
            },
        )
        self.assertEqual(
            stream_usage("chat", chat),
            {
                "input_tokens": 11,
                "output_tokens": 4,
                "cached_input_tokens": 3,
                "reasoning_output_tokens": 2,
            },
        )
        for kind in ("response.completed", "response.incomplete"):
            usage = {"input_tokens": 20, "output_tokens": 40}
            body = stream(
                {"type": "response.created"},
                {"type": kind, "response": {"usage": usage}},
            )
            self.assertEqual(stream_usage("responses", body), usage)

    def test_messages_final_update_replaces_earlier_counters(self):
        start = {
            "type": "message_start",
            "message": {
                "usage": {
                    "input_tokens": 5,
                    "cache_read_input_tokens": 3,
                    "cache_creation_input_tokens": 2,
                    "output_tokens": 1,
                }
            },
        }
        delta = {
            "type": "message_delta",
            "usage": {"input_tokens": 4, "output_tokens": 7},
        }
        self.assertEqual(
            stream_usage("messages", stream(start, delta, {"type": "message_stop"})),
            {
                "input_tokens": 9,
                "output_tokens": 7,
                "cached_input_tokens": 3,
                "cache_write_input_tokens": 2,
            },
        )
        with self.assertRaises(ContractError):
            stream_usage("messages", stream(start, delta))

    def test_invalid_or_missing_native_usage_fails(self):
        for usage in (
            {},
            {"prompt_tokens": 1},
            {"prompt_tokens": 1, "completion_tokens": True},
        ):
            with self.subTest(usage=usage), self.assertRaises(ContractError):
                stream_usage("chat", stream({"usage": usage}))

    def test_hook_allows_only_this_fixture_before_waiting(self):
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root) / "test workspace"
            workspace.mkdir()
            probe = workspace / "probe.txt"
            probe.write_text("test")
            log = Path(root) / "crush.log"
            log.write_text(
                json.dumps({"msg": "Generated title with small model"}) + "\n"
            )
            command = [
                sys.executable,
                "-I",
                str(ROOT / "scripts/agent_matrix_ci/crush_view.py"),
                str(probe),
                str(log),
            ]

            def run_hook(payload):
                return subprocess.run(
                    command,
                    cwd=workspace,
                    input=payload,
                    check=False,
                    text=True,
                    capture_output=True,
                    timeout=5,
                )

            def view(path):
                return json.dumps(
                    {"tool_name": "view", "tool_input": {"file_path": path}}
                )

            for path in ("probe.txt", "./probe.txt", str(probe)):
                self.assertEqual(run_hook(view(path)).returncode, 0)
            log.unlink()
            for payload in (
                view("../probe.txt"),
                view(str(log)),
                view("crush.json"),
                view(None),
                '{"tool_name":"view","tool_input":{}}',
                "{}",
                "invalid input",
                '{"tool_name":"bash","tool_input":{"file_path":"probe.txt"}}',
                '{"tool_name":"view","tool_input":{"file_path":"probe.txt","FILE_PATH":"elsewhere"}}',
            ):
                with self.subTest(payload=payload):
                    result = run_hook(payload)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(
                        result.stderr.strip(), "Only view of probe.txt is allowed"
                    )
            probe.unlink()
            probe.symlink_to(Path(root) / "another-file")
            self.assertEqual(run_hook(view("probe.txt")).returncode, 2)

    def test_title_hook_waits_for_retry(self):
        with tempfile.TemporaryDirectory() as root:
            log = Path(root) / "crush.log"
            log.write_text(
                json.dumps(
                    {
                        "msg": "Title generation hit token limit with small model; trying next"
                    }
                )
                + "\n"
            )

            def finish(_):
                with log.open("a") as handle:
                    handle.write(
                        json.dumps({"msg": "Generated title with large model"}) + "\n"
                    )

            with patch(
                "scripts.agent_matrix_ci.crush_view.time.sleep", side_effect=finish
            ) as sleep:
                wait_for_title(log)
                sleep.assert_called_once()

    def test_auth_failures_do_not_publish_provider_diagnostics(self):
        case = MatrixCatalog().cases(harness="crush")[0]
        with tempfile.TemporaryDirectory() as root:
            config = SimpleNamespace(
                run_id="fixture",
                runtime_root=Path(root),
                artifact_root=Path(root) / "artifacts",
            )
            app = MatrixApplication(case, config, "fixture-key")
            failure = CommandResult(
                ("crush",), 1, "partial-key", "partial-key", 1, False
            )
            with (
                patch("scripts.agent_matrix_ci.cli.TestStack") as stack,
                patch.object(HeadlessClient, "preflight", return_value={}),
                patch.object(app, "_run_client", return_value=failure),
                patch.object(
                    CrushClient,
                    "transcript",
                    side_effect=ContractError("Crush provider HTTP 401"),
                ),
                patch("sys.stdout", new_callable=io.StringIO) as output,
            ):
                stack.return_value.native_token = "native"
                stack.return_value.broker_token = "broker"
                self.assertEqual(app.run(), 1)
                artifact = (config.artifact_root / "result.json").read_text()
                self.assertIn("HTTP 401", artifact)
                self.assertNotIn("partial-key", artifact + output.getvalue())

    def test_isolated_session_tool_and_each_response_are_required(self):
        case = MatrixCatalog().cases(harness="crush", protocol="chat")[0]
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root) / "workspace"
            state = Path(root) / "crush-home/state"
            (state / "logs").mkdir(parents=True)
            with closing(sqlite3.connect(state / "crush.db")) as db:
                db.executescript("""
                    CREATE TABLE sessions (id TEXT);
                    INSERT INTO sessions VALUES ('local-uuid');
                    CREATE TABLE messages (session_id TEXT, role TEXT, parts TEXT);
                """)
                db.executemany(
                    "INSERT INTO messages VALUES ('local-uuid', ?, ?)",
                    [
                        (
                            "tool",
                            json.dumps(
                                [
                                    {
                                        "type": "tool_result",
                                        "data": {
                                            "tool_call_id": "call-id",
                                            "name": "view",
                                            "content": "from file",
                                            "is_error": False,
                                        },
                                    }
                                ]
                            ),
                        ),
                        (
                            "assistant",
                            json.dumps(
                                [{"type": "finish", "data": {"reason": "end_turn"}}]
                            ),
                        ),
                    ],
                )
                db.commit()
            request = {"msg": "HTTP Request", "url": {"Path": "/v1/chat/completions"}}
            response = {
                "msg": "HTTP Response",
                "status_code": 200,
                "body_truncated": False,
                "body": stream(
                    {"usage": {"prompt_tokens": 120, "completion_tokens": 40}}
                ),
            }
            entries = [request, request, response, request, response, response]
            log = state / "logs/crush.log"

            def write(events):
                log.write_text("".join(json.dumps(event) + "\n" for event in events))

            with patch.object(
                CommandRunner,
                "run",
                return_value=SimpleNamespace(stdout="XXH3_1234567890abcdef  stdin"),
            ) as digest:
                client = CrushClient(case)
                write(entries)
                native = client.transcript(workspace, "reply\n")
                digest.assert_called_once_with(
                    ["xxhsum", "-H3"], input_text="local-uuid", timeout=10
                )
                self.assertTrue(native.completed)
                self.assertEqual(native.session_id, "1234567890abcdef")
                self.assertEqual(native.final_text, "reply")
                self.assertEqual(native.tool_outputs, ["from file"])
                self.assertEqual(native.call_ids, {"call-id"})
                self.assertEqual(len(native.usage), 3)
                write(
                    [
                        request,
                        {
                            "msg": "HTTP request failed",
                            "error": "private-provider-detail: EOF",
                        },
                        {"msg": "Error generating title with small model; trying next"},
                        request,
                        response,
                        {"msg": "Title generation hit token limit with large model"},
                    ]
                )
                with self.assertRaises(ContractError) as failure:
                    client.transcript(workspace, "reply")
                self.assertEqual(
                    str(failure.exception),
                    "missing Crush response evidence: requests=2 responses=1 "
                    "transport_errors={'eof': 1} title_limits=1 title_errors=1",
                )
                for bad in (
                    [],
                    entries[:-1],
                    [request, dict(response, body_truncated=True)],
                    [request, dict(response, status_code=401)],
                    [dict(request, url={"Path": "/responses"}), response],
                ):
                    write(bad)
                    with self.assertRaises(ContractError):
                        client.transcript(workspace, "reply")
