"""Matrix contracts, native trace accounting and real CLI black-box checks."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.agent_e2e_ci.codex import CodexOrchestrator
from scripts.agent_e2e_ci.config import RuntimeConfig
from scripts.agent_e2e_ci.model import ContractError
from scripts.agent_e2e_ci.preflight import REQUIRED_CODEX_EXEC_OPTIONS, RunnerPreflight
from scripts.agent_e2e_ci.process import (
    CommandRunner,
    LoopbackHttpClient,
    OrchestrationError,
)
from scripts.agent_e2e_ci.stack import TestStack
from scripts.agent_matrix_ci.catalog import HARNESS_PROTOCOLS, MatrixCatalog
from scripts.agent_matrix_ci.cli import MatrixApplication, summarize
from scripts.agent_matrix_ci.clients import HeadlessClient
from scripts.agent_matrix_ci.transcript import Transcript
from scripts.agent_matrix_ci.verification import MatrixVerifier, SecretRedactor

ROOT = Path(__file__).resolve().parents[2]


def jsonl(*events: dict) -> str:
    return "\n".join(json.dumps(e) for e in events)


class CatalogTests(unittest.TestCase):
    def test_resource_names_fit_dns_and_certificate_limits(self):
        cases = MatrixCatalog().cases()
        identifiers = [c.resource_id("long_run_name_" * 20) for c in cases]
        self.assertEqual(len(set(identifiers)), len(cases))
        for identifier in identifiers:
            self.assertLessEqual(len("abyss-agent-e2e-postgres-" + identifier), 63)
            self.assertLessEqual(len("Abyss Agent E2E " + identifier), 64)
            self.assertRegex(identifier, r"^matrix-[a-f0-9]{24}$")
        self.assertNotEqual(
            cases[0].resource_id("attempt1"), cases[0].resource_id("attempt2")
        )

    def test_complete_supported_cross_product(self):
        cases = MatrixCatalog().cases()
        expected_secrets = {
            "openai": "CODEX_API_KEY",
            "anthropic": "CLAUDE_CODE_API_KEY",
            "deepseek": "ABYSS_E2E_DEEPSEEK_API_KEY",
            "glm": "ABYSS_E2E_GLM_API_KEY",
            "kimi": "ABYSS_E2E_KIMI_API_KEY",
            "qwen": "ABYSS_E2E_QWEN_API_KEY",
        }
        self.assertEqual(len(cases), 70)
        self.assertEqual(len({c.id for c in cases}), len(cases))
        self.assertEqual(len({(c.harness, c.provider) for c in cases}), 28)
        for c in cases:
            self.assertIn(c.protocol, HARNESS_PROTOCOLS[c.harness])
            self.assertNotIn(c.harness, ("claude-desktop", "dsh-tui", "dsh-web"))
            self.assertEqual(c.secret, expected_secrets[c.provider])
        self.assertEqual(
            {c.provider for c in cases if c.harness == "codex"},
            {"openai", "deepseek", "glm", "kimi", "qwen"},
        )
        self.assertEqual(
            {c.provider for c in cases if c.harness == "claude-code"},
            {"anthropic", "deepseek", "glm", "kimi", "qwen"},
        )

    def test_model_and_regional_endpoint_overrides(self):
        catalog = MatrixCatalog(
            '{"qwen":{"messages":["qwen-test-a","qwen-test-b"]}}',
            '{"qwen":{"messages":"https://coding.dashscope.aliyuncs.com/apps/anthropic/"}}',
        )
        cases = catalog.cases(provider="qwen", protocol="messages")
        self.assertEqual(len(cases), 8)
        self.assertEqual(cases[0].event_provider, "coding.dashscope.aliyuncs.com")
        self.assertFalse(cases[0].base_url.endswith("/"))
        self.assertEqual(len(catalog.cases(model="qwen-test-a")), 4)

    def test_invalid_or_empty_selections_never_succeed(self):
        for kwargs in (
            {"harness": "typo"},
            {"harness": "codex", "provider": "anthropic"},
            {"harness": "claude-code", "provider": "openai"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ContractError):
                MatrixCatalog().cases(**kwargs)
        for raw in (
            "[]",
            '{"typo":{}}',
            '{"openai":{"messages":["x"]}}',
            '{"openai":{"responses":[]}}',
            '{"openai":{"responses":["a","a"]}}',
            '{"openai":{"responses":["a\nb"]}}',
        ):
            with self.subTest(raw=raw), self.assertRaises(ContractError):
                MatrixCatalog(models=raw)

    def test_credentials_and_non_https_endpoints_rejected(self):
        for url in (
            "http://example.com",
            "https://user:secret@example.com",
            "https://example.com?k=secret",
            "https://example.com/#secret",
            "https://exam ple.com",
        ):
            with self.subTest(url=url), self.assertRaises(ContractError):
                MatrixCatalog(endpoints=json.dumps({"openai": {"responses": url}}))

    def test_gateways_keep_hostname(self):
        case = MatrixCatalog(
            endpoints='{"anthropic":{"messages":"https://relay.example/api"}}'
        ).cases(provider="anthropic")[0]
        self.assertEqual(case.event_provider, "relay.example")


class ClientTests(unittest.TestCase):
    def test_runtime_relay_routes_all_anthropic_clients_only(self):
        endpoint = "https://private-relay.example/anthropic/"
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root) / "workspace"
            workspace.mkdir()
            stack = SimpleNamespace(
                proxy_url="http://127.0.0.1:1234", ca_certificate=Path(root) / "ca.pem"
            )
            stack.ca_certificate.write_text("fixture-ca\n")
            for case in MatrixCatalog().cases():
                app = MatrixApplication(case, None, "fixture-key", endpoint=endpoint)
                with self.subTest(case=case.id):
                    self.assertEqual(app.planned_case, case)
                    if case.provider != "anthropic":
                        self.assertEqual(app.case, case)
                        self.assertFalse(app.endpoint_secrets)
                        continue
                    self.assertEqual(app.case.event_provider, "private-relay.example")
                    self.assertEqual(app.case.base_url, endpoint.rstrip("/"))
                    client = HeadlessClient(app.case, CommandRunner())
                    _, env = client.invocation(workspace, stack, "fixture-key")
                    if case.harness == "claude-code":
                        self.assertEqual(env["ANTHROPIC_BASE_URL"], app.case.base_url)
                    elif case.harness in ("hermes", "crush"):
                        config = json.loads(
                            (
                                Path(env["HOME"]) / "crush.json"
                                if case.harness == "crush"
                                else Path(env["HERMES_HOME"]) / "config.yaml"
                            ).read_text()
                        )
                        self.assertEqual(
                            config["providers"]["matrix"]["base_url"], app.case.base_url
                        )
                    else:
                        self.assertEqual(
                            client.dsh_patch()[-1]["config"]["baseURL"],
                            app.case.base_url,
                        )

    def test_runtime_relay_errors_are_redacted_and_keep_plan_identity(self):
        endpoint = "https://private-relay.example/anthropic"
        case = MatrixCatalog().cases(provider="anthropic")[0]
        with tempfile.TemporaryDirectory() as root:
            runtime = Path(root) / "runtime"
            config = SimpleNamespace(
                run_id="fixture",
                runtime_root=runtime,
                artifact_root=runtime / "artifacts",
            )
            app = MatrixApplication(case, config, "fixture-key", endpoint=endpoint)
            with (
                patch("scripts.agent_matrix_ci.cli.TestStack") as stack,
                patch.object(
                    HeadlessClient,
                    "preflight",
                    side_effect=OrchestrationError(
                        f"failed {endpoint}: private-relay.example fixture-key"
                    ),
                ),
                patch("sys.stdout", new_callable=io.StringIO) as output,
            ):
                stack.return_value.native_token = "fixture-native-token"
                self.assertEqual(app.run(), 1)
                self.assertEqual(
                    stack.call_args.kwargs["interception_hosts"],
                    ("private-relay.example",),
                )
                report = json.loads((config.artifact_root / "result.json").read_text())
                self.assertEqual(report["case"], case.as_dict())
                self.assertEqual(report["endpoint_source"], "CLAUDE_CODE_BASE_URL")
                self.assertEqual(summarize([case.as_dict()], config.artifact_root), 1)
                for secret in (endpoint, "private-relay.example", "fixture-key"):
                    self.assertNotIn(secret, json.dumps(report))
                    self.assertNotIn(secret, output.getvalue())

    def test_existing_codex_workflow_accepts_key_without_login(self):
        class Commands:
            def __init__(self):
                self.calls = []

            def run(self, args, **_kwargs):
                self.calls.append(args)
                return SimpleNamespace(
                    returncode=0,
                    stdout=" ".join(REQUIRED_CODEX_EXEC_OPTIONS),
                    stderr="",
                )

        commands = Commands()
        with (
            patch.dict(os.environ, {"CODEX_API_KEY": "fixture-key"}),
            patch(
                "scripts.agent_e2e_ci.preflight.platform.system", return_value="Linux"
            ),
            patch(
                "scripts.agent_e2e_ci.preflight.shutil.which", return_value="/bin/tool"
            ),
        ):
            RunnerPreflight(commands).run()
            args = CodexOrchestrator._api_provider_arguments()
            self.assertNotIn("fixture-key", json.dumps(args))
            self.assertIn("CODEX_API_KEY", json.dumps(args))
        self.assertNotIn(["codex", "login", "status"], commands.calls)
        with (
            patch.dict(os.environ, {"CODEX_API_KEY": ""}),
            self.assertRaises(OrchestrationError),
        ):
            CodexOrchestrator._api_provider_arguments()

    def test_every_invocation_uses_only_selected_key_and_temp_configuration(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.dict(
                os.environ,
                {
                    "ANTHROPIC_API_KEY": "unrelated-key",
                    "ALL_PROXY": "unrelated-proxy",
                    "NODE_OPTIONS": "untrusted-loader",
                },
            ),
        ):
            workspace = Path(root) / "workspace"
            workspace.mkdir()
            stack = SimpleNamespace(
                proxy_url="http://127.0.0.1:1234", ca_certificate=Path(root) / "ca.pem"
            )
            stack.ca_certificate.write_text("fixture-ca\n")
            for case in MatrixCatalog().cases():
                with self.subTest(case=case.id):
                    args, env = HeadlessClient(case, CommandRunner()).invocation(
                        workspace, stack, "fixture-key"
                    )
                    self.assertNotIn("fixture-key", json.dumps(args))
                    self.assertNotIn("unrelated-key", json.dumps(env))
                    self.assertNotIn("NODE_OPTIONS", env)
                    self.assertEqual(env["HTTPS_PROXY"], stack.proxy_url)
                    key_name = (
                        "ANTHROPIC_API_KEY"
                        if case.harness == "claude-code"
                        else "MATRIX_PROVIDER_KEY"
                    )
                    self.assertEqual(env[key_name], "fixture-key")
                    if case.harness == "deepseek-harness":
                        self.assertNotIn(
                            "fixture-key", (Path(root) / "dsh-patch.json").read_text()
                        )
                        self.assertIn(str(Path(root) / "dsh-home"), env.values())

    def test_native_messages_and_pi_routes_are_explicit(self):
        for case in MatrixCatalog().cases(harness="deepseek-harness"):
            entries = HeadlessClient(case, CommandRunner()).dsh_patch()
            settings = entries[-1]
            if case.protocol == "messages":
                self.assertEqual(settings["id"], "llm-deepseek")
                self.assertEqual(settings["config"]["baseURL"], case.base_url)
                self.assertEqual(
                    settings["config"].get("thinking"),
                    "disabled" if case.provider == "anthropic" else None,
                )
            else:
                provider = settings["config"]["providers"]["matrix"]
                self.assertEqual(
                    provider["api"],
                    "openai-responses"
                    if case.protocol == "responses"
                    else "openai-completions",
                )


class TranscriptTests(unittest.TestCase):
    def test_codex_retains_unavailable_fields(self):
        trace = Transcript.parse(
            "codex",
            jsonl(
                {"type": "thread.started", "thread_id": "s"},
                {
                    "type": "item.completed",
                    "item": {"type": "command_execution", "aggregated_output": "nonce"},
                },
                {
                    "type": "item.completed",
                    "item": {"type": "agent_message", "text": "answer"},
                },
                {
                    "type": "turn.completed",
                    "usage": {
                        "input_tokens": 10,
                        "cached_input_tokens": 3,
                        "output_tokens": 2,
                    },
                },
            ),
        )
        self.assertTrue(trace.completed)
        self.assertNotIn("cache_write_input_tokens", trace.usage[0])
        self.assertIn("nonce", trace.tool_outputs[0])

    def test_claude_uses_corrected_stream_usage_not_provisional_snapshot(self):
        trace = Transcript.parse(
            "claude-code",
            jsonl(
                {
                    "type": "stream_event",
                    "event": {
                        "type": "message_start",
                        "message": {
                            "usage": {
                                "input_tokens": 100,
                                "output_tokens": 1,
                                "cache_read_input_tokens": 0,
                            }
                        },
                    },
                },
                {"type": "assistant", "message": {"usage": {"input_tokens": 100}}},
                {
                    "type": "stream_event",
                    "event": {
                        "type": "message_delta",
                        "usage": {
                            "input_tokens": 5,
                            "cache_read_input_tokens": 90,
                            "output_tokens": 7,
                        },
                    },
                },
                {"type": "stream_event", "event": {"type": "message_stop"}},
                {
                    "type": "result",
                    "is_error": False,
                    "session_id": "s",
                    "result": "answer",
                },
            ),
        )
        self.assertEqual(
            trace.usage,
            [{"input_tokens": 95, "output_tokens": 7, "cached_input_tokens": 90}],
        )
        self.assertTrue(trace.completed)

    def test_messages_compatible_details_do_not_double_count_input(self):
        usage = Transcript.messages_usage(
            {
                "input_tokens": 100,
                "output_tokens": 7,
                "input_tokens_details": {"cached_tokens": 90},
            }
        )
        self.assertEqual(usage["input_tokens"], 100)
        self.assertEqual(usage["cached_input_tokens"], 90)

    def test_dsh_sums_steps_and_matches_tool_ids(self):
        trace = Transcript.parse(
            "deepseek-harness",
            jsonl(
                {"type": "session", "sessionId": "s"},
                {
                    "type": "tool_result",
                    "callId": "call-a",
                    "status": "completed",
                    "result": "nonce",
                },
                {
                    "type": "status",
                    "phase": "step_end",
                    "usage": {
                        "inputTokens": 5,
                        "cacheReadTokens": 90,
                        "outputTokens": 7,
                    },
                },
                {"type": "final", "text": "answer"},
            ),
        )
        self.assertEqual(trace.usage[0]["input_tokens"], 95)
        self.assertEqual(trace.call_ids, {"call-a"})
        self.assertNotIn("cache_write_input_tokens", trace.usage[0])

    def test_dsh_exact_total_preserves_input_when_retry_cache_buckets_are_absent(self):
        # DSH headless sums totalTokens across attempts, but omits a cache
        # bucket if any attempt did not report it (including a zero-token retry).
        trace = Transcript.parse(
            "deepseek-harness",
            jsonl(
                {
                    "type": "status",
                    "phase": "step_end",
                    "usage": {
                        "inputTokens": 28,
                        "outputTokens": 142,
                        "totalTokens": 5290,
                    },
                }
            ),
        )
        self.assertEqual(trace.usage, [{"input_tokens": 5148, "output_tokens": 142}])

    def test_dsh_exact_total_keeps_only_reported_cache_buckets(self):
        for caches in (
            {"cacheReadTokens": 90},
            {"cacheReadTokens": 90, "cacheWriteTokens": 5},
        ):
            with self.subTest(caches=caches):
                trace = Transcript.parse(
                    "deepseek-harness",
                    jsonl(
                        {
                            "type": "status",
                            "phase": "step_end",
                            "usage": {
                                "inputTokens": 5,
                                "outputTokens": 7,
                                "totalTokens": 107,
                                **caches,
                            },
                        }
                    ),
                )
                self.assertEqual(trace.usage[0]["input_tokens"], 100)
                self.assertEqual(trace.usage[0]["cached_input_tokens"], 90)
                self.assertEqual(
                    "cache_write_input_tokens" in trace.usage[0],
                    "cacheWriteTokens" in caches,
                )

    def test_dsh_invalid_or_inconsistent_totals_fail(self):
        for usage in (
            {"totalTokens": -1},
            {"totalTokens": True},
            {"totalTokens": 12.5},
            {"totalTokens": 6},
            {"totalTokens": 11},
            {"totalTokens": 101, "cacheReadTokens": 90},
            {"totalTokens": 108, "cacheReadTokens": 90, "cacheWriteTokens": 5},
        ):
            with self.subTest(usage=usage), self.assertRaises(ContractError):
                Transcript.parse(
                    "deepseek-harness",
                    jsonl(
                        {
                            "type": "status",
                            "phase": "step_end",
                            "usage": {"inputTokens": 5, "outputTokens": 7, **usage},
                        }
                    ),
                )

    def test_malformed_trace_and_counters_fail(self):
        for output in (
            "not-json",
            "[]",
            '{"type":"turn.completed","usage":{"input_tokens":-1}}',
        ):
            with self.subTest(output=output), self.assertRaises(ContractError):
                Transcript.parse("codex", output)


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.case = MatrixCatalog().cases(
            harness="codex", provider="openai", model="gpt-5.4-mini"
        )[0]
        self.native = Transcript(
            final_text="marker nonce",
            session_id="session",
            tool_outputs=["nonce"],
            usage=[{"input_tokens": 10, "output_tokens": 6, "cached_input_tokens": 4}],
            completed=True,
        )
        self.events = []
        for i in range(4):
            self.events.append(
                {
                    "event_id": str(i),
                    "event_type": "response" if i % 2 else "request",
                    "response_id": f"response-{i // 2}",
                    "agent": {"name": "codex", "version": "test"},
                    "llm": {"provider": "openai", "model": "gpt-5.4-mini"},
                    "session_id": "session",
                    "token_usage": {
                        "input_tokens": 3 if i % 2 == 0 else 0,
                        "cache_read_tokens": 2 if i % 2 == 0 else 0,
                        "output_tokens": 3 if i % 2 else 0,
                        "cache_write_tokens": 0,
                        "reasoning_tokens": 0,
                        "total_tokens": 3 if i % 2 else 5,
                    },
                    "conversation": {"completeness": "complete", "entries": []},
                    "purpose": None,
                }
            )
        self.events[1]["conversation"]["entries"] = [
            {"role": "tool_call", "text": "{}", "call_id": "call", "name": "read"}
        ]
        self.events[2]["conversation"]["entries"] = [
            {"role": "tool_result", "text": "nonce", "call_id": "call"}
        ]
        self.events[3]["conversation"]["entries"] = [
            {"role": "assistant", "text": "marker nonce"}
        ]

    def verify(self, events=None, **overrides):
        args = {
            "marker": "marker",
            "nonce": "nonce",
            "exit_code": 0,
            "timed_out": False,
            "healthy": True,
            "spool_empty": True,
        }
        args.update(overrides)
        return MatrixVerifier.verify(
            self.case, self.native, self.events if events is None else events, **args
        )

    def test_complete_trace_passes_exact_accounting(self):
        result = self.verify()
        self.assertEqual(result["status"], "pass", result["failed_checks"])
        self.assertEqual(
            result["usage"]["difference"],
            {"input_tokens": 0, "output_tokens": 0, "cached_input_tokens": 0},
        )

    def test_dsh_responses_compound_ids_compare_wire_component(self):
        self.case = MatrixCatalog().cases(
            harness="deepseek-harness",
            provider="openai",
            protocol="responses",
            model="gpt-5.4-mini",
        )[0]
        for event in self.events:
            event["agent"]["name"] = "deepseek-harness"
        self.native.call_ids = {"call|fc-item"}
        self.assertEqual(self.verify()["status"], "pass")
        self.native.call_ids = {"wrong-call|fc-item"}
        self.assertIn("native_tool_ids", self.verify()["failed_checks"])

    def test_observation_mutations_cannot_pass(self):
        for path, value in (
            (("token_usage", "input_tokens"), 100),
            (("agent", "name"), "other"),
            (("llm", "model"), "wrong"),
            (("session_id",), "wrong"),
            (("llm", "provider"), "wrong"),
        ):
            events = copy.deepcopy(self.events)
            target = events[0]
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path):
                self.assertEqual(self.verify(events)["status"], "fail")
        self.assertEqual(self.verify([])["status"], "fail")
        self.assertEqual(self.verify(self.events + [self.events[0]])["status"], "fail")

    def test_missing_grouped_identity_cannot_pass(self):
        for group, checks in (
            ("agent", {"harness_identity"}),
            ("llm", {"provider_identity", "model_identity"}),
        ):
            events = copy.deepcopy(self.events)
            del events[0][group]
            with self.subTest(group=group):
                self.assertTrue(checks <= set(self.verify(events)["failed_checks"]))

    def test_only_declared_prewarm_is_excluded_from_usage(self):
        warmup = copy.deepcopy(self.events[:2])
        for event in warmup:
            event["event_id"] += "-warmup"
            event["response_id"] = "warmup-response"
            event["purpose"] = "prewarm"
            event["conversation"]["entries"] = []
        events = self.events + warmup
        self.assertEqual(self.verify(events)["status"], "pass")
        for event in warmup:
            event["purpose"] = "compaction"
        self.assertIn("exact_usage", self.verify(events)["failed_checks"])

    def test_broken_tool_roundtrip_and_partial_capture_fail(self):
        events = copy.deepcopy(self.events)
        events[2]["conversation"]["entries"][0]["call_id"] = "wrong"
        self.assertIn("tool_roundtrip", self.verify(events)["failed_checks"])
        events[0]["conversation"]["completeness"] = "partial"
        self.assertIn("complete_conversation", self.verify(events)["failed_checks"])

    def test_failures_are_not_skips(self):
        for options in (
            {"exit_code": 1},
            {"timed_out": True},
            {"healthy": False},
            {"spool_empty": False},
        ):
            self.assertEqual(self.verify(**options)["status"], "fail")
        self.native.completed = False
        self.assertEqual(self.verify()["status"], "fail")


class MatrixBinaryTests(unittest.TestCase):
    def test_prebuilt_directory_selects_both_binaries_over_cargo_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = RuntimeConfig.from_environment()
            for prebuilt in (None, root / "endpoint"):
                stack = TestStack(
                    config, CommandRunner(), LoopbackHttpClient(), prebuilt_dir=prebuilt
                )
                try:
                    for target in ("relative", str(root / "absolute")):
                        with patch.dict(os.environ, CARGO_TARGET_DIR=target):
                            self.assertEqual(
                                stack.binary_dir,
                                prebuilt or config.repo_root / target / "debug",
                            )
                finally:
                    stack.stop()


class MatrixCliBlackboxTests(unittest.TestCase):
    def command(self, *args, env=None):
        environment = HeadlessClient.base_environment()
        environment.update(env or {})
        return subprocess.run(
            [sys.executable, "-m", "scripts.agent_matrix_ci", *args],
            cwd=ROOT,
            env=environment,
            check=False,
            text=True,
            capture_output=True,
            timeout=30,
        )

    def test_plan_and_invalid_filter(self):
        result = self.command(
            "plan",
            "--harness",
            "claude-code",
            env={"CLAUDE_CODE_BASE_URL": "https://private-relay.example/anthropic"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)["include"]), 6)
        self.assertNotIn("private-relay.example", result.stdout + result.stderr)
        self.assertNotEqual(self.command("plan", "--provider", "typo").returncode, 0)

    def test_missing_secret_creates_failure_artifact_without_tools_or_login(self):
        cases = [
            MatrixCatalog().cases()[0],
            MatrixCatalog().cases(provider="anthropic")[0],
        ]
        for case in cases:
            with self.subTest(case=case.id), tempfile.TemporaryDirectory() as root:
                runtime = Path(root) / "run"
                result = self.command(
                    "run",
                    "--case",
                    case.id,
                    env={
                        "ABYSS_AGENT_E2E_RUNTIME_ROOT": str(runtime),
                        "CLAUDE_CODE_BASE_URL": "https://api.anthropic.com",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads((runtime / "artifacts/result.json").read_text())
                self.assertEqual(report["status"], "error")
                self.assertEqual(report["case"], case.as_dict())
                self.assertIn(case.secret, report["error"])
                self.assertFalse((runtime / "ca").exists())

    def test_aggregate_requires_all_planned_cells(self):
        cases = [
            c.as_dict()
            for c in MatrixCatalog().cases(harness="claude-code", provider="anthropic")
        ]
        with tempfile.TemporaryDirectory() as root:
            env = {"ABYSS_E2E_EXPECTED_MATRIX": json.dumps({"include": cases})}
            self.assertEqual(
                self.command("summarize", "--results", root, env=env).returncode, 1
            )
            result_path = Path(root) / "result.json"
            for status, exit_code in (
                ("pass", 0),
                ("fail", 1),
                ("error", 1),
                ("skipped", 1),
            ):
                result_path.write_text(json.dumps({"case": cases[0], "status": status}))
                self.assertEqual(
                    self.command("summarize", "--results", root, env=env).returncode,
                    exit_code,
                )

    def test_batch_artifact_requires_an_exact_set_of_cell_reports(self):
        cases = [
            c.as_dict()
            for c in MatrixCatalog().cases(harness="codex", provider="deepseek")
        ]
        with tempfile.TemporaryDirectory() as root:
            env = {"ABYSS_E2E_EXPECTED_MATRIX": json.dumps({"include": cases})}

            def aggregate():
                return self.command("summarize", "--results", root, env=env).returncode

            for case in cases:
                path = Path(root) / "matrix-deepseek-1" / case["id"] / "artifacts"
                path.mkdir(parents=True)
                (path / "result.json").write_text(
                    json.dumps({"case": case, "status": "pass"})
                )
            self.assertEqual(aggregate(), 0)
            report = path / "result.json"
            duplicate = Path(root) / "result.json"
            duplicate.write_bytes(report.read_bytes())
            self.assertEqual(aggregate(), 2)
            duplicate.unlink()
            report.unlink()
            self.assertEqual(aggregate(), 1)

    def test_workflow_limits_credentials_and_keeps_other_cells_running(self):
        workflow = (ROOT / ".github/workflows/agent-model-matrix.yml").read_text()
        self.assertIn("fail-fast: false", workflow)
        self.assertIn("secrets[matrix.secret]", workflow)
        self.assertIn('.secret != "CLAUDE_CODE_API_KEY"', workflow)
        self.assertNotIn("CLAUDE_CODE_BASE_URL", workflow)
        self.assertIn("if: needs.plan.outputs.enabled == 'true'", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("login", workflow)
        self.assertNotIn("max-parallel:", workflow)
        self.assertIn("workflow_call:", workflow)
        self.assertNotIn("workflow_dispatch:", workflow)
        self.assertNotIn("concurrency:", workflow.split("\njobs:", 1)[0])
        self.assertNotIn("self-hosted", workflow)
        self.assertIn("uses: ./.github/actions/setup-rust", workflow)
        self.assertIn("cache-shared-key: agent-e2e", workflow)
        self.assertIn(
            "cargo build --locked --package abyss-broker --package abyss-delivery-plugin",
            workflow,
        )
        self.assertIn("pattern: matrix-*", workflow)
        workflow = (ROOT / ".github/workflows/agent-model-batch.yml").read_text()
        self.assertIn("secrets.provider-key", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("login", workflow)
        self.assertNotIn("self-hosted", workflow)
        self.assertIn("uses: actions/download-artifact@v4", workflow)
        self.assertIn("name: endpoint", workflow)
        self.assertIn("--prebuilt-dir", workflow)
        self.assertIn("cells/*/artifacts/result.json", workflow)
        self.assertIn("uses: ./.github/actions/setup-codex-sandbox", workflow)
        self.assertLess(
            workflow.index("uses: ./.github/actions/setup-codex-sandbox"),
            workflow.index("- name: Run real headless clients through Abyss"),
        )
        self.assertIn('npm install --prefix "$tools_dir"', workflow)
        self.assertNotIn("npm install -g", workflow)
        self.assertIn("@openai/codex@0.163.0", workflow)
        self.assertIn("@anthropic-ai/claude-code@2.1.206", workflow)
        self.assertIn("@deepseek-ai/dsh@0.2.0-rc.2", workflow)

    def test_harness_workflows_partition_the_complete_matrix(self):
        catalog = MatrixCatalog()
        planned_ids = []
        groups = (
            ("codex", "codex", 7),
            ("claude-code", "claude-code", 6),
            ("dsh", "deepseek-harness", 19),
            ("hermes", "hermes", 19),
            ("crush", "crush", 19),
        )
        for stem, harness, count in groups:
            with self.subTest(harness=harness):
                workflow = (
                    ROOT / f".github/workflows/{stem}-model-matrix.yml"
                ).read_text()
                self.assertIn("pull_request:", workflow)
                self.assertIn("workflow_dispatch:", workflow)
                self.assertNotIn("pull_request_target", workflow)
                self.assertIn(
                    "uses: ./.github/workflows/agent-model-matrix.yml", workflow
                )
                self.assertIn(f"harness: {harness}\n", workflow)
                self.assertIn("group: ${{ github.workflow }}-", workflow)
                self.assertIn("secrets: inherit", workflow)
                for field in ("provider", "protocol", "model"):
                    self.assertIn(f"{field}: ${{{{ inputs.{field} || '' }}}}", workflow)
                cases = catalog.cases(harness=harness)
                self.assertEqual(len(cases), count)
                planned_ids.extend(c.id for c in cases)
        self.assertCountEqual(planned_ids, [c.id for c in catalog.cases()])

    def test_secret_redaction_in_nested_artifacts(self):
        result = SecretRedactor("api-secret", "broker-secret").document(
            {"errors": ["failed api-secret", {"header": "broker-secret"}]}
        )
        self.assertNotIn("api-secret", result)
        self.assertNotIn("broker-secret", result)
        self.assertEqual(json.loads(result)["errors"][0], "failed [REDACTED]")
        escaped = 'secret"with\\escapes'
        self.assertEqual(
            json.loads(SecretRedactor(escaped).document({"key": escaped})),
            {"key": "[REDACTED]"},
        )


if __name__ == "__main__":
    unittest.main()
