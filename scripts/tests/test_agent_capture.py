"""Unit tests for Agent plaintext capture rules and runtime helpers."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from typing import Sequence

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from agent_capture import cli, model, runtime, store, system_proxy  # noqa: E402


class FakeRunner:
    """Record networksetup calls and answer from a fixed table."""

    def __init__(self, responses: dict[tuple[str, ...], str]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, command: Sequence[str]) -> str:
        key = tuple(command)
        self.calls.append(key)
        if key not in self.responses:
            if any(part.startswith("-set") for part in key):
                return ""
            raise AssertionError(f"unexpected command: {key}")
        return self.responses[key]


def _proxy_text(
    enabled: bool = False,
    server: str = "",
    port: str = "",
    authenticated: bool = False,
) -> str:
    return (
        f"Enabled: {'Yes' if enabled else 'No'}\n"
        f"Server: {server}\n"
        f"Port: {port}\n"
        f"Authenticated Proxy Enabled: {1 if authenticated else 0}\n"
    )


def _wifi_runner(
    web: str | None = None,
    secure: str | None = None,
    auto: str | None = None,
) -> FakeRunner:
    return FakeRunner(
        {
            ("networksetup", "-listallnetworkservices"): (
                "An asterisk (*) denotes that a network service is disabled.\n"
                "Wi-Fi\nThunderbolt Bridge\n"
            ),
            ("networksetup", "-listnetworkserviceorder"): (
                "(1) Wi-Fi\n"
                "(Hardware Port: Wi-Fi, Device: en0)\n\n"
                "(2) Thunderbolt Bridge\n"
                "(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n"
            ),
            ("route", "-n", "get", "default"): (
                "route to: default\ndestination: default\ngateway: 192.168.1.1\n"
                "interface: en0\n"
            ),
            ("networksetup", "-getwebproxy", "Wi-Fi"): web or _proxy_text(),
            ("networksetup", "-getsecurewebproxy", "Wi-Fi"): secure or _proxy_text(),
            ("networksetup", "-getautoproxyurl", "Wi-Fi"): auto
            or "URL: \nEnabled: No\n",
        }
    )


class HostAllowlistTests(unittest.TestCase):
    def test_exact_host_matches(self) -> None:
        self.assertTrue(model.host_allowed("api.anthropic.com", ["api.anthropic.com"]))

    def test_bare_host_does_not_match_subdomain(self) -> None:
        self.assertFalse(model.host_allowed("api.claude.ai", ["claude.ai"]))

    def test_leading_dot_matches_domain_and_subdomains(self) -> None:
        allowed = [".googleapis.com"]
        self.assertTrue(model.host_allowed("googleapis.com", allowed))
        self.assertTrue(
            model.host_allowed("generativelanguage.googleapis.com", allowed)
        )
        self.assertFalse(model.host_allowed("notgoogleapis.com", allowed))

    def test_unknown_host_is_rejected(self) -> None:
        self.assertFalse(model.host_allowed("example.com", model.DEFAULT_ALLOWED_HOSTS))


class AllowHostsRegexTests(unittest.TestCase):
    def test_exact_and_subdomain_patterns_are_anchored(self) -> None:
        regex = model.allow_hosts_regex(["api.anthropic.com", ".googleapis.com"])
        import re

        self.assertTrue(re.fullmatch(regex, "api.anthropic.com"))
        self.assertTrue(re.fullmatch(regex, "generativelanguage.googleapis.com"))
        self.assertTrue(re.fullmatch(regex, "googleapis.com"))
        self.assertTrue(re.fullmatch(regex, "api.anthropic.com:443"))
        self.assertFalse(re.fullmatch(regex, "evilapi.anthropic.com"))
        self.assertFalse(re.fullmatch(regex, "notgoogleapis.com"))

    def test_empty_allowlist_regex_never_matches(self) -> None:
        regex = model.allow_hosts_regex([])
        import re

        self.assertEqual(regex, "^$")
        self.assertFalse(re.fullmatch(regex, "api.anthropic.com"))


class HostSelectionTests(unittest.TestCase):
    def test_no_default_hosts_requires_an_explicit_host(self) -> None:
        args = argparse.Namespace(no_default_hosts=True, host=[], exclude_host=[])
        with self.assertRaises(runtime.CaptureError):
            cli._selected_hosts(args)

    def test_exclude_host_removes_matching_entries(self) -> None:
        args = argparse.Namespace(
            no_default_hosts=False,
            host=["api.example.com"],
            exclude_host=[".googleapis.com"],
        )
        hosts = cli._selected_hosts(args)
        self.assertIn("api.anthropic.com", hosts)
        self.assertIn("api.example.com", hosts)
        self.assertNotIn(".googleapis.com", hosts)
        self.assertNotIn("generativelanguage.googleapis.com", hosts)


class DecisionTests(unittest.TestCase):
    def test_model_request_is_captured(self) -> None:
        decision = model.decide(
            "POST",
            "api.anthropic.com",
            "/v1/messages?beta=true",
            "application/json",
            ["api.anthropic.com"],
        )
        self.assertTrue(decision.capture)
        self.assertEqual(decision.kind, "model")

    def test_same_path_on_unknown_host_is_rejected(self) -> None:
        decision = model.decide(
            "POST",
            "example.com",
            "/v1/messages",
            "application/json",
            ["api.anthropic.com"],
        )
        self.assertFalse(decision.capture)

    def test_get_is_not_a_model_request(self) -> None:
        decision = model.decide(
            "GET",
            "api.anthropic.com",
            "/v1/messages",
            "application/json",
            ["api.anthropic.com"],
        )
        self.assertFalse(decision.capture)

    def test_telemetry_is_rejected_on_a_model_host(self) -> None:
        decision = model.decide(
            "POST",
            "chatgpt.com",
            "/backend-api/codex/analytics-events/events",
            "application/json",
            ["chatgpt.com"],
        )
        self.assertFalse(decision.capture)

    def test_capture_all_records_other_allowlisted_requests(self) -> None:
        decision = model.decide(
            "GET",
            "api.anthropic.com",
            "/v1/models",
            "",
            ["api.anthropic.com"],
            capture_all=True,
        )
        self.assertTrue(decision.capture)
        self.assertEqual(decision.kind, "all")

    def test_known_provider_json_post_matches(self) -> None:
        decision = model.decide(
            "POST",
            "api.openai.com",
            "/v9/unknown",
            "application/json; charset=utf-8",
            ["api.openai.com"],
        )
        self.assertTrue(decision.capture)

    def test_unknown_json_post_on_web_host_does_not_match(self) -> None:
        decision = model.decide(
            "POST",
            "claude.ai",
            "/v9/unknown",
            "application/json",
            ["claude.ai"],
        )
        self.assertFalse(decision.capture)

    def test_provider_paths(self) -> None:
        cases = [
            ("api.anthropic.com", "/v1/messages"),
            ("api.openai.com", "/v1/chat/completions"),
            ("api.openai.com", "/v1/responses"),
            ("chatgpt.com", "/backend-api/conversation"),
            (
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-pro:generateContent",
            ),
            (
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-pro:streamGenerateContent",
            ),
            ("gemini.google.com", "/batchexecute"),
            ("claude.ai", "/api/organizations/x/chat_conversations/y/completion?x=1"),
        ]
        for host, path in cases:
            with self.subTest(host=host, path=path):
                self.assertTrue(
                    model.is_model_request("POST", host, path, "application/json")
                )

    def test_websocket_upgrade_on_model_path_is_captured(self) -> None:
        self.assertTrue(
            model.is_model_request(
                "GET", "chatgpt.com", "/backend-api/codex/responses", "", True
            )
        )

    def test_websocket_upgrade_elsewhere_is_not_captured(self) -> None:
        self.assertFalse(
            model.is_model_request(
                "GET",
                "chatgpt.com",
                "/backend-api/ps/plugins/installed",
                "",
                True,
            )
        )

    def test_websocket_decision_is_model(self) -> None:
        decision = model.decide(
            "GET",
            "chatgpt.com",
            "/backend-api/codex/responses",
            "",
            ["chatgpt.com"],
            is_websocket=True,
        )
        self.assertTrue(decision.capture)
        self.assertEqual(decision.kind, "model")

    def test_telemetry_paths(self) -> None:
        for path in (
            "/otlp/v1/metrics",
            "/backend-api/codex/analytics-events/events",
            "/g/collect",
            "/sentry",
        ):
            with self.subTest(path=path):
                self.assertFalse(
                    model.is_model_request(
                        "POST", "chatgpt.com", path, "application/json"
                    )
                )


class RedactionTests(unittest.TestCase):
    def test_sensitive_headers_are_redacted_case_insensitively(self) -> None:
        headers = model.redact_headers(
            [
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer secret"),
                ("Cookie", "session=abc"),
            ]
        )
        self.assertEqual(headers[0], ["Content-Type", "application/json"])
        self.assertEqual(headers[1], ["Authorization", model.REDACTED])
        self.assertEqual(headers[2], ["Cookie", model.REDACTED])

    def test_camel_case_credentials_are_redacted(self) -> None:
        redacted = model.redact_json(
            {"accessToken": "a", "clientSecret": "b", "maxTokens": 5}
        )
        self.assertEqual(redacted["accessToken"], model.REDACTED)
        self.assertEqual(redacted["clientSecret"], model.REDACTED)
        self.assertEqual(redacted["maxTokens"], 5)
        path = model.redact_path("/cb?accessToken=leak&state=ok")
        self.assertNotIn("leak", path)
        self.assertIn("state=ok", path)

    def test_url_valued_headers_redact_query_credentials(self) -> None:
        headers = model.redact_headers(
            [
                ("Referer", "https://example/cb?code=secret&state=ok"),
                ("Location", "https://example/y?token=leak"),
            ]
        )
        self.assertNotIn("secret", headers[0][1])
        self.assertNotIn("leak", headers[1][1])
        self.assertIn("state=ok", headers[0][1])

    def test_query_credentials_are_redacted(self) -> None:
        path = model.redact_path("/v1/responses?key=sk-secret&model=x&code=abc")
        self.assertNotIn("sk-secret", path)
        self.assertNotIn("abc", path)
        self.assertIn("model=x", path)

    def test_sse_credentials_are_redacted(self) -> None:
        text = (
            "event: message_start\n"
            'data: {"type":"message_start","access_token":"secret"}\n'
            "\n"
            "event: ping\n"
            'data: {"type":"ping"}\n'
        )
        record = model.body_record(text.encode(), "text/event-stream", 4096)
        self.assertNotIn("secret", record["text"])
        self.assertIn("message_start", record["text"])
        self.assertIn("event: ping", record["text"])

    def test_ndjson_credentials_are_redacted(self) -> None:
        text = '{"api_key":"secret","type":"a"}\n{"type":"b"}\n'
        record = model.body_record(text.encode(), "application/x-ndjson", 4096)
        self.assertNotIn("secret", record["text"])
        self.assertIn('"type":"a"', record["text"])

    def test_json_credentials_are_redacted_recursively(self) -> None:
        value = {
            "api_key": "sk-secret",
            "max_tokens": 10,
            "nested": {"access_token": "abc", "messages": [{"role": "user"}]},
            "items": [{"refresh_token": "def"}],
        }
        redacted = model.redact_json(value)
        self.assertEqual(redacted["api_key"], model.REDACTED)
        self.assertEqual(redacted["max_tokens"], 10)
        self.assertEqual(redacted["nested"]["access_token"], model.REDACTED)
        self.assertEqual(redacted["nested"]["messages"], [{"role": "user"}])
        self.assertEqual(redacted["items"][0]["refresh_token"], model.REDACTED)


class BodyRecordTests(unittest.TestCase):
    def test_json_body_redacts_credentials_and_keeps_content(self) -> None:
        content = json.dumps(
            {
                "model": "claude",
                "api_key": "sk-secret",
                "messages": [{"role": "user", "content": "hello"}],
            }
        ).encode()
        record = model.body_record(content, "application/json", 1024)
        self.assertEqual(record["encoding"], "utf-8")
        self.assertEqual(record["bytes"], len(content))
        self.assertFalse(record["truncated"])
        self.assertNotIn("sk-secret", record["text"])
        self.assertIn("hello", record["text"])
        self.assertIn(model.REDACTED, record["text"])

    def test_truncation_happens_after_redaction(self) -> None:
        content = json.dumps({"api_key": "sk-secret", "payload": "x" * 500}).encode()
        record = model.body_record(content, "application/json", 48)
        self.assertTrue(record["truncated"])
        self.assertNotIn("sk-secret", record["text"])

    def test_binary_body_is_base64(self) -> None:
        record = model.body_record(b"\x00\x01\x02", "application/octet-stream", 1024)
        self.assertEqual(record["encoding"], "base64")
        self.assertEqual(record["base64"], "AAEC")

    def test_absent_body(self) -> None:
        self.assertEqual(
            model.body_record(None, "application/json", 1024),
            {"encoding": "absent", "bytes": 0},
        )

    def test_unparsed_text_body_uses_key_value_fallback(self) -> None:
        record = model.body_record(b"api_key=FRAME-FORM-SECRET&x=1", "text/plain", 1024)
        self.assertNotIn("FRAME-FORM-SECRET", record["text"])
        self.assertIn("x=1", record["text"])

    def test_malformed_and_multiline_json_text_is_redacted(self) -> None:
        multiline = model.body_record(
            b'{"api_key":"MULTI-SECRET"}\n{"x":1}', "application/json", 1024
        )
        malformed = model.body_record(
            b'{"api_key": "INVALID-SECRET"', "application/json", 1024
        )
        self.assertNotIn("MULTI-SECRET", multiline["text"])
        self.assertNotIn("INVALID-SECRET", malformed["text"])

    def test_bearer_text_is_redacted(self) -> None:
        record = model.body_record(
            b"Authorization: Bearer TOKEN123", "text/plain", 1024
        )
        self.assertNotIn("TOKEN123", record["text"])

    def test_websocket_record_redacts_path_and_body(self) -> None:
        record = model.websocket_record(
            flow_id="id",
            captured_at="now",
            host="example.com",
            path="/chat?access_token=LEAK",
            from_client=True,
            message_type="1",
            is_text=True,
            content=b'{"accessToken":"secret"}',
            max_bytes=1024,
        )
        self.assertNotIn("LEAK", record["path"])
        self.assertNotIn("secret", record["body"]["text"])

    def test_form_body_redacts_credentials(self) -> None:
        record = model.body_record(
            b"client_id=abc&client_secret=shh&scope=read",
            "application/x-www-form-urlencoded",
            1024,
        )
        self.assertNotIn("shh", record["text"])
        self.assertIn("client_id=abc", record["text"])


class StoreTests(unittest.TestCase):
    def test_round_trip_and_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records" / "exchanges.jsonl"
            with store.CaptureStore(path) as capture:
                capture.write({"id": "1"})
                capture.write({"id": "2"})
            with path.open("a", encoding="utf-8") as handle:
                handle.write("{incomplete")
            self.assertEqual(store.count_records(path), 2)
            self.assertEqual(
                [record["id"] for record in store.read_records(path)], ["1", "2"]
            )
            self.assertEqual(
                [record["id"] for record in store.read_records(path, last=1)], ["2"]
            )

    def test_record_file_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "exchanges.jsonl"
            with store.CaptureStore(path):
                pass
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


@mock.patch.object(system_proxy.sys, "platform", "darwin")
class SystemProxyTests(unittest.TestCase):
    def test_default_service_uses_default_route(self) -> None:
        proxy = system_proxy.MacOSSystemProxy(_wifi_runner())
        self.assertEqual(proxy.default_service(), "Wi-Fi")

    def test_snapshot_parses_all_proxy_modes(self) -> None:
        runner = _wifi_runner(
            web=_proxy_text(True, "127.0.0.1", "7897"),
            secure=_proxy_text(False),
            auto="URL: http://example/pac\nEnabled: Yes\n",
        )
        snapshot = system_proxy.MacOSSystemProxy(runner).snapshot("Wi-Fi")
        self.assertEqual(snapshot["service"], "Wi-Fi")
        self.assertTrue(snapshot["web"]["enabled"])
        self.assertEqual(snapshot["web"]["port"], "7897")
        self.assertTrue(snapshot["auto"]["enabled"])
        self.assertEqual(snapshot["auto"]["url"], "http://example/pac")

    def test_enable_sets_web_secure_and_disables_auto(self) -> None:
        runner = _wifi_runner()
        proxy = system_proxy.MacOSSystemProxy(runner)
        snapshot = proxy.enable("Wi-Fi", "127.0.0.1", "18899")
        self.assertEqual(snapshot["service"], "Wi-Fi")
        self.assertIn(
            ("networksetup", "-setautoproxystate", "Wi-Fi", "off"), runner.calls
        )
        self.assertIn(
            ("networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", "18899", "off"),
            runner.calls,
        )
        self.assertIn(
            ("networksetup", "-setwebproxystate", "Wi-Fi", "on"), runner.calls
        )
        self.assertIn(
            (
                "networksetup",
                "-setsecurewebproxy",
                "Wi-Fi",
                "127.0.0.1",
                "18899",
                "off",
            ),
            runner.calls,
        )

    def test_enable_refuses_authenticated_proxy(self) -> None:
        runner = _wifi_runner(web=_proxy_text(True, "10.0.0.1", "8080", True))
        with self.assertRaises(system_proxy.SystemProxyError):
            system_proxy.MacOSSystemProxy(runner).enable("Wi-Fi", "127.0.0.1", "18899")
        self.assertFalse(
            any(call[1] == "-setwebproxy" for call in runner.calls),
            "must not replace an authenticated proxy",
        )

    def test_restore_reapplies_previous_state(self) -> None:
        runner = _wifi_runner()
        proxy = system_proxy.MacOSSystemProxy(runner)
        snapshot = {
            "service": "Wi-Fi",
            "web": {
                "enabled": True,
                "server": "10.0.0.1",
                "port": "8080",
                "authenticated": False,
            },
            "secure": {
                "enabled": False,
                "server": "",
                "port": "",
                "authenticated": False,
            },
            "auto": {"enabled": True, "url": "http://example/pac"},
        }
        proxy.restore(snapshot)
        self.assertIn(
            ("networksetup", "-setwebproxy", "Wi-Fi", "10.0.0.1", "8080", "off"),
            runner.calls,
        )
        self.assertIn(
            ("networksetup", "-setwebproxystate", "Wi-Fi", "on"), runner.calls
        )
        self.assertIn(
            ("networksetup", "-setsecurewebproxystate", "Wi-Fi", "off"), runner.calls
        )
        self.assertIn(
            ("networksetup", "-setautoproxyurl", "Wi-Fi", "http://example/pac"),
            runner.calls,
        )
        self.assertIn(
            ("networksetup", "-setautoproxystate", "Wi-Fi", "on"), runner.calls
        )


class RuntimeTests(unittest.TestCase):
    def test_paths_are_derived_from_root(self) -> None:
        paths = runtime.runtime_paths("/tmp/example-capture")
        self.assertEqual(paths["records"].name, "exchanges.jsonl")
        self.assertEqual(paths["ca_certificate"].name, "mitmproxy-ca-cert.pem")

    def test_status_of_missing_runtime_is_stopped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state = runtime.status(Path(temporary) / "missing")
            self.assertFalse(state["running"])
            self.assertIsNone(state["port"])

    def test_environment_for_builds_agent_variables(self) -> None:
        environment = runtime.environment_for(18899, "/tmp/ca.pem", "/tmp/bundle.pem")
        self.assertEqual(environment["HTTPS_PROXY"], "http://127.0.0.1:18899")
        self.assertEqual(environment["SSL_CERT_FILE"], "/tmp/bundle.pem")
        self.assertEqual(environment["CURL_CA_BUNDLE"], "/tmp/bundle.pem")
        self.assertEqual(environment["NODE_EXTRA_CA_CERTS"], "/tmp/ca.pem")
        self.assertEqual(environment["CODEX_CA_CERTIFICATE"], "/tmp/ca.pem")
        self.assertIn("127.0.0.1", environment["NO_PROXY"])

    @unittest.skipUnless(shutil.which("mitmdump"), "mitmdump is not installed")
    def test_in_process_start_stop_reaps_child(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "capture"
            runtime.start(
                root=root,
                hosts=["localhost"],
                extra_args=["--set", "ssl_insecure=true"],
            )
            result = runtime.stop(root)
            self.assertTrue(result["ok"])
            self.assertTrue(result["stopped"])
            self.assertFalse(runtime.runtime_paths(root)["state"].exists())

    @unittest.skipUnless(shutil.which("mitmdump"), "mitmdump is not installed")
    def test_start_cleans_up_when_system_proxy_enable_fails(self) -> None:
        restored: list[dict] = []
        snapshot = {
            "service": "Wi-Fi",
            "web": {"enabled": False, "server": "", "port": "", "authenticated": False},
            "secure": {
                "enabled": False,
                "server": "",
                "port": "",
                "authenticated": False,
            },
            "auto": {"enabled": False, "url": ""},
        }

        class FailingProxy:
            def snapshot(self, service: str) -> dict:
                return snapshot

            def enable(self, service: str, host: str, port: int) -> None:
                raise RuntimeError("networksetup failed")

            def restore(self, value: dict) -> None:
                restored.append(value)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "capture"
            with mock.patch.object(system_proxy, "MacOSSystemProxy", FailingProxy):
                with self.assertRaises(runtime.CaptureError):
                    runtime.start(
                        root=root,
                        hosts=["localhost"],
                        system_proxy_service="Wi-Fi",
                        extra_args=["--set", "ssl_insecure=true"],
                    )
            self.assertFalse(runtime.runtime_paths(root)["state"].exists())
            self.assertEqual(restored, [snapshot])

    def test_ca_bundle_includes_system_roots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ca_dir = root / "mitmproxy"
            ca_dir.mkdir(parents=True)
            (ca_dir / "mitmproxy-ca-cert.pem").write_text(
                "-----BEGIN CERTIFICATE-----\n"
                "FAKE-CAPTURE-CA\n"
                "-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            bundle = runtime._build_ca_bundle(runtime.runtime_paths(root))
            text = bundle.read_text(encoding="utf-8")
            self.assertIn("FAKE-CAPTURE-CA", text)
            if any(candidate.is_file() for candidate in runtime._SYSTEM_CA_CANDIDATES):
                self.assertGreaterEqual(text.count("BEGIN CERTIFICATE"), 2)

    def test_stale_state_restores_its_proxy_snapshot(self) -> None:
        restored: list[dict] = []

        class FakeProxy:
            def restore(self, snapshot: dict) -> None:
                restored.append(snapshot)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "capture"
            root.mkdir(parents=True)
            snapshot = {
                "service": "Wi-Fi",
                "web": {
                    "enabled": False,
                    "server": "",
                    "port": "",
                    "authenticated": False,
                },
                "secure": {
                    "enabled": False,
                    "server": "",
                    "port": "",
                    "authenticated": False,
                },
                "auto": {"enabled": False, "url": ""},
            }
            runtime.runtime_paths(root)["state"].write_text(
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "port": 1,
                        "command": ["python", "not-mitmdump"],
                        "root": str(root),
                        "system_proxy": snapshot,
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(system_proxy, "MacOSSystemProxy", FakeProxy):
                result = runtime.stop(root)
            self.assertTrue(result["ok"])
            self.assertTrue(result.get("stale_state"))
            self.assertEqual(restored, [snapshot])
            self.assertFalse(runtime.runtime_paths(root)["state"].exists())

    def test_stale_state_is_reclaimed_without_killing_another_process(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "capture"
            process = subprocess.Popen(["sleep", "30"])
            try:
                root.mkdir(parents=True)
                runtime.runtime_paths(root)["state"].write_text(
                    json.dumps(
                        {
                            "pid": process.pid,
                            "port": 1,
                            "command": ["sleep", "30"],
                            "root": str(root),
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertFalse(runtime.status(root)["running"])
                result = runtime.stop(root)
                self.assertTrue(result["ok"])
                self.assertTrue(result.get("stale_state"))
                self.assertFalse(runtime.runtime_paths(root)["state"].exists())
                self.assertIsNone(process.poll())
            finally:
                process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
