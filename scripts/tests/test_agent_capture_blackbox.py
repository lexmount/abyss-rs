"""Black-box tests for Agent plaintext capture through a real mitmproxy process."""

from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Sequence

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from agent_capture import model, runtime, store  # noqa: E402

_REQUIRED_TOOLS = ("mitmdump", "curl", "openssl")


def _missing_tools() -> list[str]:
    return [tool for tool in _REQUIRED_TOOLS if shutil.which(tool) is None]


class _UpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, payload: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._send(b'{"ok":true}')

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        length = int(self.headers.get("content-length", "0") or "0")
        body = self.rfile.read(length)
        self._send(
            json.dumps(
                {"ok": True, "received": body[:32].decode("utf-8", "replace")}
            ).encode()
        )

    def log_message(self, *args: Any) -> None:
        return


def _generate_certificate(directory: Path) -> tuple[Path, Path]:
    certificate = directory / "upstream-cert.pem"
    key = directory / "upstream-key.pem"
    config = directory / "openssl.cnf"
    config.write_text(
        "\n".join(
            [
                "[req]",
                "distinguished_name=subject",
                "x509_extensions=extensions",
                "prompt=no",
                "[subject]",
                "CN=localhost",
                "[extensions]",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "",
            ]
        ),
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
            "-config",
            str(config),
        ],
        check=True,
        capture_output=True,
    )
    return certificate, key


def _start_upstream(certificate: Path, key: Path) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certificate), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _curl_environment() -> dict[str, str]:
    blocked = {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    return {
        name: value for name, value in os.environ.items() if name.lower() not in blocked
    }


@unittest.skipIf(bool(_missing_tools()), f"missing tools: {_missing_tools()}")
class CaptureBlackBoxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="abyss-capture-test-")
        cls.base = Path(cls._temporary.name)
        certificate, key = _generate_certificate(cls.base)
        cls.upstream_certificate = certificate
        cls.upstream = _start_upstream(certificate, key)
        cls.upstream_port = int(cls.upstream.server_address[1])
        cls.capture_root = cls.base / "capture"
        cls.state = runtime.start(
            root=cls.capture_root,
            hosts=["localhost"],
            max_body_bytes=1024 * 1024,
            extra_args=["--set", "ssl_insecure=true"],
        )
        cls.proxy_port = int(cls.state["port"])
        cls.certificate = Path(cls.state["ca_certificate"])

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            result = runtime.stop(cls.capture_root)
            assert result["ok"], result
        finally:
            cls.upstream.shutdown()
            cls.upstream.server_close()
            cls._temporary.cleanup()

    def _curl(
        self,
        path: str,
        method: str = "POST",
        body: bytes | None = None,
        headers: Sequence[str] = (),
        host: str = "localhost",
        insecure: bool = False,
        ca_file: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = [
            "curl",
            "-sS",
            "--max-time",
            "20",
            "--noproxy",
            "",
            "-x",
            f"http://127.0.0.1:{self.proxy_port}",
            "--cacert",
            str(ca_file or self.certificate),
        ]
        if insecure:
            command.append("-k")
        for header in headers:
            command.extend(["-H", header])
        if method != "GET":
            command.extend(["-X", method])
        if body is not None:
            command.extend(["--data-binary", body.decode("utf-8")])
        command.append(f"https://{host}:{self.upstream_port}{path}")
        return subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            env=_curl_environment(),
        )

    def _wait_for_records(
        self, minimum: int, timeout: float = 15.0
    ) -> list[dict[str, Any]]:
        records_path = runtime.runtime_paths(self.capture_root)["records"]
        deadline = time.monotonic() + timeout
        records: list[dict[str, Any]] = []
        while time.monotonic() < deadline:
            records = store.read_records(records_path)
            if len(records) >= minimum:
                return records
            time.sleep(0.1)
        self.fail(f"expected at least {minimum} records, found {len(records)}")

    def test_model_request_is_captured_with_redaction(self) -> None:
        body = json.dumps(
            {
                "model": "gemini-test",
                "api_key": "sk-must-not-appear",
                "messages": [{"role": "user", "content": "hello capture"}],
            }
        ).encode()
        completed = self._curl(
            "/v1/messages",
            body=body,
            headers=[
                "Content-Type: application/json",
                "Authorization: Bearer must-not-appear",
            ],
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn('"ok"', completed.stdout)

        records = self._wait_for_records(1)
        record = next(
            item
            for item in records
            if str(item.get("path", "")).startswith("/v1/messages")
        )
        self.assertEqual(record["schema"], model.SCHEMA)
        self.assertEqual(record["host"], "localhost")
        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["kind"], "model")
        self.assertTrue(record["path"].startswith("/v1/messages"))
        self.assertEqual(record["response"]["status_code"], 200)

        authorization = [
            value
            for name, value in record["request"]["headers"]
            if name.lower() == "authorization"
        ]
        self.assertEqual(authorization, [model.REDACTED])
        request_text = record["request"]["body"]["text"]
        self.assertIn("hello capture", request_text)
        self.assertNotIn("sk-must-not-appear", request_text)
        self.assertIn(model.REDACTED, request_text)
        self.assertIn("ok", record["response"]["body"]["text"])

    def test_non_model_and_unallowlisted_requests_are_not_stored(self) -> None:
        records_path = runtime.runtime_paths(self.capture_root)["records"]
        before = len(store.read_records(records_path))
        telemetry = self._curl(
            "/backend-api/codex/analytics-events/events",
            body=b'{"event":"ignored"}',
            headers=["Content-Type: application/json"],
        )
        self.assertEqual(telemetry.returncode, 0, telemetry.stderr)
        unallowlisted = self._curl(
            "/v1/messages",
            body=b'{"messages":[]}',
            headers=["Content-Type: application/json"],
            host="127.0.0.1",
            ca_file=self.upstream_certificate,
        )
        self.assertEqual(
            unallowlisted.returncode,
            0,
            "unallowlisted host must be tunneled and present the upstream "
            f"certificate: {unallowlisted.stderr}",
        )
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if len(store.read_records(records_path)) != before:
                break
            time.sleep(0.1)
        self.assertEqual(len(store.read_records(records_path)), before)


@unittest.skipIf(bool(_missing_tools()), f"missing tools: {_missing_tools()}")
class EmptyAllowlistBlackBoxTests(unittest.TestCase):
    def test_empty_allowlist_tunnels_everything(self) -> None:
        with tempfile.TemporaryDirectory(prefix="abyss-capture-empty-") as temporary:
            base = Path(temporary)
            certificate, key = _generate_certificate(base)
            upstream = _start_upstream(certificate, key)
            upstream_port = int(upstream.server_address[1])
            capture_root = base / "capture"
            state = runtime.start(
                root=capture_root,
                hosts=[],
                extra_args=["--set", "ssl_insecure=true"],
            )
            try:
                self.assertEqual(state["hosts"], [])
                command = [
                    "curl",
                    "-sS",
                    "--max-time",
                    "20",
                    "--noproxy",
                    "",
                    "-x",
                    f"http://127.0.0.1:{state['port']}",
                    "--cacert",
                    str(certificate),
                    f"https://localhost:{upstream_port}/v1/messages",
                ]
                completed = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    env=_curl_environment(),
                )
                self.assertEqual(
                    completed.returncode,
                    0,
                    "an empty allowlist must tunnel rather than intercept: "
                    f"{completed.stderr}",
                )
                records_path = runtime.runtime_paths(capture_root)["records"]
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    if store.read_records(records_path):
                        break
                    time.sleep(0.1)
                self.assertEqual(store.read_records(records_path), [])
            finally:
                result = runtime.stop(capture_root)
                assert result["ok"], result
                upstream.shutdown()
                upstream.server_close()


@unittest.skipIf(bool(_missing_tools()), f"missing tools: {_missing_tools()}")
class RuntimeIsolationBlackBoxTests(unittest.TestCase):
    def test_stop_does_not_kill_another_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="abyss-capture-pid-") as temporary:
            base = Path(temporary)
            certificate, key = _generate_certificate(base)
            upstream = _start_upstream(certificate, key)
            runtime.start(
                root=base / "first",
                hosts=["localhost"],
                extra_args=["--set", "ssl_insecure=true"],
            )
            runtime.start(
                root=base / "second",
                hosts=["localhost"],
                extra_args=["--set", "ssl_insecure=true"],
            )
            try:
                first_state_path = runtime.runtime_paths(base / "first")["state"]
                first_state = json.loads(first_state_path.read_text())
                first_pid = first_state["pid"]
                second_state = json.loads(
                    runtime.runtime_paths(base / "second")["state"].read_text()
                )
                # Simulate PID reuse: the stale first state points at the second
                # runtime's live process.
                first_state.update(
                    pid=second_state["pid"],
                    port=second_state["port"],
                    command=second_state["command"],
                )
                first_state_path.write_text(json.dumps(first_state))
                result = runtime.stop(base / "first")
                self.assertTrue(result["ok"])
                self.assertTrue(result.get("stale_state"))
                self.assertTrue(runtime.status(base / "second")["running"])
            finally:
                first_result = runtime.stop(base / "first")
                second_result = runtime.stop(base / "second")
                assert first_result["ok"], first_result
                assert second_result["ok"], second_result
                try:
                    runtime._terminate_pid(first_pid)
                except (OSError, UnboundLocalError):
                    pass
                upstream.shutdown()
                upstream.server_close()


@unittest.skipIf(bool(_missing_tools()), f"missing tools: {_missing_tools()}")
class CaptureAllBlackBoxTests(unittest.TestCase):
    def test_capture_all_records_non_model_requests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="abyss-capture-all-") as temporary:
            base = Path(temporary)
            certificate, key = _generate_certificate(base)
            upstream = _start_upstream(certificate, key)
            upstream_port = int(upstream.server_address[1])
            capture_root = base / "capture"
            state = runtime.start(
                root=capture_root,
                hosts=["localhost"],
                capture_all=True,
                extra_args=["--set", "ssl_insecure=true"],
            )
            try:
                command = [
                    "curl",
                    "-sS",
                    "--max-time",
                    "20",
                    "--noproxy",
                    "",
                    "-x",
                    f"http://127.0.0.1:{state['port']}",
                    "--cacert",
                    state["ca_certificate"],
                    f"https://localhost:{upstream_port}/v1/models",
                ]
                completed = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    env=_curl_environment(),
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                records_path = runtime.runtime_paths(capture_root)["records"]
                deadline = time.monotonic() + 15.0
                records: list[dict[str, Any]] = []
                while time.monotonic() < deadline:
                    records = store.read_records(records_path)
                    if records:
                        break
                    time.sleep(0.1)
                self.assertTrue(records, "capture-all did not record the GET request")
                self.assertEqual(records[0]["kind"], "all")
                self.assertEqual(records[0]["method"], "GET")
            finally:
                result = runtime.stop(capture_root)
                assert result["ok"], result
                upstream.shutdown()
                upstream.server_close()


if __name__ == "__main__":
    unittest.main()
