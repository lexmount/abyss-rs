#!/usr/bin/env python3
"""Drive the terminal dashboard through a PTY with its real broker and routing worker."""

import argparse
import codecs
from contextlib import contextmanager
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import termios
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pyte

from connector_plugin_fixture import dashboard_plugin
from connector_oauth_fixture import local_connector_receiver
from blackbox_model_route_cli import prepare, running_broker


class Terminal:
    def __init__(self, master):
        self.master = master
        self.screen = pyte.Screen(100, 28)
        self.stream = pyte.Stream(self.screen)
        self.decoder = codecs.getincrementaldecoder("utf-8")()

    def resize(self, columns, lines):
        self.screen.resize(lines, columns)
        fcntl.ioctl(
            self.master, termios.TIOCSWINSZ, struct.pack("HHHH", lines, columns, 0, 0)
        )

    def read(self):
        if select.select([self.master], [], [], 0.1)[0]:
            self.stream.feed(self.decoder.decode(os.read(self.master, 65536)))
        return "\n".join(self.screen.display)

    def wait(self, token):
        start = monotonic()
        while token not in self.read():
            if monotonic() - start > 10:
                raise AssertionError(
                    f"screen did not contain {token!r}: {self.screen.display}"
                )

    def key(self, key):
        os.write(self.master, key.encode())


def claim_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


@contextmanager
def terminal(binary, env, *, terminate=False):
    master, slave = pty.openpty()
    term = Terminal(master)
    term.resize(100, 28)
    original = termios.tcgetattr(master)
    try:
        with subprocess.Popen(
            [binary, "tui"],
            env={**env, "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            preexec_fn=claim_terminal,
            stdin=slave,
            stdout=slave,
            stderr=slave,
        ) as child:
            try:
                yield term
                if terminate:
                    child.terminate()
                else:
                    term.key("q")
                deadline = monotonic() + 5
                while child.poll() is None and monotonic() < deadline:
                    term.read()
                assert child.wait(timeout=1) == 0
                assert termios.tcgetattr(master) == original, (
                    "raw mode was not restored"
                )
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        os.close(slave)


def legacy_settings(binary, root, env):
    """An older broker serves capture policy but rejects individual edits."""

    class LegacyBroker(BaseHTTPRequestHandler):
        def do_GET(self):
            routes = {
                "/v1/proxy/status": {
                    "lifecycle": "running",
                    "mode": "explicit",
                    "process_id": os.getpid(),
                    "ingresses": [],
                },
                "/v1/traffic/snapshot": {
                    "sampled_at_unix_ms": 1,
                    "upload_bytes_per_second": 0,
                    "download_bytes_per_second": 0,
                    "total_upload_bytes": 0,
                    "total_download_bytes": 0,
                    "active_flows": [],
                },
                "/v1/hooks/config": {
                    "harness_usage": {
                        "config": {"harnesses": {"claude-code": {"enabled": False}}}
                    }
                },
            }
            body = json.dumps(routes[self.path]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PATCH(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert body == {
                "setting": "harness",
                "harness": "claude-code",
                "enabled": True,
            }
            self.send_response(405)
            self.end_headers()

        def log_message(self, *_args):
            pass

    runtime = root / "runtime"
    token_file = runtime / "broker.token"
    token_file.write_text("fixture-token")
    startup = runtime / "startup-info.json"
    user_home = root / "legacy-user"
    user_home.mkdir()
    with ThreadingHTTPServer(("127.0.0.1", 0), LegacyBroker) as server:
        startup.write_text(
            json.dumps(
                {
                    "api_addr": f"127.0.0.1:{server.server_port}",
                    "auth_token_file": str(token_file),
                    "pid": os.getpid(),
                }
            )
        )
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with terminal(binary, {**env, "HOME": str(user_home)}) as term:
                term.wait("Online")
                term.key("3")
                term.wait("▸ Agent capture")
                term.wait("claude-code")
                rows = term.screen.display
                start = next(
                    i for i, row in enumerate(rows) if "▸ Agent capture" in row
                )
                target = next(i for i, row in enumerate(rows) if "claude-code" in row)
                term.key("j" * (target - start))
                term.wait("▸ claude-code")
                term.key(" ")
                term.wait("405")
                assert not (user_home / ".claude").exists(), (
                    "rejected edit changed Claude Code setup"
                )
        finally:
            server.shutdown()
            thread.join()
            startup.unlink()
            token_file.unlink()


def verify(distribution, root):
    binaries, env, catalog = prepare(distribution, root)
    env["SSL_CERT_FILE"] = str(root / "ca/abyss-root-ca.pem")
    env.pop("NO_COLOR", None)  # Verify the true-color terminal palette.
    (root / "runtime-policy.toml").write_text(
        "schema_version = 1\n[hooks.harness_usage.config.content]\n"
        "conversation_text = false\ntool_calls = false\nimages = false\n"
        "[hooks.harness_usage.config.harnesses.codex.content]\nconversation_text = true\n"
    )
    binary = binaries / "abyss"
    redirected = subprocess.run(
        [binary, "tui"], env=env, capture_output=True, stdin=subprocess.DEVNULL
    )
    assert redirected.returncode and b"interactive terminal" in redirected.stderr
    legacy_settings(binary, root, env)
    with terminal(binary, env, terminate=True) as term:
        term.wait("Broker offline")
    with terminal(binary, env) as term:
        term.wait("Broker offline")
        term.key("2")
        term.wait("Routes unavailable")
        assert "i import" not in "\n".join(term.screen.display)
        term.key("i\t")
        term.wait("Capture settings")
        term.key("1")
        term.wait("Observed agents")
        with (
            running_broker(binaries, root, env),
            dashboard_plugin(binaries, root, env),
            local_connector_receiver(root) as receiver,
        ):
            term.wait("Online")
            term.wait("No Agent activity")
            nav = next(i for i, row in enumerate(term.screen.display) if "Home" in row)
            labels = term.screen.display[nav]
            assert labels.split() == ["Home", "Routes", "Settings", "Connectors"], (
                labels
            )
            active = term.screen.buffer[nav][labels.index("Home")]
            assert (active.fg, active.bg) == ("08050f", "c4b5fd"), active
            term.key("4")
            term.wait("a add")
            term.key("a")
            term.wait("No authentication")
            term.key("n")
            term.wait("HTTPS URL")
            term.key(receiver + "/public\r")
            term.wait("Off  ")

            def connectors(*args):
                payload = subprocess.check_output([binary, "connector", *args], env=env)
                return json.loads(payload)

            (row,) = connectors("list")
            assert (
                row["url"] == receiver + "/public"
                and not row["authenticated"]
                and not row["enabled"]
            )
            connectors("enable", row["id"])
            term.key("r")
            term.wait("On   ")
            term.key(" ")
            term.wait("Off  ")
            assert not connectors("list")[0]["enabled"]
            term.key("d")
            term.wait("No connectors")
            assert connectors("list") == []
            term.key("1")
            term.wait("Upload / s")
            term.wait("Download / s")
            term.resize(39, 10)
            term.wait("Enlarge terminal")
            term.resize(100, 40)
            term.wait("Observed agents")
            term.key("3")
            term.wait("Mixed")
            term.wait("continue-cli")
            term.wait("copilot-cli")
            term.wait("droid")
            term.wait("kimi-code")
            term.wait("kiro-cli")
            term.wait("mimo-code")
            term.wait("muse-code")
            term.wait("qwen-code")
            term.wait("zcode-cli")
            startup = json.loads((root / "runtime/startup-info.json").read_text())
            url = f"http://{startup['api_addr']}/v1/hooks/config"
            auth = "Bearer " + (root / "runtime/broker.token").read_text().strip()

            def read_policy():
                with urlopen(
                    Request(url, headers={"Authorization": auth}), timeout=3
                ) as response:
                    return json.load(response)["harness_usage"]

            original_policy = read_policy()
            missing = Request(
                url,
                method="PATCH",
                data=b'{"setting":"harness","harness":"removed-agent","enabled":true}',
                headers={"Authorization": auth, "Content-Type": "application/json"},
            )
            try:
                with urlopen(missing, timeout=3):
                    raise AssertionError("a removed custom harness was recreated")
            except HTTPError as error:
                assert error.code == 400
            assert read_policy() == original_policy

            term.key("j ")
            deadline = monotonic() + 5
            while (config := read_policy()["config"]) == original_policy["config"]:
                term.read()
                assert monotonic() < deadline, "Context capture did not update"
            for policy in [config["content"], config["harnesses"]["codex"]["content"]]:
                assert not any(
                    policy[k] for k in ("conversation_text", "tool_calls", "images")
                )
            term.wait("Space toggle")
            term.key("k")
            term.wait("▸ Agent capture")
            term.resize(39, 10)
            term.wait("Enlarge terminal")
            term.key(" ")
            # Allow the event loop to consume Space before the next resize.
            until = monotonic() + 0.3
            while monotonic() < until:
                term.read()
            assert read_policy()["enabled"], "a hidden capture control was activated"
            term.resize(100, 28)
            term.wait("Agent capture")
            term.key(" ")
            until = monotonic() + 5
            while read_policy()["enabled"]:
                term.read()
                assert monotonic() < until, "Space did not disable capture"
            term.wait("Space toggle")
            term.key("2")
            term.wait("No routes")
            assert not (root / "runtime/model-route.routes").exists(), (
                "browsing started a routing worker"
            )
            term.key("i")
            term.wait("Catalog file")
            term.key(str(catalog) + "\r")
            term.wait("Original model")
            term.key("\r")
            term.wait("Provider")
            term.key("j\r")
            term.wait("Credential")
            term.wait("team")
            term.key("\r")
            term.wait("Model")
            # Wait for model discovery to complete. The first row follows the client.
            term.wait("m type model")
            term.wait("Follow client")
            term.key("\r")
            term.wait("test / team / Follow client")
            state = subprocess.check_output([binary, "model-route", "state"], env=env)
            assert json.loads(state)["selections"] == {
                "codex": {"provider": "test", "credential": "team"}
            }
            term.key("\r")
            term.wait("Provider")
            term.key("j\r")
            term.wait("Credential")
            term.key("\r")
            term.wait("m type model")
            term.key("j\r")
            term.wait("test / team / a")
            state = subprocess.check_output([binary, "model-route", "state"], env=env)
            assert json.loads(state)["selections"] == {
                "codex": {"provider": "test", "credential": "team", "model": "a"}
            }
            term.key("\r")
            term.wait("Provider")
            term.key("\r")
            term.wait("Model routes")
            assert not json.loads(
                subprocess.check_output([binary, "model-route", "state"], env=env)
            )["selections"]
            term.key("i")
            term.wait("Catalog file")
            term.key("catalog-draft.json")
            term.wait("catalog-draft.json")
        term.wait("Offline")
        term.key("\r")
        with running_broker(binaries, root, env):
            term.wait("Online")
            term.wait("Enter save")
            term.wait("catalog-draft.json")
            term.key("\x1b")
            term.wait("Original model")
            term.key("1")
            term.wait("Observed agents")
            # Hold the worker startup lock so the route-state read cannot finish.
            # Quitting this second TUI must return the shell while it is held.
            with (root / "runtime/model-route.start.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with terminal(binary, env) as reading:
                    reading.wait("Online")
                    reading.key("2")
                    reading.wait("Working")
                    reading.key("1")
                    reading.wait("Observed agents")
            with (root / "runtime/model-route.start.lock").open("a") as lock:
                with terminal(binary, env) as writing:
                    writing.wait("Online")
                    writing.key("2")
                    writing.wait("Original model")
                    writing.key("i")
                    writing.wait("Catalog file")
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    writing.key(str(catalog) + "\r")
                    writing.wait("Saving")
                    writing.key("\x03")

    print(
        "PASS interactive terminal, offline/reconnect, four-page navigation, homepage palette, live rates, resize, hidden controls, mixed capture update, "
        "catalog import, offline draft retention, follow-client and fixed model selection, disable, SIGTERM restoration, quit during read and contended import"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    with TemporaryDirectory(prefix="abyss-tui-") as directory:
        verify(parser.parse_args().bin_dir.resolve(), Path(directory).resolve())
