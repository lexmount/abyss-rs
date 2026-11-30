#!/usr/bin/env python3
"""Drive the terminal dashboard through a PTY with its real broker and routing worker."""

import argparse
import codecs
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import termios
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.request import Request, urlopen

import pyte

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


@contextmanager
def terminal(binary, env):
    master, slave = pty.openpty()
    term = Terminal(master)
    term.resize(100, 28)
    original = termios.tcgetattr(slave)
    try:
        with subprocess.Popen(
            [binary, "tui"],
            env={**env, "TERM": "xterm-256color", "COLORTERM": "truecolor"},
            stdin=slave,
            stdout=slave,
            stderr=slave,
        ) as child:
            try:
                yield term
                term.key("q")
                assert child.wait(timeout=5) == 0
                assert termios.tcgetattr(slave) == original, "raw mode was not restored"
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        os.close(slave)


def verify(distribution, root):
    binaries, env, catalog = prepare(distribution, root)
    binary = binaries / "abyss"
    redirected = subprocess.run(
        [binary, "tui"], env=env, capture_output=True, stdin=subprocess.DEVNULL
    )
    assert redirected.returncode and b"interactive terminal" in redirected.stderr
    with terminal(binary, env) as term:
        term.wait("Broker offline")
        with running_broker(binaries, root, env):
            term.wait("Online")
            term.wait("No Agent activity")
            term.key("2")
            term.wait("Connections")
            term.wait("No open connections")
            term.resize(39, 10)
            term.wait("Enlarge terminal")
            term.resize(100, 28)
            term.wait("Connections")
            term.key("4")
            term.wait("Agent capture")
            term.key(" ")
            term.wait("Off")
            startup = json.loads((root / "runtime/startup-info.json").read_text())
            url = f"http://{startup['api_addr']}/v1/hooks/config"
            auth = "Bearer " + (root / "runtime/broker.token").read_text().strip()
            for _ in range(100):
                with urlopen(
                    Request(url, headers={"Authorization": auth}), timeout=3
                ) as response:
                    if not json.load(response)["harness_usage"]["enabled"]:
                        break
                sleep(0.05)
            else:
                raise AssertionError("Space did not disable capture")
            term.key("3")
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
            # Wait for model discovery to complete before selecting its first result.
            term.wait("m type model")
            term.key("\r")
            term.wait("Model routes")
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
            term.key("1")
            term.wait("Observed agents")
        term.wait("Offline")
    print(
        "PASS interactive terminal, offline/reconnect, live traffic, resize, capture update, "
        "catalog import, model selection, disable, terminal restoration"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    with TemporaryDirectory(prefix="abyss-tui-") as directory:
        verify(parser.parse_args().bin_dir.resolve(), Path(directory).resolve())
