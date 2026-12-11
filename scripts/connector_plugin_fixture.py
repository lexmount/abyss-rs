"""Launch the product connector plugin against a disposable broker."""

import json
import subprocess
import time
from urllib.parse import urlsplit


class ConnectorPlugin:
    def __init__(self, binary, startup, env):
        self.binary = binary
        self.startup = startup
        self.directory = startup.parent
        self.env = env

        self.ready = self.directory / "connector-control/connection.json"
        self.process = None

    def restart(self, **overrides):
        self.close()
        self.ready.unlink(missing_ok=True)
        self.process = subprocess.Popen(
            [self.binary, "--broker-startup-info", self.startup],
            env={**self.env, **overrides},
            stdout=subprocess.DEVNULL,
            stderr=None,
        )
        for _ in range(200):
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"connector plugin exited with {self.process.returncode}"
                )
            if self.ready.exists():
                info = json.loads(self.ready.read_text())
                assert info["worker_pid"] == self.process.pid
                assert info["broker_pid"] == json.loads(self.startup.read_text())["pid"]
                self.api = urlsplit(info["control_endpoint"]).netloc
                return self
            time.sleep(0.05)
        self.close()
        raise RuntimeError("connector plugin readiness timed out")

    def __enter__(self):
        return self.restart()

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=10)

    def __exit__(self, *_args):
        self.close()


def dashboard_plugin(binaries, root, env):
    return ConnectorPlugin(
        binaries / "abyss-connector-plugin", root / "runtime/startup-info.json", env
    )


def check_backend_isolation(plugin, control):
    """Stop the real backend uploader while the connector manager remains available."""
    from contextlib import closing
    from http.client import HTTPConnection

    name = "abyss-delivery-plugin" + plugin.binary.suffix
    config = plugin.directory / "backend-test.json"
    config.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "product": {},
                "delivery_worker": {
                    "delivery": {
                        "endpoint": "http://127.0.0.1:1/unused",
                        "spool_enabled": False,
                    }
                },
            }
        )
    )
    ready = plugin.directory / "backend-readiness.json"
    token = plugin.directory / "backend.token"
    with subprocess.Popen(
        [
            plugin.binary.with_name(name),
            "--config",
            config,
            "--startup-info-file",
            ready,
            "--control-token-file",
            token,
        ],
        env=dict(plugin.env, ABYSS_BROKER_STARTUP_INFO=str(plugin.startup)),
    ) as backend:
        try:
            for _ in range(200):
                if ready.exists():
                    break
                assert backend.poll() is None
                time.sleep(0.05)
            address = urlsplit(json.loads(ready.read_text())["control_endpoint"]).netloc
            bearer = token.read_text().strip()
            for method in ("GET", "POST"):
                with closing(HTTPConnection(address, timeout=5)) as conn:
                    conn.request(
                        method,
                        "/v1/connectors",
                        headers={"Authorization": "Bearer " + bearer},
                    )
                    assert conn.getresponse().status == 404
            control(plugin, credential=bearer, expected=401)
            plugin.close()
            with closing(HTTPConnection(address, timeout=5)) as conn:
                conn.request(
                    "GET",
                    "/v1/delivery/status",
                    headers={"Authorization": "Bearer " + bearer},
                )
                assert conn.getresponse().status == 200
            plugin.restart()
        finally:
            backend.terminate()
        backend.wait(timeout=10)
    assert control(plugin) == []
