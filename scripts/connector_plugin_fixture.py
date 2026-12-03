"""Launch the product delivery plugin against a disposable broker."""

import json
import subprocess
import time
from urllib.parse import urlsplit


class DeliveryPlugin:
    def __init__(self, binary, startup, env, config=None):
        self.binary = binary
        self.startup = startup
        self.directory = startup.parent
        self.env = dict(env, ABYSS_BROKER_STARTUP_INFO=str(startup))
        self.config = config
        self.token_file = self.directory / "delivery-control.token"
        self.ready = self.directory / "delivery-worker-startup.json"
        self.process = None

    def restart(self, **overrides):
        self.close()
        self.ready.unlink(missing_ok=True)
        cfg = self.config
        if cfg is None:
            cfg = self.directory / "connector-test-product.json"
            cfg.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "product": {},
                        "delivery_worker": {
                            "delivery": {
                                "endpoint": "http://127.0.0.1:1/test-ingest",
                                "spool_enabled": False,
                            }
                        },
                    }
                )
            )
        self.process = subprocess.Popen(
            [
                self.binary,
                "--config",
                cfg,
                "--startup-info-file",
                self.ready,
                "--control-token-file",
                self.token_file,
            ],
            env={**self.env, **overrides},
            stdout=subprocess.DEVNULL,
            stderr=None,
        )
        for _ in range(200):
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"delivery plugin exited with {self.process.returncode}"
                )
            if self.ready.exists():
                info = json.loads(self.ready.read_text())
                assert info["worker_pid"] == self.process.pid
                assert info["broker_pid"] == json.loads(self.startup.read_text())["pid"]
                self.api = urlsplit(info["control_endpoint"]).netloc
                return self
            time.sleep(0.05)
        self.close()
        raise RuntimeError("delivery plugin readiness timed out")

    def __enter__(self):
        return self.restart()

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=10)

    def __exit__(self, *_args):
        self.close()


def dashboard_plugin(binaries, root, env):
    return DeliveryPlugin(
        binaries / "abyss-delivery-plugin", root / "runtime/startup-info.json", env
    )
