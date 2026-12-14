"""Exercise ordinary CLI startup, personal discovery and the pinned operator channel."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from blackbox_model_route_cli import prepare, running_broker
from connector_oauth_fixture import local_connector_receiver


def run(distribution: Path, root: Path):
    binaries, env, _ = prepare(distribution, root)
    env["SSL_CERT_FILE"] = str(root / "ca/abyss-root-ca.pem")
    with (
        running_broker(binaries, root, env),
        local_connector_receiver(root) as receiver,
    ):

        def cli(*args, environment=env):
            return subprocess.run(
                [binaries / "abyss", *args],
                env=environment,
                capture_output=True,
                text=True,
                timeout=45,
            )

        if sys.platform.startswith("linux") and os.getuid() != 0:
            # Use the already-running test broker. Only acknowledge CA installation
            # inside this fixture; never invoke a privileged installer or systemd.
            shim = binaries / "sudo"
            shim.write_text('#!/bin/sh\n[ "$2" = internal ] && [ "$3" = ca-install ]\n')
            shim.chmod(0o700)
            test_env = dict(env, PATH=str(binaries) + os.pathsep + os.environ["PATH"])
            shutil.copy2(root / "broker.toml", root / "broker-config.toml")
            (root / "product-config.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "product": {"kind": "cli"},
                        "delivery_worker": {
                            "delivery": {"endpoint": "http://127.0.0.1:1/test"},
                            "authentication": {"mode": "none"},
                        },
                    }
                )
            )
            registry = root / "connectors"
            registry.mkdir(mode=0o700)
            (registry / "registry.json").write_text("invalid")
            start = cli("proxy", "start", environment=test_env)
            assert (
                start.returncode == 0
                and "Could not restore HTTPS connectors" in start.stderr
            ), start.stderr
            assert (root / "runtime/delivery-worker-startup.json").is_file()
            (registry / "registry.json").unlink()
        started = cli("connector", "list")
        assert started.returncode == 0 and json.loads(started.stdout) == [], (
            started.stderr
        )
        ready = root / "runtime/connector-control/connection.json"
        trusted = json.loads(ready.read_text())
        stale = {
            **trusted,
            "certificate_pem": (root / "ca/abyss-root-ca.pem").read_text(),
        }
        # A separate client home selects the test host without personal worker startup.
        client = root / "client"
        client.mkdir()
        remote = dict(
            env,
            ABYSS_HOME=str(client),
            ABYSS_CONNECTOR_RUNTIME_DIR=str(root / "runtime"),
        )
        ready.write_text(json.dumps(stale))
        try:
            refused = cli(
                "connector", "add", "https://fixture.invalid/events", environment=remote
            )
            assert refused.returncode != 0
        finally:
            ready.write_text(json.dumps(trusted))
        assert json.loads(cli("connector", "list").stdout) == []
        added = cli("connector", "add", receiver + "/codex", "--auth", "none")
        assert added.returncode == 0, added.stderr
        (anonymous,) = json.loads(added.stdout)
        assert not anonymous["authenticated"] and not anonymous["enabled"]
        assert cli("connector", "delete", anonymous["id"]).returncode == 0
        unsupported = cli("connector", "add", receiver + "/public", "--auth", "oauth")
        assert unsupported.returncode != 0
        assert json.loads(cli("connector", "list").stdout) == []
    print(
        "PASS personal plugin startup, independent backend startup where applicable, explicit authentication selection and refusal of an unrelated TLS identity"
    )


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        run(Path(__file__).resolve().parents[1] / "target/debug", Path(directory))
