"""Register this read-only native host for a chosen Chromium user-data directory."""

import argparse
import json
import shlex
import sys
from pathlib import Path

from companion import HOST_NAME, ORIGIN


def register(user_data, startup, policy):
    directory = user_data / "NativeMessagingHosts"
    directory.mkdir(parents=True, exist_ok=True)
    launcher = directory / (HOST_NAME + ".sh")
    command = [
        sys.executable,
        "-I",
        Path(__file__).with_name("companion.py").resolve(),
        startup.resolve(),
        policy.resolve(),
    ]
    launcher.write_text("#!/bin/sh\nexec " + shlex.join(map(str, command)) + ' "$@"\n')
    launcher.chmod(0o700)
    registration = {
        "name": HOST_NAME,
        "description": "Abyss shared proxy routing",
        "path": str(launcher.resolve()),
        "type": "stdio",
        "allowed_origins": [ORIGIN],
    }
    (directory / (HOST_NAME + ".json")).write_text(
        json.dumps(registration, indent=2) + "\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user-data-dir", type=Path, required=True)
    parser.add_argument("--startup-info", type=Path, required=True)
    parser.add_argument("--runtime-policy", type=Path, required=True)
    args = parser.parse_args()
    register(args.user_data_dir, args.startup_info, args.runtime_policy)
