"""Guard the Crush fixture and let the concurrent title stream finish before exit."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path


def permits_view(payload: str, probe: Path) -> bool:
    # Noninteractive Crush auto-approves outside-workspace reads. Accept only
    # the fixture itself, without resolving paths supplied by the model.
    try:
        event = json.loads(payload)
    except json.JSONDecodeError:
        return False
    if not isinstance(event, dict) or event.get("tool_name") != "view":
        return False
    params = event.get("tool_input")
    if not isinstance(params, dict) or params.keys() - {"file_path", "offset", "limit"}:
        return False
    path = params.get("file_path")
    return (
        isinstance(path, str)
        and Path(path) in (Path(probe.name), probe)
        and not probe.is_symlink()
        and probe.is_file()
    )


def wait_for_title(path: Path) -> None:
    # v1.1.0 cancels outstanding title calls when the CLI exits. It tries the
    # small model first and retries with the large one on error or length.
    # The hook timeout bounds this wait just beyond Crush's own 60s timeout.
    with path.open(encoding="utf-8") as log:
        while True:
            position = log.tell()
            line = log.readline()
            if not line.endswith("\n"):
                log.seek(position)
                time.sleep(0.1)
                continue
            if json.loads(line)["msg"].startswith(
                (
                    "Generated title with ",
                    "Title generation hit token limit with large model",
                    "Error generating title with large model",
                )
            ):
                return


if __name__ == "__main__":
    if not permits_view(sys.stdin.read(), Path(sys.argv[1])):
        print("Only view of probe.txt is allowed", file=sys.stderr)
        sys.exit(2)
    wait_for_title(Path(sys.argv[2]))
