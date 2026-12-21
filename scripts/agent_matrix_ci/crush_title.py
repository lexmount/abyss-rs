"""Crush PreToolUse hook. Let the concurrent title stream finish before exit."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path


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
    wait_for_title(Path(sys.argv[1]))
