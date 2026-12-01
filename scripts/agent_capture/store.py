"""Append-only JSONL storage for captured exchanges.

Records are written one JSON object per line, flushed immediately so an
interrupted capture leaves readable evidence. The file is created mode 0600
because request and response bodies may contain sensitive model content.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Iterator


class CaptureStore:
    """Write and read capture records for one runtime directory."""

    def __init__(self, path: Path) -> None:
        self._path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = path.open("a", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            # A non-POSIX filesystem may not support mode changes; the capture
            # is still usable and the caller sees the actual path.
            pass
        self._closed = False

    @property
    def path(self) -> Path:
        return self._path

    def write(self, record: dict[str, Any]) -> None:
        if self._closed:
            raise RuntimeError("capture store is closed")
        self._handle.write(
            json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        )
        self._handle.write("\n")
        self._handle.flush()

    def close(self) -> None:
        if not self._closed:
            self._handle.close()
            self._closed = True

    def __enter__(self) -> "CaptureStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def iter_records(path: Path) -> Iterator[dict[str, Any]]:
    """Yield records from *path*, skipping an incomplete trailing line."""
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict):
                yield record


def read_records(path: Path, last: int | None = None) -> list[dict[str, Any]]:
    """Return records, optionally only the most recent *last* entries."""
    records = list(iter_records(path))
    if last is not None and last >= 0:
        return records[-last:] if last else []
    return records


def count_records(path: Path) -> int:
    """Count complete JSON records, ignoring a partial trailing write."""
    return sum(1 for _ in iter_records(path))
