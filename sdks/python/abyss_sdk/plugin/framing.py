"""Length-prefixed JSON codec for plugin protocol version 1."""

import json
import struct
from typing import Any, Optional

from .errors import BrokerPluginError
from .transport import PluginTransport

MAX_JSON_FRAME_BYTES = 64 * 1024 * 1024
MAX_REQUEST_FRAME_BYTES = 256 * 1024 * 1024


def write_json_frame(stream: PluginTransport, value: object) -> None:
    payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_JSON_FRAME_BYTES:
        raise BrokerPluginError(
            f"plugin frame payload length {len(payload)} exceeds maximum {MAX_JSON_FRAME_BYTES}"
        )
    stream.write_all(struct.pack(">I", len(payload)) + payload)


def read_json_frame(stream: PluginTransport, *, large_requests: bool = False) -> Optional[Any]:
    maximum = MAX_REQUEST_FRAME_BYTES if large_requests else MAX_JSON_FRAME_BYTES
    header = _read_exact(stream, 4, allow_initial_eof=True)
    if header is None:
        return None
    payload_length = struct.unpack(">I", header)[0]
    if payload_length > maximum:
        raise BrokerPluginError(
            f"plugin frame payload length {payload_length} exceeds maximum {maximum}"
        )
    payload = _read_exact(stream, payload_length, allow_initial_eof=False)
    assert payload is not None
    try:
        frame = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BrokerPluginError("decode broker plugin JSON frame") from error
    if payload_length > MAX_JSON_FRAME_BYTES and (
        not isinstance(frame, dict) or frame.get("type") != "inspect_request"
    ):
        raise BrokerPluginError("only inspect_request may exceed the default frame limit")
    return frame


def _read_exact(stream: PluginTransport, size: int, *, allow_initial_eof: bool) -> Optional[bytes]:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(size - len(chunks))
        if not chunk:
            if allow_initial_eof and not chunks:
                return None
            raise BrokerPluginError("broker plugin stream ended within a frame")
        chunks.extend(chunk)
    return bytes(chunks)
