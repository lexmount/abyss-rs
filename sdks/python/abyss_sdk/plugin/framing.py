"""Length-prefixed JSON codec for plugin protocol version 1."""

import json
import struct
from typing import Any, Optional

from .errors import BrokerPluginError
from .transport import PluginTransport

MAX_JSON_FRAME_BYTES = 64 * 1024 * 1024
MAX_REQUEST_FRAME_BYTES = 256 * 1024 * 1024
MAX_STREAM_BODY_BYTES = 512_000_000
MAX_STREAM_PROJECTION_BYTES = 528_000_000


def write_json_frame(stream: PluginTransport, value: object) -> None:
    payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_JSON_FRAME_BYTES:
        raise BrokerPluginError(
            f"plugin frame payload length {len(payload)} exceeds maximum {MAX_JSON_FRAME_BYTES}"
        )
    stream.write_all(struct.pack(">I", len(payload)) + payload)


def read_json_frame(stream: PluginTransport, *, large_requests: bool = False) -> Optional[Any]:
    maximum = MAX_REQUEST_FRAME_BYTES if large_requests else MAX_JSON_FRAME_BYTES
    payload = _read_payload(stream, maximum, allow_initial_eof=True)
    if payload is None:
        return None
    frame = _decode_json(payload)
    kind = frame.get("type") if isinstance(frame, dict) else None
    if len(payload) > MAX_JSON_FRAME_BYTES and kind != "inspect_request":
        raise BrokerPluginError("only inspect_request may exceed the default frame limit")
    if kind == "inspect_request_stream":
        if not large_requests:
            raise BrokerPluginError("unexpected request stream")
        return _read_request_parts(stream, frame)
    return frame


def _read_request_parts(stream: PluginTransport, frame: dict) -> dict:
    context = frame.get("context")
    if (
        set(frame) != {"type", "context", "parse_json"}
        or not isinstance(context, dict)
        or not isinstance(context.get("request_id"), str)
        or context.get("body") != {"encoding": "utf8", "content": ""}
        or "json" not in context
        or context["json"] is not None
        or "agent" not in context
        or context["agent"] is not None
        or not isinstance(frame.get("parse_json"), bool)
    ):
        raise BrokerPluginError("invalid request stream metadata")
    raw = _read_payload(stream, MAX_STREAM_BODY_BYTES)
    assert raw is not None
    try:
        body = raw.decode("utf8")
    except UnicodeDecodeError:
        raise BrokerPluginError("invalid UTF-8 request body") from None
    del raw
    context["body"]["content"] = body
    if frame["parse_json"]:
        value = _decode_json(body.strip(" \t\r\n\f"))
        if not isinstance(value, (dict, list)):
            raise BrokerPluginError("expected a JSON object or array")
        context["json"] = value
    projection = _read_payload(stream, MAX_STREAM_PROJECTION_BYTES)
    assert projection is not None
    context["agent"] = _decode_json(projection)
    agent = context["agent"]
    if agent is not None and (not isinstance(agent, dict) or "type" in agent):
        raise BrokerPluginError("invalid request projection")
    return {"type": "inspect_request", "context": context}


def _invalid_constant(_name: str) -> None:
    raise ValueError("non-JSON number")


def _decode_json(payload: Any) -> Any:
    try:
        # json.loads accepts UTF-16 and UTF-32 bytes automatically. The
        # protocol requires UTF-8 for every section, including projections.
        if isinstance(payload, bytearray):
            payload = payload.decode("utf-8")
        return json.loads(payload, parse_constant=_invalid_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BrokerPluginError("decode broker plugin JSON frame") from None


def _read_payload(
    stream: PluginTransport, maximum: int, *, allow_initial_eof: bool = False
) -> Optional[bytearray]:
    header = _read_exact(stream, 4, allow_initial_eof=allow_initial_eof)
    if header is None:
        return None
    length = struct.unpack(">I", header)[0]
    if length > maximum:
        raise BrokerPluginError(f"plugin frame payload length {length} exceeds maximum {maximum}")
    return _read_exact(stream, length, allow_initial_eof=False)


def _read_exact(
    stream: PluginTransport, size: int, *, allow_initial_eof: bool
) -> Optional[bytearray]:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(min(size - len(chunks), 1024 * 1024))
        if not chunk:
            if allow_initial_eof and not chunks:
                return None
            raise BrokerPluginError("broker plugin stream ended within a frame")
        chunks.extend(chunk)
    return chunks
