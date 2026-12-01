"""mitmproxy addon that records Agent model-request plaintext.

The runtime CLI starts this addon through ``mitmdump -s``. Configuration arrives
in the environment so the addon needs no mitmproxy option plumbing:

``AGENT_CAPTURE_DIR``
    Runtime directory that receives ``exchanges.jsonl``.
``AGENT_CAPTURE_HOSTS``
    Comma-separated host allowlist. Empty selects the built-in defaults.
``AGENT_CAPTURE_CAPTURE_ALL``
    ``1`` records every allowlisted flow, including non-model requests.
``AGENT_CAPTURE_MAX_BODY``
    Maximum stored text or binary body size in bytes.

Only allowlisted hosts are recorded, and every record has credential-shaped
headers and JSON fields redacted before it reaches disk.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from mitmproxy import ctx, http  # noqa: E402  (path bootstrap above)
from agent_capture import model, store  # noqa: E402

_DEFAULT_MAX_BODY = 1024 * 1024
_DEFAULT_MAX_WS_FRAMES = 4000


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _iso_timestamp(epoch: float | None) -> str:
    if epoch is None:
        return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(
        timespec="milliseconds"
    )


class AgentCaptureAddon:
    """Record allowlisted Agent exchanges as plaintext JSONL records."""

    def __init__(self) -> None:
        self._root = Path(os.environ.get("AGENT_CAPTURE_DIR", "agent-capture"))
        if "AGENT_CAPTURE_HOSTS" in os.environ:
            hosts = os.environ["AGENT_CAPTURE_HOSTS"]
            self._allowed_hosts = tuple(
                entry.strip() for entry in hosts.split(",") if entry.strip()
            )
        else:
            self._allowed_hosts = model.DEFAULT_ALLOWED_HOSTS
        self._capture_all = _env_flag("AGENT_CAPTURE_CAPTURE_ALL")
        self._max_body = int(
            os.environ.get("AGENT_CAPTURE_MAX_BODY", str(_DEFAULT_MAX_BODY))
        )
        self._max_ws_frames = int(
            os.environ.get("AGENT_CAPTURE_MAX_WS_FRAMES", str(_DEFAULT_MAX_WS_FRAMES))
        )
        self._store = store.CaptureStore(self._root / "exchanges.jsonl")
        self._websocket_frames: dict[str, int] = {}
        self._websocket_truncated: set[str] = set()

    def _decision(self, flow: http.HTTPFlow) -> model.Decision:
        content_type = flow.request.headers.get("content-type", "")
        is_websocket = (
            flow.request.headers.get("upgrade", "").strip().lower() == "websocket"
        )
        return model.decide(
            flow.request.method,
            flow.request.host,
            flow.request.path,
            content_type,
            self._allowed_hosts,
            self._capture_all,
            is_websocket,
        )

    def request(self, flow: http.HTTPFlow) -> None:
        decision = self._decision(flow)
        flow.metadata["agent_capture"] = decision.capture
        flow.metadata["agent_capture_kind"] = decision.kind
        flow.metadata["agent_capture_reason"] = decision.reason

    def response(self, flow: http.HTTPFlow) -> None:
        if not flow.metadata.get("agent_capture") or flow.metadata.get(
            "agent_capture_written"
        ):
            return
        flow.metadata["agent_capture_written"] = True
        try:
            self._store.write(self._exchange_record(flow))
        except Exception as exc:  # noqa: BLE001 - capture must not break the proxy
            ctx.log.error(f"agent capture: failed to write exchange: {exc}")

    def error(self, flow: http.HTTPFlow) -> None:
        if not flow.metadata.get("agent_capture") or flow.metadata.get(
            "agent_capture_written"
        ):
            return
        flow.metadata["agent_capture_written"] = True
        try:
            self._store.write(self._exchange_record(flow))
        except Exception as exc:  # noqa: BLE001 - capture must not break the proxy
            ctx.log.error(f"agent capture: failed to write failed exchange: {exc}")

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        if not flow.metadata.get("agent_capture") or flow.websocket is None:
            return
        frames = self._websocket_frames.get(flow.id, 0)
        if frames >= self._max_ws_frames:
            if flow.id not in self._websocket_truncated:
                self._websocket_truncated.add(flow.id)
                try:
                    self._store.write(
                        {
                            "schema": model.SCHEMA,
                            "kind": "websocket_truncated",
                            "id": flow.id,
                            "captured_at": _iso_timestamp(None),
                            "host": flow.request.host,
                            "path": model.redact_path(flow.request.path),
                            "frames": frames,
                        }
                    )
                except Exception as exc:  # noqa: BLE001
                    ctx.log.error(
                        f"agent capture: failed to write truncation marker: {exc}"
                    )
            return
        self._websocket_frames[flow.id] = frames + 1
        message = flow.websocket.messages[-1]
        is_text = bool(
            getattr(
                message,
                "is_text",
                str(getattr(message, "type", "")).lower() in {"1", "text"},
            )
        )
        try:
            self._store.write(
                model.websocket_record(
                    flow_id=flow.id,
                    captured_at=_iso_timestamp(getattr(message, "timestamp", None)),
                    host=flow.request.host,
                    path=flow.request.path,
                    from_client=bool(message.from_client),
                    message_type=str(getattr(message, "type", "")),
                    is_text=is_text,
                    content=message.content or b"",
                    max_bytes=self._max_body,
                )
            )
        except Exception as exc:  # noqa: BLE001 - capture must not break the proxy
            ctx.log.error(f"agent capture: failed to write websocket frame: {exc}")

    def done(self) -> None:
        self._websocket_frames.clear()
        self._websocket_truncated.clear()
        self._store.close()

    def _exchange_record(self, flow: http.HTTPFlow) -> dict[str, Any]:
        request = flow.request
        response = flow.response
        started = getattr(request, "timestamp_start", None)
        record: dict[str, Any] = {
            "schema": model.SCHEMA,
            "kind": flow.metadata.get("agent_capture_kind", "model"),
            "reason": flow.metadata.get("agent_capture_reason", ""),
            "id": flow.id,
            "captured_at": _iso_timestamp(started),
            "scheme": request.scheme,
            "host": request.host,
            "port": request.port,
            "method": request.method,
            "path": model.redact_path(request.path),
            "http_version": request.http_version,
            "user_agent": request.headers.get("user-agent"),
            "request": {
                "headers": model.redact_headers(
                    list(request.headers.items(multi=True))
                ),
                "body": model.body_record(
                    request.get_content(),
                    request.headers.get("content-type", ""),
                    self._max_body,
                ),
            },
            "response": None,
            "error": None,
        }
        if response is not None:
            ended = getattr(response, "timestamp_end", None)
            record["response"] = {
                "status_code": response.status_code,
                "headers": model.redact_headers(
                    list(response.headers.items(multi=True))
                ),
                "body": model.body_record(
                    response.get_content(),
                    response.headers.get("content-type", ""),
                    self._max_body,
                ),
            }
            if ended is not None and started is not None:
                record["duration_ms"] = round((ended - started) * 1000, 3)
        if flow.error is not None:
            record["error"] = str(flow.error)
        return record


addons = [AgentCaptureAddon()]
