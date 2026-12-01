"""Filtering, classification, and redaction rules for Agent plaintext capture.

This module has no mitmproxy dependency. Keeping the rules pure makes them
reusable from the CLI and straightforward to test with the repository Python.
The addon applies the same rules to live flows.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qsl, urlencode

SCHEMA = "abyss.agent-capture.v1"

# Hosts that carry Agent model requests. A leading dot matches the domain and
# every subdomain; a bare entry matches exactly. The list is deliberately
# narrow: the system proxy may see all macOS traffic, but the addon only ever
# stores flows whose host appears here.
DEFAULT_ALLOWED_HOSTS: tuple[str, ...] = (
    "api.anthropic.com",
    "claude.ai",
    "generativelanguage.googleapis.com",
    ".googleapis.com",
    "gemini.google.com",
    "aistudio.google.com",
    "api.openai.com",
    "chatgpt.com",
    ".chatgpt.com",
    "api.deepseek.com",
    "api.moonshot.cn",
    "api.moonshot.ai",
    "open.bigmodel.cn",
    "api.minimax.chat",
    "api.x.ai",
    "openrouter.ai",
    "api.groq.com",
    "api.mistral.ai",
    "api.together.xyz",
    "api.githubcopilot.com",
)

REDACTED = "<redacted>"

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "anthropic-api-key",
        "openai-api-key",
        "x-auth-token",
    }
)


def normalize_name(name: str) -> str:
    """Normalize a header, JSON, form, or query name for comparison.

    Stripping punctuation and lowercasing makes ``access_token``,
    ``access-token``, and ``accessToken`` compare equal.
    """
    return re.sub(r"[^a-z0-9]", "", name.strip().lower())


SENSITIVE_QUERY_NAMES = frozenset(
    normalize_name(name)
    for name in (
        "api_key",
        "apikey",
        "key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "secret",
        "private_key",
        "secret_key",
        "code",
        "signature",
        "sig",
        "password",
        "authorization",
    )
)

SENSITIVE_FIELD_NAMES = frozenset(
    normalize_name(name)
    for name in (
        "api_key",
        "apikey",
        "api_key_id",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "secret",
        "secret_key",
        "private_key",
        "password",
        "authorization",
        "bearer",
        "session_token",
        "auth_token",
        "token",
        "credential",
        "credentials",
        "cookie",
    )
)

_URL_HEADERS = frozenset({"location", "referer"})

# Paths that never carry a model request. Checked before the model patterns so
# telemetry can never be recorded merely because it shares an allowlisted host.
_TELEMETRY_PATH = re.compile(
    r"/(?:otlp|analytics|telemetry|metrics|sentry|statsig|collect|crash|report|"
    r"logs?|g/collect)(?:/|$|[-_.])"
)

_MODEL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"/v1/messages(?:/|$)",
        r"/v1/complete(?:/|$)",
        r"/v1/chat/completions(?:/|$)",
        r"/v1/responses(?:/|$)",
        r"/backend-api/(?:f/)?conversation(?:/|$)",
        r"/backend-api/codex/",
        r"/v1(?:beta|alpha|internal)?/models/[^/]+:(?:stream)?[Gg]enerate[Cc]ontent",
        r"/v1(?:beta|alpha|internal)?/models/[^/]+/(?:stream)?[Gg]enerate[Cc]ontent",
        r"/batchexecute(?:/|$)",
        r"/assistant(?:/|$)",
        r"/chat_conversations?/[^/]+/(?:completion|message)",
        r"/completion(?:/|$)",
    )
)

# Known model endpoints where a structured POST is a model request even when the
# provider did not use one of the well-known path shapes.
_MODEL_HOSTS = frozenset(
    {
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "api.openai.com",
        "api.deepseek.com",
        "api.moonshot.cn",
        "api.moonshot.ai",
        "open.bigmodel.cn",
        "api.minimax.chat",
        "api.x.ai",
        "openrouter.ai",
        "api.groq.com",
        "api.mistral.ai",
        "api.together.xyz",
        "api.githubcopilot.com",
    }
)

_TEXT_CONTENT_TYPE_PREFIXES = (
    "text/",
    "application/json",
    "application/x-ndjson",
    "application/problem+json",
    "application/xml",
    "application/graphql",
    "application/x-www-form-urlencoded",
    "application/javascript",
)

_MODEL_CONTENT_TYPE_PREFIXES = (
    "application/json",
    "application/grpc",
    "application/x-ndjson",
    "text/event-stream",
)

_METHODS_WITH_MODEL_REQUESTS = frozenset({"POST", "PUT", "PATCH"})


@dataclass(frozen=True)
class Decision:
    """Whether a flow is stored and why."""

    capture: bool
    kind: str
    reason: str


def host_allowed(host: str, allowed_hosts: Sequence[str]) -> bool:
    """Return whether *host* matches one of the allowlist entries."""
    candidate = host.strip().lower().rstrip(".")
    if not candidate:
        return False
    for entry in allowed_hosts:
        pattern = entry.strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("."):
            if candidate == pattern[1:] or candidate.endswith(pattern):
                return True
        elif candidate == pattern:
            return True
    return False


def allow_hosts_regex(allowed_hosts: Sequence[str]) -> str:
    """Build an anchored mitmproxy ``allow_hosts`` regex for the allowlist.

    mitmproxy intercepts only hosts matching this expression and tunnels every
    other connection, so a system-proxy capture does not break unrelated apps.
    """
    parts: list[str] = []
    for entry in allowed_hosts:
        pattern = entry.strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("."):
            parts.append(rf"(?:[^.]+\.)*{re.escape(pattern[1:])}")
        else:
            parts.append(re.escape(pattern))
    if not parts:
        # Never match anything: the runtime must not fall back to intercepting
        # all hosts when the effective allowlist is intentionally empty.
        return r"^$"
    # mitmproxy matches allow_hosts against host:port for CONNECT requests.
    return r"^(?:" + "|".join(parts) + r")(?::\d+)?$"


def is_model_request(
    method: str,
    host: str,
    path: str,
    content_type: str = "",
    is_websocket: bool = False,
) -> bool:
    """Classify a request as an Agent model request.

    The rules are intentionally conservative: a matching provider path, or a
    structured POST to a known model endpoint. Telemetry paths are rejected
    first even when they share an allowlisted host. Provider WebSocket upgrades
    are model requests even though their method is GET; the prompt and streamed
    responses travel as frames handled by the addon.
    """
    path_only = path.split("?", 1)[0]
    if _TELEMETRY_PATH.search(path_only):
        return False
    if is_websocket and any(
        pattern.search(path_only) for pattern in _MODEL_PATH_PATTERNS
    ):
        return True
    if method.upper() not in _METHODS_WITH_MODEL_REQUESTS:
        return False
    if any(pattern.search(path_only) for pattern in _MODEL_PATH_PATTERNS):
        return True
    normalized = content_type.split(";", 1)[0].strip().lower()
    return host.strip().lower() in _MODEL_HOSTS and normalized.startswith(
        _MODEL_CONTENT_TYPE_PREFIXES
    )


def decide(
    method: str,
    host: str,
    path: str,
    content_type: str,
    allowed_hosts: Sequence[str],
    capture_all: bool = False,
    is_websocket: bool = False,
) -> Decision:
    """Decide whether a flow should be recorded."""
    if not host_allowed(host, allowed_hosts):
        return Decision(False, "other", "host is not allowlisted")
    if capture_all:
        return Decision(True, "all", "capture-all is enabled")
    if is_model_request(method, host, path, content_type, is_websocket):
        return Decision(True, "model", "matched a model request rule")
    return Decision(False, "other", "not a model request")


def redact_url(value: str, keep_credentials: bool = False) -> str:
    """Redact credential-shaped query parameters in a URL-valued header."""
    base, separator, query = value.partition("?")
    if not separator or not query:
        return value
    return base + redact_path("?" + query, keep_credentials)


def redact_headers(
    headers: Iterable[tuple[str, str]],
    keep_credentials: bool = False,
) -> list[list[str]]:
    """Return header pairs with sensitive values replaced.

    Credential headers are replaced wholesale; URL-valued headers such as
    ``Location`` and ``Referer`` keep their non-secret components and have only
    credential-shaped query parameters redacted.
    """
    redacted: list[list[str]] = []
    for name, value in headers:
        normalized = name.strip().lower()
        if not keep_credentials:
            if normalized in SENSITIVE_HEADERS:
                value = REDACTED
            elif normalized in _URL_HEADERS:
                value = redact_url(value, keep_credentials)
        redacted.append([name, value])
    return redacted


def redact_path(path: str, keep_credentials: bool = False) -> str:
    """Redact credential-shaped query parameters in a request path."""
    base, separator, query = path.partition("?")
    if not separator or not query:
        return path
    pairs = parse_qsl(query, keep_blank_values=True)
    redacted = [
        (name, REDACTED)
        if not keep_credentials and normalize_name(name) in SENSITIVE_QUERY_NAMES
        else (name, value)
        for name, value in pairs
    ]
    if redacted == pairs:
        return path
    return f"{base}?{urlencode(redacted)}"


def redact_json(value: Any, keep_credentials: bool = False) -> Any:
    """Recursively redact credential-shaped object members."""
    if isinstance(value, Mapping):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            if (
                not keep_credentials
                and isinstance(key, str)
                and normalize_name(key) in SENSITIVE_FIELD_NAMES
            ):
                redacted[key] = REDACTED
            else:
                redacted[key] = redact_json(item, keep_credentials)
        return redacted
    if isinstance(value, list):
        return [redact_json(item, keep_credentials) for item in value]
    return value


def _redact_json_text(text: str, keep_credentials: bool) -> str:
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        # Malformed or concatenated JSON must not bypass redaction.
        return _redact_key_value_text(text, keep_credentials)
    redacted = redact_json(parsed, keep_credentials)
    if redacted == parsed:
        return text
    return json.dumps(redacted, ensure_ascii=False, separators=(",", ":"))


def _redact_sse_text(text: str, keep_credentials: bool) -> str:
    """Redact JSON payloads in a server-sent event stream."""
    result: list[str] = []
    for line in text.split("\n"):
        marker = line.find("data:")
        if marker == -1:
            result.append(line)
            continue
        prefix = line[: marker + len("data:")]
        payload = line[marker + len("data:") :].strip()
        if not payload or payload == "[DONE]":
            result.append(line)
            continue
        result.append(f"{prefix} {_redact_json_text(payload, keep_credentials)}")
    return "\n".join(result)


def _redact_ndjson_text(text: str, keep_credentials: bool) -> str:
    """Redact credential fields in newline-delimited JSON."""
    result: list[str] = []
    for line in text.split("\n"):
        if not line.strip():
            result.append(line)
            continue
        result.append(_redact_json_text(line, keep_credentials))
    return "\n".join(result)


_KEY_VALUE_TEXT = re.compile(
    r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"client[_-]?secret|secret[_-]?key|private[_-]?key|session[_-]?token|"
    r"auth[_-]?token|password|authorization|token|secret|credential)\b)"
    r"([\"']?)(\s*[:=]\s*)([\"']?)([^\s&\"',;]+)"
)

_BEARER_TEXT = re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]+)")


def _redact_key_value_text(text: str, keep_credentials: bool) -> str:
    """Fallback redaction for unparsed text (including form-like WebSocket frames)."""
    if keep_credentials:
        return text
    text = _BEARER_TEXT.sub(r"\1 <redacted>", text)
    return _KEY_VALUE_TEXT.sub(
        lambda match: (
            f"{match.group(1)}{match.group(2)}{match.group(3)}"
            f"{match.group(4)}{REDACTED}"
        ),
        text,
    )


def _redact_form_text(text: str, keep_credentials: bool) -> str:
    try:
        pairs = parse_qsl(text, keep_blank_values=True)
    except ValueError:
        return text
    if not pairs:
        return text
    redacted_pairs = [
        (name, REDACTED)
        if not keep_credentials and normalize_name(name) in SENSITIVE_FIELD_NAMES
        else (name, value)
        for name, value in pairs
    ]
    if redacted_pairs == pairs:
        return text
    return urlencode(redacted_pairs)


def is_text_content_type(content_type: str) -> bool:
    """Return whether a body can be represented as plain text."""
    normalized = content_type.split(";", 1)[0].strip().lower()
    return normalized.startswith(_TEXT_CONTENT_TYPE_PREFIXES)


def body_record(
    content: bytes | None,
    content_type: str,
    max_bytes: int,
    keep_credentials: bool = False,
) -> dict[str, Any]:
    """Describe a request or response body for the JSONL record.

    Text bodies are stored as UTF-8 with credential-shaped JSON members and
    form fields redacted. Other payloads are stored as base64 so protobuf and
    other binary formats remain available for offline inspection. Every record
    carries the full-body SHA-256 and a truncation flag.
    """
    if content is None:
        return {"encoding": "absent", "bytes": 0}
    total_bytes = len(content)
    record: dict[str, Any] = {
        "bytes": total_bytes,
        "sha256": hashlib.sha256(content).hexdigest(),
        "truncated": False,
    }
    if is_text_content_type(content_type):
        # Redact the complete body before applying the size limit. Truncating
        # first would leave credential fields from the prefix readable because
        # the remaining text is no longer valid JSON.
        text = content.decode("utf-8", "replace")
        normalized = content_type.split(";", 1)[0].strip().lower()
        if not keep_credentials:
            if normalized.startswith("application/json"):
                text = _redact_json_text(text, keep_credentials)
            elif normalized.startswith("application/x-ndjson"):
                text = _redact_ndjson_text(text, keep_credentials)
            elif normalized.startswith("text/event-stream"):
                text = _redact_sse_text(text, keep_credentials)
            elif normalized.startswith("application/x-www-form-urlencoded"):
                text = _redact_form_text(text, keep_credentials)
            else:
                text = _redact_key_value_text(text, keep_credentials)
        encoded = text.encode("utf-8")
        if len(encoded) > max_bytes:
            text = encoded[:max_bytes].decode("utf-8", "replace")
            record["truncated"] = True
        record.update({"encoding": "utf-8", "text": text})
    else:
        truncated = total_bytes > max_bytes
        record.update(
            {
                "encoding": "base64",
                "base64": base64.b64encode(content[:max_bytes]).decode("ascii"),
                "truncated": truncated,
            }
        )
    return record


def websocket_content_type(is_text: bool, content: bytes) -> str:
    """Map a WebSocket frame to the body content type used for redaction."""
    if not is_text:
        return "application/octet-stream"
    stripped = content.lstrip()
    if stripped.startswith((b"{", b"[")):
        return "application/json"
    if stripped.startswith(b"data:"):
        return "text/event-stream"
    return "text/plain"


def websocket_record(
    flow_id: str,
    captured_at: str,
    host: str,
    path: str,
    from_client: bool,
    message_type: str,
    is_text: bool,
    content: bytes,
    max_bytes: int,
) -> dict[str, Any]:
    """Build one stored WebSocket frame record with a redacted path and body."""
    return {
        "schema": SCHEMA,
        "kind": "websocket_message",
        "id": flow_id,
        "captured_at": captured_at,
        "host": host,
        "path": redact_path(path),
        "from_client": from_client,
        "message_type": message_type,
        "body": body_record(
            content,
            websocket_content_type(is_text, content),
            max_bytes,
        ),
    }
