"""Complete request context and decisions for broker plugin inspection."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Optional, Union

from ..event import (
    AgentEvent,
    Conversation,
    EventPurpose,
    ImageAttachment,
    _attachment,
    _conversation,
    _integer,
    _list,
    _mapping,
    _optional_string,
    _string,
)
from ..process import ProcessEntry


@dataclass(frozen=True)
class ModifyAction:
    """One explicit semantic operation; credential values are excluded from repr."""

    op: Literal[
        "set_upstream_host",
        "set_upstream_proxy",
        "set_request_path",
        "set_auth_token",
        "remove_auth_token",
        "set_model",
        "remove_model",
    ]
    value: Union[str, dict[str, Any], None] = field(default=None, repr=False)
    scheme: Literal["existing", "bearer"] = "existing"

    @classmethod
    def set_upstream_host(cls, host: str) -> "ModifyAction":
        return cls("set_upstream_host", host)

    @classmethod
    def set_upstream_proxy(cls, settings: Mapping[str, Any]) -> "ModifyAction":
        return cls("set_upstream_proxy", dict(settings))

    @classmethod
    def set_request_path(cls, path: str) -> "ModifyAction":
        return cls("set_request_path", path)

    @classmethod
    def set_auth_token(
        cls, token: str, *, scheme: Literal["existing", "bearer"] = "existing"
    ) -> "ModifyAction":
        return cls("set_auth_token", token, scheme)

    @classmethod
    def remove_auth_token(cls) -> "ModifyAction":
        return cls("remove_auth_token")

    @classmethod
    def set_model(cls, model: str) -> "ModifyAction":
        return cls("set_model", model)

    @classmethod
    def remove_model(cls) -> "ModifyAction":
        return cls("remove_model")

    def to_dict(self) -> dict[str, Any]:
        if self.op == "set_auth_token" and self.scheme != "existing":
            return {"op": self.op, "value": self.value, "scheme": self.scheme}
        if self.op not in ("remove_auth_token", "remove_model"):
            return {"op": self.op, "value": self.value}
        return {"op": self.op}


@dataclass(frozen=True)
class RequestDecision:
    """Explicit result; the SDK never compares or returns the callback context."""

    action: Literal["allow", "block", "modify"]
    reason: Optional[str] = None
    actions: tuple[ModifyAction, ...] = ()

    @classmethod
    def allow(cls) -> "RequestDecision":
        return cls("allow")

    @classmethod
    def block(cls, reason: str) -> "RequestDecision":
        return cls("block", reason=reason)

    @classmethod
    def modify(cls, actions: Iterable[ModifyAction]) -> "RequestDecision":
        return cls("modify", actions=tuple(actions))

    def to_dict(self) -> dict[str, Any]:
        if self.action == "modify":
            return {"action": self.action, "actions": [action.to_dict() for action in self.actions]}
        if self.action == "block":
            return {"action": self.action, "reason": self.reason}
        return {"action": self.action}


def _validate_entry(value: Any) -> None:
    entry = _mapping(value, "entry_point")
    if entry.get("kind") == "script" and set(entry) == {"kind", "path"} and _string(entry, "path"):
        return
    if (
        set(entry) == {"kind", "runtime", "name"}
        and entry["kind"] == "module"
        and entry["runtime"] == "python"
    ):
        name = _string(entry, "name")
        if len(name) <= 255 and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*", name
        ):
            return
    raise ValueError("invalid process entry")


def _validate_metadata(fields: Mapping[str, Any]) -> None:
    """Check scalar and collection types. Dataclass constructors enforce field names."""
    for name in ("flow_id", "request_id", "ingress", "destination", "method", "path"):
        _string(fields, name)
    for name in ("destination_host", "server_name", "authority", "proxy_endpoint", "auth_token"):
        _optional_string(fields, name)
    for name in ("websocket", "auth_token_writable", "model_writable"):
        if not isinstance(fields[name], bool):
            raise TypeError(f"{name} must be a boolean")
    if _integer(fields, "sequence") < 1 or fields["message_type"] not in ("text", "binary", None):
        raise ValueError("invalid message metadata")
    if fields["parsing_status"] not in ("parsed", "unknown_protocol", "invalid_payload"):
        raise ValueError("invalid request parsing status")
    for pair in _list(fields["headers"], "headers"):
        if len(_list(pair, "header")) != 2 or not all(isinstance(item, str) for item in pair):
            raise TypeError("expected a header pair")
    if fields["source_process"] is not None:
        process = _mapping(fields["source_process"], "source_process")
        for name in ("pid", "pid_version"):
            if process[name] is not None and _integer(process, name) < 0:
                raise ValueError("negative process identifier")
        for name in ("name", "executable_path", "application_id", "working_directory"):
            _optional_string(process, name)
        if process["entry_point"] is not None:
            _validate_entry(process["entry_point"])
    if fields["harness"] is not None:
        harness = _mapping(fields["harness"], "harness")
        _string(harness, "id")
        for name in ("version", "turn_id", "subagent_id", "parent_subagent_id"):
            _optional_string(harness, name)
        if harness["purpose"] not in ("session_title", "compaction", "prewarm", None):
            raise ValueError("invalid harness purpose")


@dataclass(frozen=True)
class RequestSourceProcess:
    """OS metadata for the source process. Identifiable loopback clients supply a PID."""

    pid: Optional[int]
    pid_version: Optional[int]
    name: Optional[str]
    executable_path: Optional[str]
    application_id: Optional[str]
    entry_point: Optional[ProcessEntry]
    working_directory: Optional[str]


@dataclass(frozen=True)
class RequestHarness:
    """Harness identity and request-side declarations independent of audit policy."""

    id: str
    version: Optional[str]
    turn_id: Optional[str]
    subagent_id: Optional[str]
    parent_subagent_id: Optional[str]
    purpose: Optional[EventPurpose]


@dataclass(frozen=True)
class DecodedContent:
    """Lossless UTF-8 text or base64-encoded binary content."""

    encoding: Literal["utf8", "base64"]
    content: str


@dataclass(frozen=True)
class AgentRequestProjection:
    """Known request-side content, without invented response or usage fields."""

    protocol: str
    provider: str
    model: Optional[str]
    conversation: Conversation
    attachments: tuple[ImageAttachment, ...]
    tools: Any
    previous_response_id: Optional[str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AgentRequestProjection":
        fields = dict(value)
        for name in ("protocol", "provider"):
            _string(fields, name)
        for name in ("model", "previous_response_id"):
            _optional_string(fields, name)
        fields["conversation"] = _conversation(fields["conversation"])
        fields["attachments"] = tuple(
            _attachment(item) for item in _list(fields["attachments"], "attachments")
        )
        return cls(**fields)


@dataclass(frozen=True)
class AgentRequestContext:
    """Full context before forwarding; credential headers are omitted."""

    flow_id: str
    request_id: str
    ingress: str
    source_process: Optional[RequestSourceProcess]
    destination: str
    destination_host: Optional[str]
    server_name: Optional[str]
    authority: Optional[str]
    proxy_endpoint: Optional[str]
    method: str
    path: str
    websocket: bool
    sequence: int
    message_type: Optional[Literal["text", "binary"]]
    headers: list[list[str]]
    body: DecodedContent
    json: Any
    parsing_status: Literal["parsed", "unknown_protocol", "invalid_payload"]
    harness: Optional[RequestHarness]
    auth_token: Optional[str] = field(repr=False)
    auth_token_writable: bool
    model_writable: bool
    agent: Optional[AgentRequestProjection]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AgentRequestContext":
        fields = dict(value)
        _validate_metadata(fields)
        fields["body"] = DecodedContent(**fields["body"])
        if fields["source_process"] is not None:
            fields["source_process"] = RequestSourceProcess(**fields["source_process"])
        if fields["harness"] is not None:
            fields["harness"] = RequestHarness(**fields["harness"])
        if fields["agent"] is not None:
            fields["agent"] = AgentRequestProjection.from_dict(fields["agent"])
        return cls(**fields)


RequestHandler = Callable[[AgentRequestContext], RequestDecision]


@dataclass(frozen=True)
class AgentResponseContext:
    """Normalized exchange awaiting delivery to the Harness."""

    related_request_id: Optional[str]
    harness: str

    request_id: str
    flow_id: str
    method: str
    path: str
    status: int
    events: tuple[AgentEvent, ...]
    stream_id: Optional[str] = None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AgentResponseContext":
        return cls(
            **{**value, "events": tuple(AgentEvent.from_dict(event) for event in value["events"])}
        )


@dataclass(frozen=True)
class ResponseDecision:
    """Allow delivery or replace the response with a broker error."""

    action: Literal["allow", "block"]
    reason: Optional[str] = None

    @classmethod
    def allow(cls) -> "ResponseDecision":
        return cls("allow")

    @classmethod
    def block(cls, reason: str) -> "ResponseDecision":
        return cls("block", reason)

    def to_dict(self) -> dict[str, Any]:
        return (
            {"action": "allow"}
            if self.action == "allow"
            else {"action": "block", "reason": self.reason}
        )


ResponseHandler = Callable[[AgentResponseContext], ResponseDecision]
