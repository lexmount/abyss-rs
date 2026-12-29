"""High-level broker plugin handshake and typed event stream."""

import re
from collections.abc import Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from threading import Lock
from typing import Any, Callable, Optional

from ..event import AgentEvent
from .errors import BrokerPluginError, HandshakeRejectedError, UnexpectedBrokerEofError
from .framing import read_json_frame, write_json_frame
from .inspection import AgentRequestContext, AgentResponseContext, RequestHandler, ResponseHandler
from .transport import PluginTransport, connect_plugin_transport, resolve_plugin_endpoint

PLUGIN_ID_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")


@dataclass(frozen=True)
class BrokerClose:
    """Deliberate final frame sent by an accepted broker session."""

    code: int
    reason: str


class AgentEventStream(Iterator[AgentEvent]):
    """Synchronous typed Agent event iterator."""

    def __init__(
        self,
        transport: PluginTransport,
        inspect: Optional[RequestHandler] = None,
        response: Optional[ResponseHandler] = None,
    ) -> None:
        self._response = response
        self._workers = ThreadPoolExecutor() if response else None
        self._write_lock = Lock()
        self._callback_error: Optional[Exception] = None
        self._inspect = inspect
        self._transport = transport
        self.close: Optional[BrokerClose] = None
        self._finished = False

    def __iter__(self) -> "AgentEventStream":
        return self

    def __next__(self) -> AgentEvent:
        if self._finished:
            if self._callback_error is not None:
                raise self._callback_error
            raise StopIteration
        try:
            while True:
                frame = read_json_frame(self._transport, large_requests=self._inspect is not None)
                if frame is None:
                    if self._callback_error is not None:
                        raise self._callback_error
                    if self._finished:
                        raise StopIteration
                    raise UnexpectedBrokerEofError
                close = _broker_close(frame, "broker_close")
                if close is not None:
                    self.close = close
                    self.close_stream()
                    raise StopIteration
                if not isinstance(frame, Mapping):
                    raise BrokerPluginError("broker session frame must be an object")
                if frame.get("type") == "agent_event":
                    return AgentEvent.from_dict(frame["event"])
                if frame.get("type") == "inspect_request" and self._inspect is not None:
                    try:
                        context = AgentRequestContext.from_dict(frame["context"])
                    except (KeyError, ValueError, TypeError):
                        raise BrokerPluginError("invalid request context") from None
                    self._reply(context.request_id, self._inspect(context))
                    # Release the last large request before blocking for the next frame.
                    del context, frame
                elif frame.get("type") == "inspect_agent_response" and self._workers:
                    self._workers.submit(
                        self._decide_response, AgentResponseContext.from_dict(frame["context"])
                    )
                else:
                    raise BrokerPluginError("unexpected broker session message")
        except StopIteration:
            raise
        except Exception as error:
            if self._callback_error is not None:
                raise self._callback_error from None
            if self._finished and isinstance(error, OSError):
                raise StopIteration from None
            self.close_stream()
            raise

    def _reply(self, request_id, decision):
        with self._write_lock:
            write_json_frame(
                self._transport,
                {
                    "type": "inspect_response",
                    "request_id": request_id,
                    "decision": decision.to_dict(),
                },
            )

    def _decide_response(self, context):
        try:
            self._reply(context.request_id, self._response(context))
        except Exception as error:
            self._callback_error = error
            self.close_stream()

    def close_stream(self) -> None:
        """Close the local transport without waiting for another broker frame."""

        if not self._finished:
            self._finished = True
            self._transport.close()
            if self._workers:
                self._workers.shutdown(wait=False, cancel_futures=True)


class BrokerPlugin:
    """One configured out-of-process consumer of broker Agent events."""

    def __init__(
        self,
        plugin_id: str,
        endpoint: Optional[str] = None,
        *,
        on_agent_request: Optional[RequestHandler] = None,
        on_agent_response: Optional[ResponseHandler] = None,
        agent_events: bool = True,
    ) -> None:
        if PLUGIN_ID_PATTERN.fullmatch(plugin_id) is None:
            raise ValueError(
                "plugin_id must contain 1-128 ASCII letters, digits, dots, underscores, or hyphens"
            )
        self._plugin_id = plugin_id
        self._endpoint = endpoint
        self._response = on_agent_response
        self._inspect = on_agent_request
        self._events = agent_events

    def connect(self) -> AgentEventStream:
        """Connect, perform the version 1 handshake, and return the event stream."""

        endpoint = resolve_plugin_endpoint(self._endpoint)
        transport = connect_plugin_transport(endpoint)
        try:
            write_json_frame(
                transport,
                {
                    "type": "plugin_hello",
                    "protocol_version": 1,
                    "plugin_id": self._plugin_id,
                    "capabilities": (["agent_events"] if self._events else [])
                    + (
                        ["agent_request", "large_request_frames", "request_body_stream"]
                        if self._inspect is not None
                        else []
                    )
                    + (["agent_response"] if self._response else []),
                },
            )
            response = read_json_frame(transport)
            if response is None:
                raise UnexpectedBrokerEofError
            rejection = _broker_close(response, "broker_error")
            if rejection is not None:
                raise HandshakeRejectedError(rejection.code, rejection.reason)
            if (
                not isinstance(response, Mapping)
                or response.get("type") != "broker_hello"
                or response.get("protocol_version") != 1
            ):
                raise BrokerPluginError("broker returned an invalid handshake response")
            return AgentEventStream(transport, self._inspect, self._response)
        except Exception:
            transport.close()
            raise

    def run(self, handler: Optional[Callable[[AgentEvent], None]] = None) -> BrokerClose:
        """Handle events until the broker deliberately closes the stream."""

        stream = self.connect()
        try:
            for event in stream:
                if handler is not None:
                    handler(event)
            if stream.close is None:
                raise UnexpectedBrokerEofError
            return stream.close
        finally:
            stream.close_stream()


def _broker_close(value: Any, kind: str) -> Optional[BrokerClose]:
    if not isinstance(value, Mapping) or value.get("type") != kind:
        return None
    code = value.get("code")
    reason = value.get("reason")
    if isinstance(code, bool) or not isinstance(code, int) or not isinstance(reason, str):
        return None
    return BrokerClose(code=code, reason=reason)
