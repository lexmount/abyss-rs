"""Platform-local stream connection used by the plugin runtime."""

import errno
import json
import os
import socket
from pathlib import Path
from typing import Optional, Protocol

from .errors import BrokerPluginError


class PluginTransport(Protocol):
    """Minimal byte-stream operations required by plugin framing."""

    def read(self, size: int) -> bytes: ...

    def write_all(self, data: bytes) -> None: ...

    def close(self) -> None: ...


class SocketTransport:
    """Unix domain socket transport."""

    def __init__(self, stream: socket.socket) -> None:
        self._stream = stream

    def read(self, size: int) -> bytes:
        return self._stream.recv(size)

    def write_all(self, data: bytes) -> None:
        self._stream.sendall(data)

    def close(self) -> None:
        # Wake a reader when a concurrently running callback closes the session.
        try:
            self._stream.shutdown(socket.SHUT_RDWR)
        except OSError as error:
            if error.errno != errno.ENOTCONN:
                raise
        finally:
            self._stream.close()


def resolve_plugin_endpoint(explicit: Optional[str] = None) -> str:
    """Resolve a concrete endpoint using the published discovery precedence."""

    if explicit is not None and explicit.strip():
        return explicit
    environment_endpoint = os.environ.get("ABYSS_BROKER_PLUGIN_ENDPOINT", "").strip()
    if environment_endpoint:
        return environment_endpoint
    startup_info = os.environ.get("ABYSS_BROKER_STARTUP_INFO", "").strip()
    if not startup_info:
        abyss_home = os.environ.get("ABYSS_HOME", "").strip()
        if abyss_home:
            startup_info = str(Path(abyss_home) / "runtime" / "startup-info.json")
    if not startup_info:
        raise BrokerPluginError(
            "broker plugin endpoint is unavailable; configure "
            "ABYSS_BROKER_PLUGIN_ENDPOINT, ABYSS_BROKER_STARTUP_INFO, or ABYSS_HOME"
        )
    try:
        parsed = json.loads(Path(startup_info).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BrokerPluginError(f"read broker startup info {startup_info}") from error
    endpoint = parsed.get("plugin_endpoint") if isinstance(parsed, dict) else None
    if not isinstance(endpoint, str) or not endpoint:
        raise BrokerPluginError("broker startup info has no plugin_endpoint")
    return endpoint


def connect_plugin_transport(endpoint: str) -> PluginTransport:
    """Connect a Unix domain socket or Windows Named Pipe byte stream."""

    try:
        if os.name == "nt":
            return _WindowsNamedPipeTransport.connect(endpoint)
        stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stream.connect(endpoint)
        return SocketTransport(stream)
    except OSError as error:
        raise BrokerPluginError(f"connect to broker plugin endpoint {endpoint}") from error


if os.name == "nt":
    import _winapi
    from ctypes import WinError

    class _WindowsNamedPipeTransport:
        """A byte-mode pipe with independent read and write operations."""

        def __init__(self, handle: int) -> None:
            self._handle = handle

        @classmethod
        def connect(cls, endpoint: str) -> "_WindowsNamedPipeTransport":
            while True:
                try:
                    handle = _winapi.CreateFile(
                        endpoint,
                        _winapi.GENERIC_READ | _winapi.GENERIC_WRITE,
                        0,
                        0,
                        _winapi.OPEN_EXISTING,
                        _winapi.FILE_FLAG_OVERLAPPED,
                        0,
                    )
                    return cls(handle)
                except OSError as error:
                    if error.winerror != _winapi.ERROR_PIPE_BUSY:
                        raise
                    _winapi.WaitNamedPipe(endpoint, 10_000)

        def read(self, size: int) -> bytes:
            operation, _ = _winapi.ReadFile(self._handle, size, overlapped=True)
            _, error = operation.GetOverlappedResult(True)
            if error:
                raise WinError(error)
            return operation.getbuffer()

        def write_all(self, data: bytes) -> None:
            while data:
                operation, _ = _winapi.WriteFile(self._handle, data, overlapped=True)
                written, error = operation.GetOverlappedResult(True)
                if error:
                    raise WinError(error)
                if not written:
                    raise OSError("Windows Named Pipe write made no progress")
                data = data[written:]

        def close(self) -> None:
            _winapi.CloseHandle(self._handle)


else:

    class _WindowsNamedPipeTransport:
        @classmethod
        def connect(cls, endpoint: str) -> PluginTransport:
            del endpoint
            raise OSError("Windows Named Pipes are unavailable on this platform")
