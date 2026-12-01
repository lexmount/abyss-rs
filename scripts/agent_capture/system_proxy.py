"""Read, replace, and restore macOS system proxy settings.

Desktop applications that use the system network stack only send traffic through
mitmproxy when the operating system proxy points at it. This module snapshots
the three proxy modes, applies the capture proxy for one network service, and
restores the exact previous state. The runner is injectable so tests never touch
the host configuration.
"""

from __future__ import annotations

import re
import subprocess
import sys
from typing import Any, Callable, Sequence

Runner = Callable[[Sequence[str]], str]


class SystemProxyError(RuntimeError):
    """The host proxy configuration could not be read or changed."""


class ProxyRefusedError(SystemProxyError):
    """enable() refused before changing the host configuration."""


def run_command(command: Sequence[str]) -> str:
    """Run a command and return stdout, raising on a non-zero exit."""
    try:
        completed = subprocess.run(
            list(command),
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise SystemProxyError(f"command not found: {command[0]}") from exc
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise SystemProxyError(
            f"command failed ({completed.returncode}): {' '.join(command)}: {detail}"
        )
    return completed.stdout


def _parse_enabled(value: str) -> bool:
    return value.strip().lower() == "yes"


def _parse_proxy_output(text: str) -> dict[str, Any]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip().lower()] = value.strip()
    return {
        "enabled": _parse_enabled(values.get("enabled", "no")),
        "server": values.get("server", ""),
        "port": values.get("port", ""),
        "authenticated": values.get("authenticated proxy enabled", "0") == "1",
    }


def _parse_auto_output(text: str) -> dict[str, Any]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip().lower()] = value.strip()
    return {
        "enabled": _parse_enabled(values.get("enabled", "no")),
        "url": values.get("url", ""),
    }


class MacOSSystemProxy:
    """Snapshot and replace the proxy for one macOS network service."""

    def __init__(self, runner: Runner | None = None) -> None:
        self._run = runner or run_command

    @property
    def supported(self) -> bool:
        return sys.platform == "darwin"

    def _require_supported(self) -> None:
        if not self.supported:
            raise SystemProxyError(
                "system proxy control is implemented for macOS only; "
                "use explicit proxy environment variables on this platform"
            )

    def _command(self, *arguments: str) -> str:
        return self._run(["networksetup", *arguments])

    def services(self) -> list[str]:
        """Return enabled network service names in system order."""
        self._require_supported()
        output = self._command("-listallnetworkservices")
        services: list[str] = []
        for line in output.splitlines():
            line = line.strip()
            if not line or line.startswith("An asterisk"):
                continue
            if line.startswith("*"):
                continue
            services.append(line)
        return services

    def _service_device_map(self) -> dict[str, str]:
        output = self._command("-listnetworkserviceorder")
        mapping: dict[str, str] = {}
        current: str | None = None
        for line in output.splitlines():
            service_match = re.match(r"^\(\d+\)\s+(.+?)\s*$", line)
            if service_match:
                current = service_match.group(1).strip().lstrip("*").strip()
                continue
            device_match = re.search(r"Device:\s*([^,)]+)", line)
            if device_match and current:
                mapping[current] = device_match.group(1).strip()
                current = None
        return mapping

    def _default_device(self) -> str:
        output = self._run(["route", "-n", "get", "default"])
        match = re.search(r"interface:\s*(\S+)", output)
        return match.group(1) if match else ""

    def default_service(self) -> str:
        """Return the service that carries the default route, else Wi-Fi."""
        self._require_supported()
        services = self.services()
        if not services:
            raise SystemProxyError("no enabled network services were found")
        device = self._default_device()
        if device:
            for service, service_device in self._service_device_map().items():
                if service_device == device and service in services:
                    return service
        if "Wi-Fi" in services:
            return "Wi-Fi"
        return services[0]

    def _get_proxy(self, service: str, kind: str) -> dict[str, Any]:
        flag = "-getwebproxy" if kind == "web" else "-getsecurewebproxy"
        return _parse_proxy_output(self._command(flag, service))

    def _get_auto(self, service: str) -> dict[str, Any]:
        return _parse_auto_output(self._command("-getautoproxyurl", service))

    def snapshot(self, service: str | None = None) -> dict[str, Any]:
        """Return the current web, secure, and auto proxy state."""
        self._require_supported()
        service = service or self.default_service()
        return {
            "service": service,
            "web": self._get_proxy(service, "web"),
            "secure": self._get_proxy(service, "secure"),
            "auto": self._get_auto(service),
        }

    def enable(self, service: str, host: str, port: int) -> dict[str, Any]:
        """Point the service at *host*:*port* after taking a snapshot."""
        self._require_supported()
        snapshot = self.snapshot(service)
        for kind in ("web", "secure"):
            existing = snapshot[kind]
            if existing["enabled"] and existing["authenticated"]:
                raise ProxyRefusedError(
                    f"{service} already uses an authenticated {kind} proxy; "
                    "refusing to replace it because its credentials cannot be restored"
                )
        self._command("-setautoproxystate", service, "off")
        for kind in ("web", "secure"):
            flag = "-setwebproxy" if kind == "web" else "-setsecurewebproxy"
            state_flag = (
                "-setwebproxystate" if kind == "web" else "-setsecurewebproxystate"
            )
            self._command(flag, service, host, str(port), "off")
            self._command(state_flag, service, "on")
        return snapshot

    def restore(self, snapshot: dict[str, Any]) -> None:
        """Restore a snapshot produced by :meth:`snapshot` or :meth:`enable`."""
        self._require_supported()
        service = snapshot["service"]
        for kind in ("web", "secure"):
            settings = snapshot[kind]
            flag = "-setwebproxy" if kind == "web" else "-setsecurewebproxy"
            state_flag = (
                "-setwebproxystate" if kind == "web" else "-setsecurewebproxystate"
            )
            if settings["enabled"] and settings["server"] and settings["port"]:
                self._command(
                    flag,
                    service,
                    settings["server"],
                    settings["port"],
                    "off",
                )
                self._command(state_flag, service, "on")
            else:
                self._command(state_flag, service, "off")
        auto = snapshot["auto"]
        if auto.get("url"):
            self._command("-setautoproxyurl", service, auto["url"])
        self._command(
            "-setautoproxystate",
            service,
            "on" if auto.get("enabled") else "off",
        )
