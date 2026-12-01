"""Runtime lifecycle for the local mitmproxy capture process.

One runtime directory owns one mitmdump process, one CA directory, one JSONL
record file, and an optional activation of the macOS system proxy. State is
written atomically so a crashed session can still be stopped and have the
system proxy restored.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import ssl
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from agent_capture import model

DEFAULT_ROOT = Path(tempfile.gettempdir()) / "abyss-agent-capture"
ADDON_PATH = Path(__file__).resolve().parent / "addon.py"
STATE_FILE = "state.json"
RECORDS_FILE = "exchanges.jsonl"
LOG_FILE = "mitmdump.log"
CA_DIR = "mitmproxy"
CA_CERTIFICATE = "mitmproxy-ca-cert.pem"
CA_BUNDLE = "ca-bundle.pem"

DEFAULT_MAX_BODY = 1024 * 1024
_READY_TIMEOUT_SECONDS = 15.0
_STOP_TIMEOUT_SECONDS = 8.0
# Keep Popen handles alive while the daemonized children run; this avoids
# ResourceWarnings and gives the lifecycle one authoritative handle per root.
_LIVE_PROCESSES: dict[Path, subprocess.Popen[Any]] = {}

_SYSTEM_CA_CANDIDATES = (
    Path("/etc/ssl/cert.pem"),
    Path("/private/etc/ssl/cert.pem"),
    Path("/usr/local/etc/openssl/cert.pem"),
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/etc/pki/tls/certs/ca-bundle.crt"),
    Path("/etc/ssl/certs/ca-bundle.crt"),
    Path("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),
)


class CaptureError(RuntimeError):
    """The capture runtime could not be started, stopped, or inspected."""


def runtime_paths(root: Path | str = DEFAULT_ROOT) -> dict[str, Path]:
    """Return the canonical paths used by one runtime directory."""
    base = Path(root).expanduser().resolve()
    return {
        "root": base,
        "state": base / STATE_FILE,
        "records": base / RECORDS_FILE,
        "log": base / LOG_FILE,
        "ca_dir": base / CA_DIR,
        "ca_certificate": base / CA_DIR / CA_CERTIFICATE,
        "ca_bundle": base / CA_BUNDLE,
    }


def free_port() -> int:
    """Reserve a loopback port for the proxy listener."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def ca_certificate_path(root: Path | str = DEFAULT_ROOT) -> Path:
    return runtime_paths(root)["ca_certificate"]


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _read_state(root: Path | str) -> dict[str, Any] | None:
    path = runtime_paths(root)["state"]
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return state if isinstance(state, dict) else None


def _write_state(root: Path | str, state: dict[str, Any]) -> None:
    paths = runtime_paths(root)
    paths["root"].mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = paths["state"].with_suffix(".json.tmp")
    temporary.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.chmod(temporary, 0o600)
    os.replace(temporary, paths["state"])


def _remove_state(root: Path | str) -> None:
    try:
        runtime_paths(root)["state"].unlink()
    except FileNotFoundError:
        pass


def _pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _live_command(pid: int) -> str | None:
    """Return the live command line for *pid*, or None when it is unknowable.

    An empty string means the process exists but is not mitmdump. ``ps`` is the
    direct check; hardened environments occasionally block the setuid binary, so
    ``/proc`` and ``pgrep`` are fallbacks.
    """
    try:
        completed = subprocess.run(
            ["ps", "-p", str(pid), "-o", "command="],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        completed = None
    if completed is not None and completed.returncode == 0:
        command = completed.stdout.strip()
        if command:
            return command
    proc_cmdline = Path(f"/proc/{pid}/cmdline")
    if proc_cmdline.exists():
        try:
            command = (
                proc_cmdline.read_bytes()
                .replace(b"\0", b" ")
                .decode("utf-8", "replace")
            )
        except OSError:
            pass
        else:
            if command.strip():
                return command
    try:
        completed = subprocess.run(
            ["pgrep", "-fl", "mitmdump"],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if completed.returncode == 1:
        return ""
    if completed.returncode != 0:
        return None
    for line in completed.stdout.splitlines():
        fields = line.split(None, 1)
        if fields and fields[0] == str(pid):
            return fields[1] if len(fields) > 1 else "mitmdump"
    return ""


def _state_matches(root: Path | str, state: dict[str, Any]) -> bool | None:
    """Return whether the recorded PID is this runtime's mitmdump.

    ``True`` means the process matches the recorded port and CA directory,
    ``False`` means the state is stale or the PID belongs to another process,
    and ``None`` means identity could not be determined.
    """
    pid = state.get("pid")
    if not _pid_alive(pid):
        return False
    command = _live_command(int(pid))
    if command is None:
        return None
    if not command or "mitmdump" not in command:
        return False
    port = state.get("port")
    ca_dir = str(runtime_paths(root)["ca_dir"])
    if not port:
        return None
    return f"--listen-port {port}" in command and ca_dir in command


def _mitmdump_executable() -> str:
    executable = os.environ.get("AGENT_CAPTURE_MITMDUMP") or "mitmdump"
    if os.path.sep in executable:
        if Path(executable).is_file():
            return executable
    else:
        from shutil import which

        found = which(executable)
        if found:
            return found
    raise CaptureError(
        "mitmdump was not found on PATH; install mitmproxy "
        "(for example `brew install mitmproxy`) and retry"
    )


def _wait_ready(port: int, process: subprocess.Popen[Any], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise CaptureError(
                f"mitmdump exited during startup with code {process.returncode}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise CaptureError(
        f"mitmdump did not accept connections on 127.0.0.1:{port} within {timeout:g}s"
    )


def _log_tail(root: Path | str, lines: int = 20) -> str:
    path = runtime_paths(root)["log"]
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(content[-lines:])


def _restore_system_proxy(state: dict[str, Any]) -> None:
    snapshot = state.get("system_proxy")
    if not snapshot:
        return
    from agent_capture import system_proxy

    system_proxy.MacOSSystemProxy().restore(snapshot)


def _build_ca_bundle(paths: dict[str, Path]) -> Path:
    """Create a trust bundle containing the system roots and the capture CA.

    OpenSSL-based clients treat ``SSL_CERT_FILE`` as the complete trust store,
    so pointing it at the capture CA alone would break every tunneled public
    host. The bundle keeps both sets.
    """
    certificate = paths["ca_certificate"]
    bundle = paths["ca_bundle"]
    parts: list[str] = []
    system_roots = next(
        (candidate for candidate in _SYSTEM_CA_CANDIDATES if candidate.is_file()),
        None,
    )
    if system_roots is None:
        default_paths = ssl.get_default_verify_paths()
        if default_paths.cafile:
            default_file = Path(default_paths.cafile)
            if default_file.is_file():
                system_roots = default_file
    if system_roots is not None:
        parts.append(system_roots.read_text(encoding="utf-8", errors="replace"))
    if certificate.is_file():
        parts.append(certificate.read_text(encoding="utf-8", errors="replace"))
    bundle.write_text(
        "\n".join(part.rstrip() for part in parts) + "\n", encoding="utf-8"
    )
    os.chmod(bundle, 0o644)
    return bundle


def _public_state(
    root: Path | str, state: dict[str, Any], running: bool | None = None
) -> dict[str, Any]:
    paths = runtime_paths(root)
    port = state.get("port")
    if running is None:
        running = _state_matches(root, state) is not False
    return {
        "root": str(paths["root"]),
        "running": running,
        "pid": state.get("pid"),
        "port": port,
        "proxy_url": f"http://127.0.0.1:{port}" if port else None,
        "ca_certificate": str(paths["ca_certificate"]),
        "ca_bundle": str(paths["ca_bundle"]),
        "records": str(paths["records"]),
        "log": str(paths["log"]),
        "hosts": state.get("hosts", []),
        "capture_all": state.get("capture_all", False),
        "max_body_bytes": state.get("max_body_bytes"),
        "started_at": state.get("started_at"),
        "system_proxy_service": (state.get("system_proxy") or {}).get("service"),
    }


def start(
    root: Path | str = DEFAULT_ROOT,
    port: int | None = None,
    hosts: Sequence[str] | None = None,
    capture_all: bool = False,
    max_body_bytes: int = DEFAULT_MAX_BODY,
    system_proxy_service: str | None = None,
    extra_args: Sequence[str] = (),
) -> dict[str, Any]:
    """Start the capture proxy and return its public state.

    When *system_proxy_service* is set, the existing proxy configuration for
    that macOS network service is snapshotted, persisted, and then activated.
    The snapshot is written before the host proxy changes so a crash never loses
    the restore information.
    """
    if max_body_bytes <= 0:
        raise CaptureError("max_body_bytes must be positive")
    # Validate prerequisites before touching any existing state.
    executable = _mitmdump_executable()
    chosen_port = int(port) if port else free_port()
    if not 1 <= chosen_port <= 65535:
        raise CaptureError(f"invalid proxy port: {chosen_port}")
    paths = runtime_paths(root)
    existing = _read_state(root)
    if existing is not None:
        matches = _state_matches(root, existing)
        if matches is True:
            raise CaptureError(
                f"capture runtime is already running with pid {existing.get('pid')} "
                f"in {paths['root']}"
            )
        if matches is None:
            raise CaptureError(
                f"cannot verify the existing capture state in {paths['root']}; "
                "run `stop` first"
            )
        # The recorded process is gone or unrelated. Restore its proxy snapshot
        # before discarding the state, otherwise the host could be left pointing
        # at a dead proxy.
        _restore_system_proxy(existing)
        _remove_state(root)

    allowed_hosts = list(hosts or [])
    paths["root"].mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(paths["root"], 0o700)
    except OSError:
        pass
    environment = os.environ.copy()
    environment.update(
        {
            "AGENT_CAPTURE_DIR": str(paths["root"]),
            "AGENT_CAPTURE_HOSTS": ",".join(allowed_hosts),
            "AGENT_CAPTURE_CAPTURE_ALL": "1" if capture_all else "0",
            "AGENT_CAPTURE_MAX_BODY": str(max_body_bytes),
            "PYTHONUNBUFFERED": "1",
        }
    )
    command = [
        executable,
        "--listen-host",
        "127.0.0.1",
        "--listen-port",
        str(chosen_port),
        "--set",
        f"confdir={paths['ca_dir']}",
        "--set",
        f"allow_hosts={model.allow_hosts_regex(allowed_hosts) or '^$'}",
        "-q",
        "-s",
        str(ADDON_PATH),
        *extra_args,
    ]
    log_handle = paths["log"].open("a", encoding="utf-8")
    try:
        os.chmod(paths["log"], 0o600)
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env=environment,
            start_new_session=True,
        )
    finally:
        log_handle.close()
    _LIVE_PROCESSES[paths["root"]] = process
    state: dict[str, Any] = {
        "pid": process.pid,
        "port": chosen_port,
        "root": str(paths["root"]),
        "hosts": allowed_hosts,
        "capture_all": capture_all,
        "max_body_bytes": max_body_bytes,
        "started_at": _iso_now(),
        "command": command,
    }
    _write_state(root, state)
    try:
        _wait_ready(chosen_port, process, _READY_TIMEOUT_SECONDS)
        state["ca_bundle"] = str(_build_ca_bundle(paths))
        _write_state(root, state)
    except (CaptureError, OSError):
        _terminate(process)
        _LIVE_PROCESSES.pop(paths["root"], None)
        _remove_state(root)
        detail = _log_tail(root)
        raise CaptureError(
            f"capture proxy failed to start: {detail}"
            if detail
            else "capture proxy failed to start"
        ) from None
    if system_proxy_service:
        from agent_capture import system_proxy

        proxy = system_proxy.MacOSSystemProxy()
        snapshot: dict[str, Any] | None = None
        try:
            snapshot = proxy.snapshot(system_proxy_service)
            state["system_proxy"] = snapshot
            # Persist before changing the host so a crash cannot lose the snapshot.
            _write_state(root, state)
            proxy.enable(system_proxy_service, "127.0.0.1", chosen_port)
        except system_proxy.ProxyRefusedError as exc:
            # enable() rejected before changing the host.
            _terminate(process)
            _LIVE_PROCESSES.pop(paths["root"], None)
            _remove_state(root)
            raise CaptureError(str(exc)) from exc
        except Exception as exc:
            restore_error: Exception | None = None
            if snapshot is not None:
                try:
                    proxy.restore(snapshot)
                except Exception as restore_exc:  # noqa: BLE001
                    restore_error = restore_exc
            _terminate(process)
            _LIVE_PROCESSES.pop(paths["root"], None)
            if restore_error is None:
                _remove_state(root)
                detail = "capture cleaned up"
            else:
                detail = "state retained; run stop to retry the proxy restore"
            raise CaptureError(
                f"failed to enable the system proxy: {exc}; {detail}"
            ) from exc
    return _public_state(root, state, running=True)


def stop(root: Path | str = DEFAULT_ROOT) -> dict[str, Any]:
    """Stop the capture proxy and restore the system proxy if activated.

    The result carries ``ok``. It is false only when state was retained because
    the process could not be stopped or the recorded proxy could not be
    restored; a stale state is reclaimed and reported as ``stale_state``.
    """
    paths = runtime_paths(root)
    state = _read_state(root)
    if state is None:
        return {
            "root": str(paths["root"]),
            "stopped": False,
            "not_running": True,
            "ok": True,
        }
    result: dict[str, Any] = {
        "root": str(paths["root"]),
        "pid": state.get("pid"),
        "stopped": False,
        "ok": True,
    }
    matches = _state_matches(root, state)
    if matches is None:
        # The process may be ours but unverifiable. Restore the host first so a
        # dead proxy is not left configured, then retain state for a retry.
        try:
            _restore_system_proxy(state)
        except Exception:  # noqa: BLE001 - best effort before retaining state
            pass
        result.update(
            ok=False,
            state_retained=True,
            warning="process identity could not be verified; state retained",
        )
        return result
    if matches is False:
        try:
            _restore_system_proxy(state)
        except Exception as exc:  # noqa: BLE001 - retain state for a retry
            result.update(ok=False, state_retained=True, warning=str(exc))
            return result
        _remove_state(root)
        _LIVE_PROCESSES.pop(paths["root"], None)
        result.update(stale_state=True, stopped=False)
        return result
    pid = int(state["pid"])
    process = _LIVE_PROCESSES.get(paths["root"])
    if process is not None and process.pid == pid:
        # Reap the child we started; PID polling alone leaves a zombie and never
        # observes exit, so a normal in-process stop would always fail.
        _terminate(process)
    else:
        _terminate_pid(pid)
    stopped = not _pid_alive(pid)
    result["stopped"] = stopped
    try:
        _restore_system_proxy(state)
    except Exception as exc:  # noqa: BLE001 - retain state for a retry
        result.update(
            ok=False,
            state_retained=True,
            warning=f"system proxy restore failed; state retained: {exc}",
        )
        return result
    snapshot = state.get("system_proxy")
    if snapshot:
        result["system_proxy_restored"] = snapshot.get("service")
    if not stopped:
        result.update(
            ok=False,
            state_retained=True,
            warning="capture process could not be stopped; state retained",
        )
        return result
    _remove_state(root)
    _LIVE_PROCESSES.pop(paths["root"], None)
    return result


def _terminate(process: subprocess.Popen[Any]) -> bool:
    if process.poll() is not None:
        return False
    process.terminate()
    try:
        process.wait(timeout=_STOP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=_STOP_TIMEOUT_SECONDS)
    return True


def _terminate_pid(pid: int) -> bool:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    deadline = time.monotonic() + _STOP_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    return False


def status(root: Path | str = DEFAULT_ROOT) -> dict[str, Any]:
    """Return the runtime state, including whether the proxy is alive."""
    paths = runtime_paths(root)
    state = _read_state(root)
    if state is None:
        return {
            "root": str(paths["root"]),
            "running": False,
            "pid": None,
            "port": None,
            "proxy_url": None,
            "ca_certificate": str(paths["ca_certificate"]),
            "ca_bundle": str(paths["ca_bundle"]),
            "records": str(paths["records"]),
            "log": str(paths["log"]),
            "hosts": [],
            "capture_all": False,
            "max_body_bytes": None,
            "started_at": None,
            "system_proxy_service": None,
        }
    matches = _state_matches(root, state)
    return _public_state(
        root,
        state,
        running=matches is True or (matches is None and _pid_alive(state.get("pid"))),
    )


def environment_for(
    port: int,
    certificate: Path | str,
    bundle: Path | str | None = None,
) -> dict[str, str]:
    """Return child-process environment that routes traffic through the proxy.

    ``SSL_CERT_FILE`` and related OpenSSL variables point at the combined system
    plus capture bundle. ``NODE_EXTRA_CA_CERTS`` and ``CODEX_CA_CERTIFICATE``
    augment an existing store, so they receive the capture CA alone.
    """
    proxy_url = f"http://127.0.0.1:{port}"
    trust_bundle = str(bundle or certificate)
    return {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "ALL_PROXY": proxy_url,
        "NO_PROXY": "localhost,127.0.0.1,::1",
        "no_proxy": "localhost,127.0.0.1,::1",
        "SSL_CERT_FILE": trust_bundle,
        "CURL_CA_BUNDLE": trust_bundle,
        "REQUESTS_CA_BUNDLE": trust_bundle,
        "NODE_EXTRA_CA_CERTS": str(certificate),
        "CODEX_CA_CERTIFICATE": str(certificate),
    }
