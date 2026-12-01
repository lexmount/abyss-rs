#!/usr/bin/env python3
"""Command line interface for local Agent model-request capture.

Typical use::

    python3 scripts/agent_capture/cli.py start --capture-all
    python3 scripts/agent_capture/cli.py show --last 5
    python3 scripts/agent_capture/cli.py stop

Run ``python3 scripts/agent_capture/cli.py <command> --help`` for details.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

_SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from agent_capture import ca, model, runtime, store, system_proxy  # noqa: E402

_DESKTOP_APPS = {
    "claude": "Claude",
    "chatgpt": "ChatGPT",
}


def _human_bytes(value: int | None) -> str:
    if value is None:
        return "-"
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if amount < 1024 or unit == "GB":
            return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
        amount /= 1024
    return f"{amount:.1f} GB"


def _print_json(payload: Any) -> None:
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
    sys.stdout.write("\n")


def _shell_exports(environment: dict[str, str]) -> list[str]:
    return [
        f"export {name}={shlex.quote(value)}" for name, value in environment.items()
    ]


def _require_running(root: Path) -> dict[str, Any]:
    state = runtime.status(root)
    if not state.get("running"):
        raise runtime.CaptureError(
            f"no capture runtime is running under {state['root']}; "
            "run the `start` command first"
        )
    return state


def _entry_excluded(entry: str, exclusions: list[str]) -> bool:
    candidate = entry[1:] if entry.startswith(".") else entry
    return model.host_allowed(candidate, exclusions)


def _selected_hosts(args: argparse.Namespace) -> list[str]:
    if args.no_default_hosts:
        hosts: list[str] = []
    else:
        hosts = list(model.DEFAULT_ALLOWED_HOSTS)
    for value in args.host or []:
        for entry in value.split(","):
            entry = entry.strip()
            if entry and entry not in hosts:
                hosts.append(entry)
    exclusions: list[str] = []
    for value in args.exclude_host or []:
        for entry in value.split(","):
            entry = entry.strip()
            if entry and entry not in exclusions:
                exclusions.append(entry)
    hosts = [entry for entry in hosts if not _entry_excluded(entry, exclusions)]
    if not hosts:
        raise runtime.CaptureError(
            "no allowlisted hosts remain; pass --host or remove --exclude-host"
        )
    return hosts


def _cmd_start(args: argparse.Namespace) -> int:
    service = args.service
    if args.system_proxy and not service:
        proxy = system_proxy.MacOSSystemProxy()
        service = proxy.default_service()
    state = runtime.start(
        root=args.root,
        port=args.port,
        hosts=_selected_hosts(args),
        capture_all=args.capture_all,
        max_body_bytes=args.max_body,
        system_proxy_service=service if args.system_proxy else None,
    )
    if args.install_ca:
        try:
            ca.install_login_trust(Path(state["ca_certificate"]))
            _remember_ca_trust(args.root)
        except Exception:
            # Do not leave a proxy running (and possibly the system proxy
            # redirected) when the requested trust step failed.
            try:
                runtime.stop(args.root)
            finally:
                raise
        state["ca_trust_installed"] = True
    environment = runtime.environment_for(
        state["port"],
        state["ca_certificate"],
        state.get("ca_bundle"),
    )
    payload = dict(state, environment=environment)
    if args.json:
        _print_json(payload)
        return 0
    print("capture running")
    print(f"  root:       {state['root']}")
    print(f"  proxy:      {state['proxy_url']}")
    print(f"  CA:         {state['ca_certificate']}")
    print(f"  records:    {state['records']}")
    if state.get("system_proxy_service"):
        print(f"  system proxy: {state['system_proxy_service']} (restored by `stop`)")
    if args.install_ca:
        print("  CA trust:   installed in the login keychain")
    print("  child environment:")
    for line in _shell_exports(environment):
        print(f"    {line}")
    return 0


def _remember_ca_trust(root: Path) -> None:
    """Persist that this runtime CA was added to the login keychain."""
    marker = runtime.runtime_paths(root)["root"] / "ca-trusted.json"
    marker.write_text(
        json.dumps({"certificate": str(runtime.ca_certificate_path(root))}) + "\n",
        encoding="utf-8",
    )


def _cmd_stop(args: argparse.Namespace) -> int:
    result = runtime.stop(args.root)
    trusted_marker = runtime.runtime_paths(args.root)["root"] / "ca-trusted.json"
    if trusted_marker.exists():
        result["ca_still_trusted"] = True
    if args.json:
        _print_json(result)
        return 0 if result.get("ok", True) else 1
    print("capture stopped" if result.get("stopped") else "capture was not running")
    if result.get("system_proxy_restored"):
        print(f"  system proxy restored: {result['system_proxy_restored']}")
    if result.get("warning"):
        print(f"  warning: {result['warning']}")
    if result.get("ca_still_trusted"):
        print(
            "  CA trust is still installed; remove it with "
            "`python3 scripts/agent_capture/cli.py ca --uninstall --root "
            f"{result['root']}` when finished"
        )
    return 0 if result.get("ok", True) else 1


def _cmd_status(args: argparse.Namespace) -> int:
    state = runtime.status(args.root)
    state["records_count"] = store.count_records(
        runtime.runtime_paths(args.root)["records"]
    )
    if args.json:
        _print_json(state)
        return 0
    print("capture running" if state.get("running") else "capture not running")
    print(f"  root:    {state['root']}")
    print(f"  proxy:   {state['proxy_url'] or '-'}")
    print(f"  CA:      {state['ca_certificate']}")
    print(f"  records: {state['records_count']}")
    if state.get("system_proxy_service"):
        print(f"  system proxy: {state['system_proxy_service']}")
    return 0


def _record_line(record: dict[str, Any]) -> str:
    kind = record.get("kind", "model")
    body = (
        record.get("request", {}).get("body", {})
        if isinstance(record.get("request"), dict)
        else {}
    )
    request_bytes = body.get("bytes")
    if kind == "websocket_message":
        direction = "->" if record.get("from_client") else "<-"
        return (
            f"{record.get('captured_at', '')}  WS {direction} "
            f"{record.get('host', '')}{record.get('path', '')} "
            f"{_human_bytes((record.get('body') or {}).get('bytes'))}"
        )
    response = record.get("response") or {}
    status = response.get("status_code", "-")
    response_body = (response.get("body") or {}).get("bytes")
    duration = record.get("duration_ms")
    suffix = f" ({duration:.0f} ms)" if isinstance(duration, (int, float)) else ""
    return (
        f"{record.get('captured_at', '')}  "
        f"{record.get('method', '')} {record.get('scheme', 'https')}://"
        f"{record.get('host', '')}{record.get('path', '')} -> {status}{suffix} "
        f"req={_human_bytes(request_bytes)} resp={_human_bytes(response_body)}"
    )


def _cmd_show(args: argparse.Namespace) -> int:
    records_path = runtime.runtime_paths(args.root)["records"]
    records = store.read_records(records_path, last=None if args.id else args.last)
    if args.id:
        records = [record for record in records if record.get("id") == args.id]
    if args.json:
        _print_json(records)
        return 0
    if not records:
        print(f"no captured records in {records_path}")
        return 0
    if args.full or args.id:
        for record in records:
            print(json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    for record in records:
        print(_record_line(record))
    print(
        f"\n{len(records)} record(s); use --id <id> or --full for complete "
        "request and response bodies"
    )
    return 0


def _cmd_env(args: argparse.Namespace) -> int:
    state = _require_running(args.root)
    environment = runtime.environment_for(
        state["port"], state["ca_certificate"], state.get("ca_bundle")
    )
    if args.json:
        _print_json(environment)
        return 0
    for line in _shell_exports(environment):
        print(line)
    return 0


def _cmd_exec(args: argparse.Namespace) -> int:
    state = _require_running(args.root)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise runtime.CaptureError("exec requires a command after --")
    environment = os.environ.copy()
    environment.update(
        runtime.environment_for(
            state["port"], state["ca_certificate"], state.get("ca_bundle")
        )
    )
    completed = subprocess.run(command, env=environment)
    return int(completed.returncode)


def _cmd_ca(args: argparse.Namespace) -> int:
    certificate = runtime.ca_certificate_path(args.root)
    if args.uninstall and not certificate.exists():
        payload = {"certificate": str(certificate), "trusted": False}
        if args.json:
            _print_json(payload)
        else:
            print(payload["certificate"])
        return 0
    if not certificate.exists():
        raise runtime.CaptureError(
            f"capture CA does not exist yet: {certificate}; start the runtime first"
        )
    if args.install:
        ca.install_login_trust(certificate)
        _remember_ca_trust(args.root)
        payload = {"certificate": str(certificate), "trusted": True}
    elif args.uninstall:
        ca.remove_login_trust(certificate)
        marker = runtime.runtime_paths(args.root)["root"] / "ca-trusted.json"
        try:
            marker.unlink()
        except FileNotFoundError:
            pass
        payload = {"certificate": str(certificate), "trusted": False}
    else:
        payload = {"certificate": str(certificate)}
    if args.json:
        _print_json(payload)
    else:
        print(payload["certificate"])
    return 0


def _cmd_launch(args: argparse.Namespace) -> int:
    state = _require_running(args.root)
    application = _DESKTOP_APPS[args.app]
    if args.app == "claude":
        if not state.get("system_proxy_service"):
            raise runtime.CaptureError(
                "Claude Desktop refuses Chromium network-override and debugging "
                "switches; restart the capture with `start --system-proxy` and "
                "launch Claude without arguments"
            )
        if args.debug_port or args.user_data_dir or args.ignore_certificate_errors:
            raise runtime.CaptureError(
                "Claude Desktop does not accept Chromium debugging or certificate "
                "switches; use the system proxy path instead"
            )
        command = ["open", "-a", application]
    else:
        proxy_url = state["proxy_url"]
        command = [
            "open",
            "-a",
            application,
            "--args",
            f"--proxy-server={proxy_url}",
        ]
        if args.debug_port:
            command.append(f"--remote-debugging-port={args.debug_port}")
        if args.user_data_dir:
            command.append(f"--user-data-dir={args.user_data_dir}")
        if args.ignore_certificate_errors:
            command.append("--ignore-certificate-errors")
    completed = subprocess.run(command)
    if completed.returncode != 0:
        raise runtime.CaptureError(f"failed to launch {application}; is it installed?")
    print(f"launched {application}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture AI Agent model-request HTTPS plaintext locally."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_root(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--root",
            type=Path,
            default=runtime.DEFAULT_ROOT,
            help=f"runtime directory (default: {runtime.DEFAULT_ROOT})",
        )

    def add_json(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--json", action="store_true", help="print JSON")

    start = subparsers.add_parser("start", help="start the capture proxy")
    add_root(start)
    add_json(start)
    start.add_argument(
        "--port", type=int, default=0, help="proxy port (default: pick a free port)"
    )
    start.add_argument(
        "--host",
        action="append",
        default=[],
        help="additional allowlisted host; repeat or comma-separate",
    )
    start.add_argument(
        "--no-default-hosts",
        action="store_true",
        help="use only the hosts passed with --host",
    )
    start.add_argument(
        "--exclude-host",
        action="append",
        default=[],
        help="remove a host (or .domain) from the effective allowlist",
    )
    start.add_argument(
        "--capture-all",
        action="store_true",
        help="record every allowlisted flow, not only model requests",
    )
    start.add_argument(
        "--max-body",
        type=int,
        default=runtime.DEFAULT_MAX_BODY,
        help=f"maximum stored body size in bytes (default: {runtime.DEFAULT_MAX_BODY})",
    )
    start.add_argument(
        "--system-proxy",
        action="store_true",
        help="route macOS system traffic through the proxy (restored by stop)",
    )
    start.add_argument(
        "--service",
        help="macOS network service for --system-proxy (default: detect)",
    )
    start.add_argument(
        "--install-ca",
        action="store_true",
        help="trust the capture CA in the login keychain (macOS)",
    )

    stop = subparsers.add_parser("stop", help="stop capture and restore settings")
    add_root(stop)
    add_json(stop)

    status = subparsers.add_parser("status", help="show runtime status")
    add_root(status)
    add_json(status)

    show = subparsers.add_parser("show", help="read captured records")
    add_root(show)
    add_json(show)
    show.add_argument("--last", type=int, default=10, help="show the most recent N")
    show.add_argument("--id", help="show one complete record by flow id")
    show.add_argument("--full", action="store_true", help="print complete records")

    env = subparsers.add_parser("env", help="print child proxy environment")
    add_root(env)
    add_json(env)

    execute = subparsers.add_parser(
        "exec", help="run a command with the capture environment"
    )
    add_root(execute)
    execute.add_argument("command", nargs=argparse.REMAINDER)

    certificate = subparsers.add_parser(
        "ca", help="show, trust, or untrust the capture CA"
    )
    add_root(certificate)
    add_json(certificate)
    certificate.add_argument("--install", action="store_true", help="trust the CA")
    certificate.add_argument("--uninstall", action="store_true", help="remove CA trust")

    launch = subparsers.add_parser("launch", help="launch a supported desktop client")
    add_root(launch)
    launch.add_argument("--app", choices=sorted(_DESKTOP_APPS), required=True)
    launch.add_argument(
        "--debug-port",
        type=int,
        help="Electron apps only: expose a remote debugging port",
    )
    launch.add_argument(
        "--user-data-dir",
        help="Electron apps only: use a separate profile directory",
    )
    launch.add_argument(
        "--ignore-certificate-errors",
        action="store_true",
        help="Electron apps only: skip certificate validation (test builds only)",
    )
    return parser


_COMMANDS = {
    "start": _cmd_start,
    "stop": _cmd_stop,
    "status": _cmd_status,
    "show": _cmd_show,
    "env": _cmd_env,
    "exec": _cmd_exec,
    "ca": _cmd_ca,
    "launch": _cmd_launch,
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return _COMMANDS[args.command](args)
    except (
        runtime.CaptureError,
        system_proxy.SystemProxyError,
        ca.CertificateError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
