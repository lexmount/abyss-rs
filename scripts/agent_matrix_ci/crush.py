"""Crush v1.1.0 headless configuration and independent native evidence."""

from __future__ import annotations

import json
import shlex
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

from scripts.agent_e2e_ci.model import ContractError
from scripts.agent_e2e_ci.process import CommandRunner

from .catalog import MatrixCase
from .transcript import Transcript, counter


class CrushClient:
    PROVIDER_TYPES = {
        "responses": "openai",
        "chat": "openai-compat",
        "messages": "anthropic",
    }
    # Crush's noninteractive mode auto-approves tools. Expose only view.
    DISABLED_TOOLS = (
        "bash crush_info crush_logs job_output job_kill job_list terminal download "
        "edit multiedit lsp_diagnostics lsp_references lsp_restart lsp_symbols "
        "lsp_definition lsp_call_hierarchy lsp_rename lsp_replace_symbol fetch "
        "glob grep ls question sourcegraph todos write list_mcp_resources read_mcp_resource"
    ).split()

    def __init__(self, case: MatrixCase) -> None:
        self.case = case

    def invocation(
        self, workspace: Path, environment: dict[str, str]
    ) -> tuple[list[str], dict[str, str]]:
        home = workspace.parent / "crush-home"
        home.mkdir(mode=0o700, exist_ok=True)
        environment.update(
            HOME=str(home),
            CRUSH_GLOBAL_CONFIG=str(home),
            CRUSH_CLIENT_SERVER="false",
            CRUSH_DISABLE_METRICS="1",
            CRUSH_DISABLE_PROVIDER_AUTO_UPDATE="1",
        )
        # The Go Chat client can reset an HTTP/2 stream after [DONE] but
        # before transport EOF. Keep the full exchange check on HTTP/1.1.
        if self.case.protocol == "chat":
            environment["GODEBUG"] = "http2client=0"
        model = {
            "id": self.case.model,
            "name": self.case.model,
            "context_window": 128000,
            "default_max_tokens": 4096,
        }
        if self.case.protocol == "responses":
            model["type"] = "responses"
        guard_view = shlex.join(
            [
                sys.executable,
                "-I",
                str(Path(__file__).with_name("crush_view.py")),
                str(workspace / "probe.txt"),
                str(home / "state/logs/crush.log"),
            ]
        )
        config = {
            "hooks": {
                "PreToolUse": [
                    {
                        "command": guard_view,
                        "timeout": 65,
                        "on_error": "deny",
                    }
                ]
            },
            "options": {
                "disable_default_providers": True,
                "disable_metrics": True,
                "disable_provider_auto_update": True,
                "disable_subagents": True,
                "auto_lsp": False,
                "disabled_tools": self.DISABLED_TOOLS,
            },
            "providers": {
                "matrix": {
                    "id": "matrix",
                    "name": "Matrix",
                    "type": self.PROVIDER_TYPES[self.case.protocol],
                    "base_url": self.case.base_url,
                    "api_key": "$MATRIX_PROVIDER_KEY",
                    "models": [model],
                }
            },
            "models": {
                role: {"provider": "matrix", "model": self.case.model}
                for role in ("large", "small")
            },
        }
        (home / "crush.json").write_text(json.dumps(config), encoding="utf-8")
        return [
            "crush",
            "run",
            "--quiet",
            "--debug",
            "--data-dir",
            str(home / "state"),
        ], environment

    def transcript(self, workspace: Path, output: str) -> Transcript:
        state = workspace.parent / "crush-home" / "state"
        native = Transcript(final_text=output.strip())
        uri = (state / "crush.db").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            sessions = db.execute("SELECT id FROM sessions").fetchall()
            if len(sessions) != 1:
                raise ContractError("expected one isolated Crush session")
            session = sessions[0][0]
            # Crush sends the XXH3-64 digest of its own session UUID.
            digest = CommandRunner().run(
                ["xxhsum", "-H3"], input_text=session, timeout=10
            )
            native.session_id = digest.stdout.split()[0].removeprefix("XXH3_")
            rows = db.execute(
                "SELECT role, parts FROM messages WHERE session_id = ? ORDER BY rowid",
                (session,),
            )
            for role, parts in rows:
                for part in json.loads(parts):
                    data = part["data"]
                    if role == "tool" and part["type"] == "tool_result":
                        if (
                            data["is_error"]
                            or data["name"] != "view"
                            or not data["tool_call_id"]
                        ):
                            raise ContractError("unexpected Crush tool result")
                        native.call_ids.add(data["tool_call_id"])
                        native.tool_outputs.append(data["content"])
                    if role == "assistant" and part["type"] == "finish":
                        native.completed = data["reason"] == "end_turn"

        # Session token counters are overwritten at each step. The local debug
        # log has one stream per inference, including concurrent title calls.
        requests = 0
        transport_errors: Counter[str] = Counter()
        title_limits = 0
        title_errors = 0
        suffix = {
            "messages": "/messages",
            "responses": "/responses",
            "chat": "/chat/completions",
        }[self.case.protocol]
        with (state / "logs/crush.log").open(encoding="utf-8") as log:
            for line in log:
                event = json.loads(line)
                if event["msg"] == "HTTP Request":
                    if not event["url"]["Path"].endswith(suffix):
                        raise ContractError("unexpected Crush API route")
                    requests += 1
                elif event["msg"] == "HTTP request failed":
                    error = str(event.get("error", "")).lower()
                    kinds = ("eof", "timeout", "reset", "canceled", "deadline")
                    kind = next((name for name in kinds if name in error), "other")
                    transport_errors[kind] += 1
                elif event["msg"].startswith("Title generation hit token limit"):
                    title_limits += 1
                elif event["msg"].startswith("Error generating title"):
                    title_errors += 1
                elif event["msg"] == "HTTP Response":
                    if event["status_code"] != 200:
                        raise ContractError(
                            f"Crush provider HTTP {event['status_code']}"
                        )
                    if event["body_truncated"]:
                        raise ContractError("truncated Crush response")
                    native.usage.append(stream_usage(self.case.protocol, event["body"]))
        if not requests or requests != len(native.usage):
            # Never print raw log fields. Request bodies and transport errors
            # can contain credentials or private provider diagnostics.
            raise ContractError(
                f"missing Crush response evidence: requests={requests} "
                f"responses={len(native.usage)} transport_errors={dict(transport_errors)} "
                f"title_limits={title_limits} title_errors={title_errors}"
            )
        return native


def stream_usage(protocol: str, body: str) -> dict[str, int]:
    """Use the final provider counters, never sum provisional stream updates."""
    usage = {}
    complete = False
    for line in body.splitlines():
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if payload == "[DONE]":
            break
        event = json.loads(payload)
        kind = event.get("type")
        if protocol == "messages":
            if kind == "message_start":
                usage = event["message"].get("usage", {})
            elif kind == "message_delta":
                usage.update(event.get("usage", {}))
            elif kind == "message_stop":
                complete = True
        elif protocol == "responses":
            if kind in ("response.completed", "response.incomplete"):
                usage = event["response"].get("usage", {})
        elif event.get("usage"):
            usage = event["usage"]

    source, target = (
        ("prompt_tokens", "completion_tokens")
        if protocol == "chat"
        else ("input_tokens", "output_tokens")
    )
    if not usage or not {source, target} <= usage.keys():
        raise ContractError("missing native Crush token counters")
    if protocol == "messages":
        if not complete:
            raise ContractError("incomplete Crush Messages stream")
        return Transcript.messages_usage(usage)
    result = {
        "input_tokens": counter(usage, source),
        "output_tokens": counter(usage, target),
    }
    for field, detail, name in (
        (source, "cached_tokens", "cached_input_tokens"),
        (target, "reasoning_tokens", "reasoning_output_tokens"),
    ):
        details = usage.get(field + "_details") or {}
        if detail in details:
            result[name] = counter(details, detail)
    return result
