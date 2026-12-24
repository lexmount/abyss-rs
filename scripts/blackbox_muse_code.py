#!/usr/bin/env python3
"""Check Muse Code replay and TLS scope through local broker connections."""

import json
import ssl
import tempfile
from contextlib import ExitStack, closing
from pathlib import Path

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop, Origin
from recorded_stream import check_exchange, replay, send

CRATES = Path(__file__).resolve().parents[1] / "crates"
FIXTURE = CRATES / "abyss-agent-hook/tests/fixtures/muse_code/exchanges.jsonl"
DEFAULTS = CRATES / "abyss-broker-config/defaults/runtime-policy.toml"
API, AUTH = "api.meta.ai", "auth.meta.com"


def check_replay():
    exchanges = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    with replay() as (observe, broker, origin, policy):
        for exchange in exchanges:
            headers = exchange["headers"]
            request, response = observe(exchange)
            check_exchange(exchange, request, response)
            for event in (request, response):
                assert event["agent"] == {"name": "muse-code", "version": "1.4.14"}
                assert event["session_id"] == headers["x-tbh-root-session-id"]
                child = headers["x-tbh-agent-role"].startswith("reminder:")
                thread = headers["x-tbh-thread-id"] if child else None
                assert event.get("subagent_id") == thread
                assert event.get("parent_subagent_id") is None
                assert event.get("turn_id") is None

        # A disabled call with a Goose-shaped header must stay silent. Any
        # relabeled events would arrive ahead of the DSH control exchange.
        harnesses = policy["harness_usage"]["config"]["harnesses"]
        harnesses.setdefault("muse-code", {})["enabled"] = False
        broker.request("PUT", "/v1/hooks/config", policy)
        first = exchanges[0]
        origin.exchange = first | {
            "headers": first["headers"] | {"agent-session-id": "20261222_7"}
        }
        send(broker, origin.exchange)
        control = first | {
            "headers": first["headers"] | {"user-agent": "deepseek-harness/0.2.0"}
        }
        assert [e["agent"]["name"] for e in observe(control)] == [
            "deepseek-harness"
        ] * 2


def check_tls():
    with ExitStack() as stack:
        origin = stack.enter_context(closing(LocalServer(Origin)))
        proxy = stack.enter_context(closing(LocalServer(NextHop)))
        # NextHop connects only to this loopback origin, never to a public host.
        proxy.plain_hosts = (API, AUTH)
        proxy.origin = proxy.tls_origin = origin
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        broker = stack.enter_context(
            closing(Broker(root, proxy, origin_sans=f"DNS:{API},DNS:{AUTH}"))
        )
        context = ssl.create_default_context(cafile=str(broker.ca_file))
        original = ssl.PEM_cert_to_DER_cert(broker.origin_cert.read_text())
        policy = broker.home / "runtime-policy.toml"
        existing = policy.read_text()
        opt_in = (
            existing
            + f"""
[[mitm.tls_decryption.rules]]
id = "decrypt-meta-api"
enabled = true
action = "intercept"
destination_hosts = ["{API}"]

[hooks.harness_usage.config.harnesses.muse-code]
enabled = false
"""
        )
        for source in (DEFAULTS.read_text(), existing, opt_in):
            policy.write_text(source)
            broker.restart()
            assert policy.read_text() == source
            # TLS is decided before any path or client identity is sent.
            for host in (API, AUTH):
                with broker.connect(f"{host}:443") as raw:
                    with context.wrap_socket(raw, server_hostname=host) as client:
                        intercepted = client.getpeercert(binary_form=True) != original
                        assert intercepted == (source == opt_in and host == API), host


if __name__ == "__main__":
    check_replay()
    check_tls()
    print("PASS: Muse Code sessions, reminders, tools, usage and opt-in TLS scope")
