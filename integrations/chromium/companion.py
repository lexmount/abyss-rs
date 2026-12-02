"""Read one routing snapshot for the unpacked Chromium extension (Python 3.11+)."""

import http.client
import ipaddress
import json
import struct
import sys
import tomllib
from pathlib import Path

ORIGIN = "chrome-extension://moemaclmecaaamenmbadpggfofgapkch/"
HOST_NAME = "org.abyss.shared_proxy"
SOURCE_SELECTORS = {
    "application_ids",
    "process_names",
    "executable_paths",
    "process_entry_points",
}


def loopback(address):
    host, _, port = address.rpartition(":")
    host = host.removeprefix("[").removesuffix("]")
    if not ipaddress.ip_address(host).is_loopback or not 0 < int(port) <= 65535:
        raise RoutingError("Expected a bound loopback listener")
    return host, int(port)


def explicit_listener(startup):
    host, port = loopback(startup["api_addr"])
    connection = http.client.HTTPConnection(host, port, timeout=3)
    try:
        connection.request("GET", "/v1/proxy/status")
        response = connection.getresponse()
        if response.status != 200:
            raise RoutingError("Broker status unavailable")
        status = json.loads(response.read(65537))
    finally:
        connection.close()
    if status["process_id"] != startup["pid"]:
        raise RoutingError("Broker status does not match the startup file")
    if status["lifecycle"] == "running":
        for ingress in status.get("ingresses", []):
            if ingress["source"] == "explicit_http":
                host, port = loopback(ingress["listen_addr"])
                return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    raise RoutingError(
        "Enable a loopback explicit listener in the broker configuration"
    )


def project(policy):
    """Compute candidate hosts only. The broker still decides each flow's action."""
    if policy["schema_version"] != 1:
        raise RoutingError("Unsupported runtime policy schema")
    tls = policy.get("mitm", {}).get("tls_decryption", {})
    if set(tls) - {"default_action", "missing_sni_action", "rules"} or any(
        tls.get(key, "passthrough") != "passthrough"
        for key in ("default_action", "missing_sni_action")
    ):
        raise RoutingError("Selected-domain routing requires passthrough defaults")
    domains = set()
    skipped = 0
    for rule in tls.get("rules", []):
        if not rule.get("enabled", True):
            continue
        if (
            rule.keys()
            - SOURCE_SELECTORS
            - {"id", "action", "target", "enabled", "destination_hosts"}
        ):
            raise RoutingError("Unsupported rule selector")
        if any(rule.get(selector) for selector in SOURCE_SELECTORS):
            skipped += 1
            continue
        hosts = rule.get("destination_hosts")
        if not hosts:
            raise RoutingError("A rule without destination hosts cannot be projected")
        for host in hosts:
            # Match the broker's destination normalization, including optional ports.
            domains.add(host.partition(":")[0].strip().rstrip(".").lower())
    if len(domains) > 1024 or sum(map(len, domains)) > 65536:
        raise RoutingError("Browser policy exceeds 1024 hosts or 64 KiB")
    return {"domains": sorted(domains), "skipped": skipped}


def main(startup_file, policy_file):
    header = sys.stdin.buffer.read(4)
    if len(header) != 4:
        return
    size = struct.unpack("=I", header)[0]
    if size > 128:
        return
    try:
        if json.loads(sys.stdin.buffer.read(size)) != {"op": "routing"}:
            raise RoutingError("Unknown operation")
        listener = explicit_listener(json.loads(Path(startup_file).read_text()))
        with open(policy_file, "rb") as source:
            policy = tomllib.load(source)
        result = {**project(policy), "listener": listener}
    except RoutingError as error:
        result = {"error": str(error)}
    except (
        OSError,
        http.client.HTTPException,
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
    ):
        # File and parser diagnostics can include private policy values.
        result = {
            "error": "Cannot read the broker route. Check broker status and file access."
        }
    data = json.dumps(result).encode()
    sys.stdout.buffer.write(struct.pack("=I", len(data)) + data)


class RoutingError(ValueError):
    """A fixed diagnostic suitable for display in the browser."""


if __name__ == "__main__" and len(sys.argv) >= 4 and sys.argv[3] == ORIGIN:
    main(sys.argv[1], sys.argv[2])
