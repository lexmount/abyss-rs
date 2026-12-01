#!/usr/bin/env python3
"""Exercise broker-owned utun creation, scoped TCP routing, and teardown on macOS."""

import ipaddress
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from blackbox_abyss_broker_upstream import (
    Broker,
    LocalServer,
    NextHop,
    Origin,
    read_all,
)


def check_device(broker):
    status = broker.request("GET", "/v1/proxy/status")
    assert status["mode"] == "transparent" and status["listen_addr"] is None, status
    (ingress,) = status["ingresses"]
    device = ingress["device_name"]
    assert re.fullmatch(r"utun[0-9]+", device), device
    assert ingress == {
        "source": "macos_tun",
        "listen_addr": None,
        "device_name": device,
    }
    return device


def assert_released(device):
    for _ in range(50):
        if (
            device
            not in subprocess.check_output(["/sbin/ifconfig", "-l"], text=True).split()
        ):
            return
        time.sleep(0.1)
    raise AssertionError(f"interface {device} survived broker shutdown")


def route_interface(host):
    result = subprocess.run(
        [
            "/sbin/route",
            "-n",
            "get",
            "-inet6" if host.version == 6 else "-inet",
            str(host),
        ],
        text=True,
        capture_output=True,
    )
    return dict(
        line.strip().split(": ", 1)
        for line in result.stdout.splitlines()
        if ": " in line
    ).get("interface")


def probe(host, port, context=None, expected_cert=None):
    with ExitStack() as stack:
        stream = stack.enter_context(
            socket.create_connection((str(host), port), timeout=5)
        )
        if context:
            stream = stack.enter_context(
                context.wrap_socket(stream, server_hostname="tls.invalid")
            )
            assert stream.getpeercert(binary_form=True) == expected_cert
        authority = f"[{host}]" if host.version == 6 else str(host)
        stream.sendall(
            f"GET /probe HTTP/1.1\r\nHost: {authority}:{port}\r\nConnection: close\r\n\r\n".encode()
        )
        assert read_all(stream).endswith(b"\r\n\r\nsecure")


def main():
    if sys.platform != "darwin" or os.geteuid() != 0:
        raise SystemExit("Run this native macOS fixture with sudo.")
    host4 = ipaddress.ip_address("192.0.2.248")
    host6 = ipaddress.ip_address("2001:db8:abba::2")
    with ExitStack() as stack:
        directory = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="abyss-utun-"))
        )
        origin, tls_origin, proxy = (
            LocalServer(Origin),
            LocalServer(Origin),
            LocalServer(NextHop),
        )
        for server in (origin, tls_origin, proxy):
            stack.callback(server.close)
        proxy.origin, proxy.tls_origin = origin, tls_origin
        proxy.plain_hosts = (str(host4), f"[{host6}]")
        broker = Broker(directory, proxy, native_tun=True)
        stack.callback(lambda: broker.close() if not broker.log.closed else None)
        device = check_device(broker)
        # Only this temporary interface and its documentation addresses are configured.
        # Its point-to-point peer receives an implicit IPv4 host route.
        subprocess.run(
            [
                "/sbin/ifconfig",
                device,
                "inet",
                str(host4 - 1),
                str(host4),
                "netmask",
                "255.255.255.255",
                "up",
            ],
            check=True,
        )
        subprocess.run(
            [
                "/sbin/ifconfig",
                device,
                "inet6",
                str(host6 - 1),
                "prefixlen",
                "128",
                "alias",
            ],
            check=True,
        )
        subprocess.run(
            [
                "/sbin/route",
                "-n",
                "add",
                "-inet6",
                "-host",
                str(host6),
                "-interface",
                device,
            ],
            check=True,
        )
        http_port = origin.server_address[1]
        tls_port = tls_origin.server_address[1]
        for host in (host4, host6):
            assert route_interface(host) == device, (host, device)
            probe(host, http_port)
        chain = subprocess.run(
            [
                "openssl",
                "verify",
                "-x509_strict",
                "-CAfile",
                str(broker.ca_file),
                str(broker.origin_cert),
            ],
        )
        if chain.returncode:
            for cert in (broker.ca_file, broker.origin_cert):
                subprocess.run(
                    ["openssl", "x509", "-in", str(cert), "-noout", "-text"], check=True
                )
            chain.check_returncode()
        context = ssl.create_default_context(cafile=str(broker.ca_file))
        expected_cert = ssl.PEM_cert_to_DER_cert(broker.origin_cert.read_text())
        # Verify hostname and exact origin identity on both the direct and TUN paths.
        with socket.create_connection(tls_origin.server_address, timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="tls.invalid") as local:
                assert local.getpeercert(binary_form=True) == expected_cert
        try:
            probe(host4, tls_port, context, expected_cert)
        except OSError:
            print(
                "TLS origin accepts:",
                tls_origin.accepted,
                "CONNECT targets:",
                [head.split(b"\r\n", 1)[0] for head in proxy.requests],
                flush=True,
            )
            raise
        assert len(origin.requests) == 2 and len(tls_origin.requests) == 1
        assert [line.split(b"\r\n", 1)[0] for line in proxy.requests] == [
            f"CONNECT {host4}:{http_port} HTTP/1.1".encode(),
            f"CONNECT [{host6}]:{http_port} HTTP/1.1".encode(),
            f"CONNECT tls.invalid:{tls_port} HTTP/1.1".encode(),
        ]
        broker.close()
        assert_released(device)
        assert route_interface(host4) != device and route_interface(host6) != device
        # The OS may reuse the released unit or assign a different one.
        broker = Broker(
            Path(
                stack.enter_context(tempfile.TemporaryDirectory(prefix="abyss-utun-"))
            ),
            proxy,
            native_tun=True,
        )
        second = check_device(broker)
        broker.close()
        assert_released(second)
        print(
            f"PASS macOS TUN IPv4, IPv6, TLS, shutdown and recreation ({device}, {second})"
        )


if __name__ == "__main__":
    main()
