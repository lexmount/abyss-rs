"""Run the Abyss client against a disposable NetBird v0.70 server and stock peer.

Only the test build accepts a plaintext loopback origin. Neither participant
uses a setup key. The server and the Linux responder share an isolated Docker
network namespace so the issuer address works on both sides of the test.
"""

import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ORIGIN = "http://127.0.0.1:18471"
PYTHON = "python:3.12-slim"
SERVER = "netbirdio/netbird-server:0.70.0"
CLIENT = "netbirdio/netbird:0.70.0"
EMAIL = "owner@example.test"
ROOT = Path(__file__).resolve().parents[1]


def docker(*args, data=None):
    return subprocess.run(
        ["docker", *args], input=data, check=True, capture_output=True, text=True, timeout=90
    ).stdout.strip()


def configure(directory):
    config = Path(directory) / "config.yaml"
    config.write_text(f"""server:
  listenAddress: ":18471"
  exposedAddress: "{ORIGIN}"
  logFile: console
  logLevel: info
  dataDir: /var/lib/netbird
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  authSecret: "{secrets.token_hex(32)}"
  auth:
    issuer: {ORIGIN}/oauth2
    dashboardRedirectURIs: ["{ORIGIN}/nb-auth"]
    cliRedirectURIs: ["http://localhost:53000/"]
  store:
    engine: sqlite
    encryptionKey: "{base64.b64encode(secrets.token_bytes(32)).decode()}"
""")
    return str(config)


def setup():
    for _ in range(50):
        try:
            with urlopen(ORIGIN + "/api/instance", timeout=2):
                break
        except OSError:
            time.sleep(0.5)
    password = secrets.token_urlsafe(32)
    body = json.dumps(dict(email=EMAIL, password=password, name="Lab owner")).encode()
    with urlopen(Request(ORIGIN + "/api/setup", body, {"Content-Type": "application/json"}), timeout=10):
        return password


def sign_in(url, password, namespace=None):
    if not url.startswith(ORIGIN + "/oauth2/auth?"):
        raise ValueError("unexpected identity provider")
    # Complete the real embedded IdP's form in the same namespace as the callback.
    program = """
import http.cookiejar, json, sys
from urllib.request import build_opener, HTTPCookieProcessor
browser = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
url, body = json.load(sys.stdin)
form = browser.open(url,timeout=10)
if not form.url.startswith("http://127.0.0.1:18471/"):
    raise ValueError("unexpected login form origin")
reply = browser.open(form.url,body.encode(),timeout=15)
if not reply.url.startswith("http://localhost:53000/"):
    raise ValueError("no callback")
"""
    data = json.dumps([url, urlencode(dict(login=EMAIL, password=password))])
    if namespace:
        docker("run", "-i", "--rm", "--network", namespace, PYTHON, "python", "-c", program, data=data)
    else:
        subprocess.run(["python3", "-c", program], input=data, text=True, check=True, timeout=30)


def reference(peer, namespace, password):
    command = ["docker", "exec", "-e", "DESKTOP_SESSION=lab", peer, "netbird", "up", "--no-browser", "--management-url", ORIGIN,
               "--hostname", "reference", "--disable-dns", "--disable-client-routes"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if line.strip().startswith(ORIGIN):
                try:
                    sign_in(line.strip(), password, namespace)
                except Exception:
                    proc.terminate()
                    raise
                break
        if proc.wait(timeout=30):
            raise RuntimeError("stock peer enrollment failed")
    state = json.loads(docker("exec", peer, "netbird", "status", "--json"))
    os.environ["ABYSS_TEST_STOCK_KEY"] = state["publicKey"]
    return state["netbirdIp"].split("/")[0], state["fqdn"].rstrip(".")


def via_broker(target, session, peer):
    from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop, Origin, read_all

    with socket.create_connection(("127.0.0.1", session["port"]), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) == b"\x05\xff"
    with socket.create_connection(("127.0.0.1", session["port"]), timeout=5) as client:
        client.sendall(b"\x05\x01\x02")
        assert client.recv(2) == b"\x05\x02"
        client.sendall(b"\x01\x05abyss\x40" + b"!" * 64)
        assert client.recv(2) == b"\x01\x01"
    with socket.create_connection(("127.0.0.1", session["port"]), timeout=5) as client:
        client.sendall(b"\x05\x01\x02")
        assert client.recv(2) == b"\x05\x02"
        client.sendall(b"\x01\x05abyss\x40" + session["password"].encode())
        assert client.recv(2) == b"\x01\x00"
        client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50")
        assert client.recv(2) == b"\x05\x02"

    with tempfile.TemporaryDirectory() as path:
        origin, tls, proxy = LocalServer(Origin), LocalServer(Origin), LocalServer(NextHop)
        proxy.origin, proxy.tls_origin = origin, tls
        broker = None
        try:
            broker = Broker(Path(path), proxy)
            baseline = broker.request("GET", "/v1/network/config")
            route = "/v1/network/config"
            assert set(session) == {"id", "port", "password"}
            credential = Path(path) / "listener.json"
            endpoint = f"socks5://127.0.0.1:{session['port']}"

            def update(action):
                if os.environ.get("ABYSS_TEST_HOST_CLIENT"):
                    command = [os.environ["ABYSS_TEST_HOST_CLIENT"], "client", "http://" + broker.api,
                               str(broker.token_file), str(Path(path) / "credentials"), action]
                    payload = session if action == "install" else session["id"]
                    subprocess.run(command, input=json.dumps(payload), text=True, check=True, timeout=15)
                elif action == "install":
                    with credential.open("x") as handle:
                        os.fchmod(handle.fileno(), 0o600)
                        json.dump({"username": "abyss", "password": session["password"]}, handle)
                    broker.request("PUT", route, {"upstream": {
                        "protocol": "socks5", "endpoint": endpoint, "credentials_file": str(credential),
                        "connect_timeout_ms": 10000, "handshake_timeout_ms": 30000}})
                else:
                    broker.request("PUT", route, baseline)
                    credential.unlink()
                active = broker.request("GET", route)
                if action == "install":
                    assert active["upstream"]["endpoint"] == endpoint
                    assert active["upstream"]["protocol"] == "socks5"
                else:
                    assert active == baseline

            def original_proxy():
                with broker.connect("plain.invalid:80") as client:
                    client.sendall(b"GET /probe HTTP/1.1\r\nHost: plain.invalid\r\nConnection: close\r\n\r\n")
                    assert read_all(client).endswith(b"secure")

            original_proxy()
            count = proxy.accepted
            update("install")
            # The HTTP proxy can reach this name and a direct socket could
            # reach the origin. Neither may be used to retry a SOCKS refusal.
            direct_count = origin.accepted
            with broker.connect("plain.invalid:80", 502):
                pass
            with broker.connect(f"127.0.0.1:{origin.server_address[1]}", 502):
                pass
            assert proxy.accepted == count and origin.accepted == direct_count
            results = []

            def record(client, destination):
                marker = secrets.token_hex(16)
                with client:
                    client.settimeout(15)
                    client.sendall(f"GET /probe/{marker} HTTP/1.1\r\nHost: {destination}\r\nConnection: close\r\n\r\n".encode())
                    response = http.client.HTTPResponse(client)
                    response.begin()
                    if response.status != 200:
                        raise RuntimeError(f"broker upstream returned HTTP {response.status}")
                    result = json.loads(response.read())
                    assert result["path"] == "/probe/" + marker
                    results.append(result)

            for destination in (target, peer + ":8081", "echo.lab.test:8081"):
                record(broker.connect(destination), destination)
            assert proxy.accepted == count
            update("remove")
            original_proxy()
            assert proxy.accepted > count
            assert broker.request("GET", "/v1/network/config") == baseline
            if sys.platform == "darwin":
                from blackbox_abyss_broker_transparent_upstream import framed_connection
                broker.close()
                native = Path(path) / "mac"
                native.mkdir()
                broker = Broker(native, proxy, transparent=True)
                baseline = broker.request("PUT", route, {"upstream": None})
                update("install")
                count = proxy.accepted
                address = target.split(":")[0]
                record(framed_connection(broker, "echo.lab.test", 8081), "echo.lab.test:8081")
                record(framed_connection(broker, address, 8081, address), target)
                assert proxy.accepted == count
                update("remove")
                print("PASS: macOS framed ingress through the single upstream")
            return results
        finally:
            if broker:
                broker.close()
            for server in (origin, tls, proxy):
                server.close()


def exercise(target, password, broker, peer, fqdn):
    events = {}
    command = ["cargo", "test", "--locked", "-p", "abyss-netbird", "stock_peer", "--", "--ignored", "--nocapture"]
    env = dict(os.environ, ABYSS_TEST_NETBIRD_TARGET=target)
    if broker:
        env["ABYSS_TEST_BROKER"] = "1"
    with subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event["event"] == "browser":
                try:
                    sign_in(event["url"], password)
                except Exception:
                    proc.terminate()
                    raise
                continue
            if event["event"] == "upstream":
                events["session"] = event["session"]
                continue
            if event["event"] == "verified":
                try:
                    events["proxied"] = via_broker(target, events.pop("session"), fqdn)
                    for _ in range(24):
                        status = json.loads(docker("exec", peer, "netbird", "status", "--json"))
                        details = status["peers"]["details"] or []
                        if any(row["netbirdIp"] == events["registered"]["address"]
                               and row["status"] == "Connected" and row["connectionType"] == "P2P"
                               and row.get("lastWireguardHandshake") for row in details):
                            print("PASS: stock client confirms P2P and WireGuard handshake")
                            break
                        time.sleep(0.5)
                    else:
                        raise AssertionError("stock client did not confirm P2P")
                finally:
                    proc.stdin.write("stop\n")
                    proc.stdin.flush()
                continue
            print(event, flush=True)
            events[event["event"]] = event
        if proc.wait(timeout=90):
            raise RuntimeError("client failed")
    return events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broker", type=Path)
    args = parser.parse_args()
    if args.broker:
        os.environ["ABYSS_BROKER_BINARY"] = str(args.broker.resolve())
    with tempfile.TemporaryDirectory() as work:
        containers = []
        try:
            def start(*args):
                container = docker("run", "-d", *args)
                containers.append(container)
                return container

            server = start("-p", "127.0.0.1::51820/udp", "-p", "127.0.0.1:18471:18471", "-e", "NB_DISABLE_GEOLOCATION=true", "--tmpfs", "/var/lib/netbird",
                           "-v", configure(work) + ":/etc/netbird/config.yaml:ro",
                           SERVER, "--config", "/etc/netbird/config.yaml")
            namespace = "container:" + server
            time.sleep(2)
            if docker("inspect", "-f", "{{.State.Running}}", server) != "true":
                logs = subprocess.run(["docker", "logs", "--tail", "5", server], capture_output=True, text=True)
                raise RuntimeError(logs.stdout + logs.stderr)
            password = setup()
            peer = start("--network", namespace, "--cap-add", "NET_ADMIN", "--cap-add", "SYS_RESOURCE",
                         "--entrypoint", "netbird", CLIENT, "service", "run", "--log-file", "console")
            time.sleep(2)
            ip, fqdn = reference(peer, namespace, password)
            echo = start("--network", namespace, "--cap-drop", "ALL", "-v",
                         str(ROOT / "scripts/netbird_echo.py") + ":/echo.py:ro", PYTHON, "python", "/echo.py", ip)
            if args.broker:
                # Minimal A-only resolver on the overlay. No DNS port is published to the host.
                resolver = start("--network", namespace, "--cap-drop", "ALL", PYTHON, "python", "-c", r"""
import socket, sys
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((sys.argv[1], 5353))
while True:
    query, source = udp.recvfrom(512)
    if query[12:] == b'\x04echo\x03lab\x04test\x00\x00\x01\x00\x01':
        print(source[0], flush=True)
        udp.sendto(query[:2] + bytes.fromhex('81800001000100000000') + query[12:] +
                   bytes.fromhex('c00c000100010000001e0004') + socket.inet_aton(sys.argv[1]), source)
""", ip)
            # Wait for the actual listener so a cold image cannot race the first TCP SYN.
            docker("exec", echo, "python", "-c", """
import socket, sys, time
for _ in range(40):
    try:
        socket.create_connection((sys.argv[1], 8081), timeout=1).close()
        break
    except OSError:
        time.sleep(0.1)
else:
    raise RuntimeError("test listener did not start")
""", ip)
            os.environ["ABYSS_TEST_ICE_PORT"] = docker("port", server, "51820/udp").rsplit(":", 1)[-1]
            events = exercise(ip + ":8081", password, args.broker, peer, fqdn)
            observed, *proxied = [json.loads(line) for line in docker("logs", echo).splitlines()]
            if args.broker:
                assert len(proxied) == (5 if sys.platform == "darwin" else 3) and proxied == events["proxied"]
                # One helper self-check plus an internal lookup for each HTTP request by service name.
                lookups = 3 if sys.platform == "darwin" else 2
                assert docker("logs", resolver).splitlines() == [events["registered"]["address"]] * lookups
                print("PASS: helper verification and HTTP hostname resolution inside the tunnel")
                assert all(p["source"] == events["registered"]["address"] and p["destination"] == ip for p in proxied)
                print("PASS: broker CONNECT, one authenticated SOCKS5 upstream, refusal without fallback and restoration", proxied)
            print("Endpoint", observed)
            receipt = events["receipt"]
            if observed != dict(path="/probe/" + receipt["marker"], source=events["registered"]["address"],
                                destination=ip, receipt=receipt["receipt"]):
                raise RuntimeError("endpoint and client disagree")
            print("PASS: browser callback, registration, stock peer, WireGuard handshake and receipt")
        finally:
            if containers:
                docker("rm", "-fv", *reversed(containers))


if __name__ == "__main__":
    main()
