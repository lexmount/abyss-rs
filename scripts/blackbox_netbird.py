"""Run the Abyss client against a disposable NetBird v0.70 server and stock peer.

Only the test build accepts a plaintext loopback origin. Neither participant
uses a setup key. The server and the Linux responder share an isolated Docker
network namespace so the issuer address works on both sides of the test.
"""

import argparse
import contextlib
import hashlib
import threading
import queue
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler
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
        ["docker", *args],
        input=data,
        check=True,
        capture_output=True,
        text=True,
        timeout=90,
    ).stdout.strip()


def configure(directory):
    config = Path(directory) / "config.yaml"
    config.write_text(f"""server:
  listenAddress: ":18471"
  exposedAddress: "{ORIGIN}"
  logFile: console
  logLevel: error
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
    with urlopen(
        Request(ORIGIN + "/api/setup", body, {"Content-Type": "application/json"}),
        timeout=10,
    ):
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
        docker(
            "run",
            "-i",
            "--rm",
            "--network",
            namespace,
            PYTHON,
            "python",
            "-c",
            program,
            data=data,
        )
    else:
        subprocess.run(
            ["python3", "-c", program],
            input=data,
            text=True,
            check=True,
            timeout=30,
            capture_output=True,
        )


def reference(peer, namespace, password):
    command = [
        "docker",
        "exec",
        "-e",
        "DESKTOP_SESSION=lab",
        peer,
        "netbird",
        "up",
        "--no-browser",
        "--management-url",
        ORIGIN,
        "--hostname",
        "reference",
        "--disable-dns",
        "--disable-client-routes",
    ]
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

    return state["netbirdIp"].split("/")[0], state["fqdn"].rstrip(".")


def via_broker(target, session, peer):
    from blackbox_abyss_broker_upstream import (
        Broker,
        LocalServer,
        NextHop,
        Origin,
        read_all,
    )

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
        origin, tls, proxy = (
            LocalServer(Origin),
            LocalServer(Origin),
            LocalServer(NextHop),
        )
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
                    command = [
                        os.environ["ABYSS_TEST_HOST_CLIENT"],
                        "client",
                        "http://" + broker.api,
                        str(broker.token_file),
                        str(Path(path) / "credentials"),
                        action,
                    ]
                    payload = session if action == "install" else session["id"]
                    subprocess.run(
                        command,
                        input=json.dumps(payload),
                        text=True,
                        check=True,
                        timeout=15,
                    )
                elif action == "install":
                    with credential.open("x") as handle:
                        os.fchmod(handle.fileno(), 0o600)
                        json.dump(
                            {"username": "abyss", "password": session["password"]},
                            handle,
                        )
                    broker.request(
                        "PUT",
                        route,
                        {
                            "upstream": {
                                "protocol": "socks5",
                                "endpoint": endpoint,
                                "credentials_file": str(credential),
                                "connect_timeout_ms": 10000,
                                "handshake_timeout_ms": 30000,
                            }
                        },
                    )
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
                    client.sendall(
                        b"GET /probe HTTP/1.1\r\nHost: plain.invalid\r\nConnection: close\r\n\r\n"
                    )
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
                    client.sendall(
                        f"GET /probe/{marker} HTTP/1.1\r\nHost: {destination}\r\nConnection: close\r\n\r\n".encode()
                    )
                    response = http.client.HTTPResponse(client)
                    response.begin()
                    if response.status != 200:
                        raise RuntimeError(
                            f"broker upstream returned HTTP {response.status}"
                        )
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
                record(
                    framed_connection(broker, "echo.lab.test", 8081),
                    "echo.lab.test:8081",
                )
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


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("unexpected API redirect")


def admin(browser, password):
    """Authorize the fixture administrator independently using ephemeral PKCE."""
    assert browser.startswith(ORIGIN + "/oauth2/auth?")
    params = parse_qs(urlparse(browser).query)
    verifier = secrets.token_urlsafe(32)
    params["code_challenge"] = [
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    ]
    params["state"] = [secrets.token_urlsafe(32)]
    codes = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            query = parse_qs(urlparse(self.path).query)
            if query.get("state") != params["state"] or len(query.get("code", [])) != 1:
                self.send_error(400)
                return
            codes.append(query["code"][0])
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 53000), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            sign_in(ORIGIN + "/oauth2/auth?" + urlencode(params, doseq=True), password)
        finally:
            server.shutdown()
            thread.join()
    data = urlencode(
        dict(
            grant_type="authorization_code",
            client_id=params["client_id"][0],
            redirect_uri="http://localhost:53000/",
            code=codes[0],
            code_verifier=verifier,
        )
    )
    opener = build_opener(NoRedirect(), ProxyHandler({}))
    with opener.open(
        Request(ORIGIN + "/oauth2/token", data.encode()), timeout=10
    ) as reply:
        token = json.load(reply)["access_token"]

    def api(path, payload=None, method=None):
        body = json.dumps(payload).encode() if payload is not None else None
        req = Request(
            ORIGIN + "/api/" + path,
            body,
            {"Content-Type": "application/json", "Authorization": "Bearer " + token},
            method=method,
        )
        with opener.open(req, timeout=10) as response:
            return json.load(response)

    return api


@contextlib.contextmanager
def helper(args, key, *target):
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": args.home}
    proc = subprocess.Popen(
        [str(args.helper.resolve()), ORIGIN, *target],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    messages = queue.Queue()

    def collect():
        for line in proc.stdout:
            messages.put(json.loads(line))
        messages.put(None)

    threading.Thread(target=collect, daemon=True).start()

    def read(kind):
        message = messages.get(timeout=55)
        if not message:
            raise RuntimeError("unexpected helper exit before " + kind)
        if message["event"] == "error":
            raise RuntimeError("helper failure at " + message["stage"])
        if message["event"] != kind:
            raise RuntimeError(
                "unexpected event " + message["event"] + " before " + kind
            )
        return message

    try:
        proc.stdin.write(key)
        proc.stdin.flush()
        yield proc, read
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def inaccessible(port):
    with socket.socket() as check:
        check.settimeout(2)
        assert check.connect_ex(("127.0.0.1", port)) != 0


def authenticated(session):
    c = socket.create_connection(("127.0.0.1", session["port"]), 4)
    c.sendall(b"\x05\x02\x00\x02")
    assert c.recv(2) == b"\x05\x02"
    c.sendall(b"\x01\x05abyss\x40" + session["password"].encode())
    assert c.recv(2) == b"\x01\x00"
    return c


def send_connect(c, name, command=1):
    c.sendall(bytes([5, command, 0, 3, len(name)]) + name + (8081).to_bytes(2, "big"))


def connect_request(c, name, command=1):
    send_connect(c, name, command)
    return c.recv(10)[:2]


def check_session(args, key, password, api, peer, ip, fqdn, service, echo, dns, route):
    with helper(args, key) as (proc, read):
        browser = read("browser")
        bad = http.client.HTTPConnection("127.0.0.1", 53000, timeout=3)
        bad.request(
            "GET", "/?state=wrong&code=invalid", headers={"Host": "localhost:53000"}
        )
        assert bad.getresponse().status == 400
        bad.close()
        sign_in(browser["url"], password)
        local = read("registered")["address"]
        network = read("network")
        assert network["resolver"] == service + ":5353"
        read("negotiating")
        read("checking")
        session = read("upstream")["session"]
        proof = read("verified")
        assert proof["tx"] and proof["rx"] and proof["answer"] == service
        for _ in range(30):
            state = json.loads(docker("exec", peer, "netbird", "status", "--json"))
            details = state["peers"]["details"] or []
            if any(
                row["netbirdIp"] == local
                and row["status"] == "Connected"
                and row["connectionType"] == ("Relayed" if args.relay else "P2P")
                and row.get("lastWireguardHandshake")
                for row in details
            ):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("connection type or handshake mismatch")
        # ICE may upgrade the initial relay to P2P during the peer check.
        # Compare a fresh local handshake with the observed peer path.
        proc.stdin.write(b"\x01")
        proc.stdin.flush()
        read("checking")
        assert read("upstream")["session"] == session
        proof = read("verified")
        assert proof["answer"] == service and proof["tx"] and proof["rx"]
        assert proof["relayed"] == args.relay
        print(
            "PASS",
            "automatic relay" if args.relay else "P2P",
            "handshake, bidirectional traffic, manual verification",
        )
        for name, cmd in [
            (b"echo.lab.test", 2),
            (b"echo.lab.test", 3),
            (b"blocked.lab.test", 1),
            (b"truncated.lab.test", 1),
            (b"missing.lab.test", 1),
        ]:
            with authenticated(session) as c:
                assert connect_request(c, name, cmd) == b"\x05\x02"
        results = via_broker(ip + ":8081", session, fqdn)
        actual = [json.loads(x) for x in docker("logs", echo).splitlines()]
        routed = [x for x in results if x["destination"] == service]
        assert actual == routed and len(routed) == (
            2 if sys.platform == "darwin" else 1
        )
        assert all(row["source"] == args.gateway for row in routed)
        lookups = docker("logs", dns).splitlines()
        assert len(lookups) == 5 + len(routed) and set(lookups) == {args.gateway}
        print(
            "PASS authenticated Broker, no fallback, invalid DNS rejected, restored upstream",
            "queries",
            len(lookups),
            "receipts",
            len(results),
            "routed",
            len(routed),
        )
        record = next(row for row in api("peers") if row["ip"] == local)
        assert not record.get("network_addresses") and not record.get("serial_number")
        assert record["hostname"].startswith("abyss-")
        with contextlib.ExitStack() as clients:
            live = clients.enter_context(authenticated(session))
            assert connect_request(live, b"echo.lab.test") == b"\x05\x00"
            # Hold DNS replies until revocation to exercise concurrent dials.
            pending = [clients.enter_context(authenticated(session)) for _ in range(8)]
            for client in pending:
                send_connect(client, b"pending.lab.test")
            deadline = time.monotonic() + 3
            while docker("logs", dns).splitlines().count("pending") < len(pending):
                if time.monotonic() >= deadline:
                    raise RuntimeError("concurrent queries did not reach the gateway")
                time.sleep(0.05)
            api("routes/" + route["id"], method="DELETE")
            for client in [live, *pending]:
                try:
                    # Cancellation can send a final SOCKS rejection before EOF.
                    reply = client.recv(10, socket.MSG_WAITALL)
                    if reply:
                        assert client is not live and reply == b"\x05\x02\x00\x01" + bytes(6)
                        assert client.recv(1) == b""
                except ConnectionResetError:
                    pass
            proc.wait(timeout=8)
        inaccessible(session["port"])
        print("PASS route revocation closes live stream, 8 pending queries and listener")
    with helper(args, key) as (_, read):
        sign_in(read("browser")["url"], password)
        assert read("registered")["address"] == local
        records = [row for row in api("peers") if row["hostname"] == record["hostname"]]
        assert len(records) == 1 and records[0]["id"] == record["id"]
        print("PASS repeated browser login retains Management peer identity")
    with helper(args, key, ip + ":8081") as (_, read):
        assert read("registered")["address"] == local
        read("negotiating")
        receipt = read("receipt")
        assert len(receipt["receipt"]) == 32 and receipt["tx"] and receipt["rx"]
        rows = [row for row in api("peers") if row["ip"] == local]
        assert (
            len(rows) == 1
            and rows[0]["id"] == record["id"]
            and rows[0]["user_id"] == record["user_id"]
        )
        print("PASS same device, address and HTTP receipt on diagnostic reconnect")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--broker", type=Path, required=True)
    parser.add_argument(
        "--relay",
        action="store_true",
        help="block direct WireGuard UDP on the isolated gateway",
    )
    args = parser.parse_args()
    os.environ["ABYSS_BROKER_BINARY"] = str(args.broker.resolve())
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as cleanup:
        args.home = work

        def start(*options):
            container = docker("run", "-d", *options)
            cleanup.callback(docker, "rm", "-fv", container)
            return container

        network = docker(
            "network", "create", "--internal", "abyss-lab-" + secrets.token_hex(6)
        )
        cleanup.callback(docker, "network", "rm", network)
        config = configure(work)
        os.chmod(config, 0o600)
        server = start(
            "-p",
            "127.0.0.1:18471:18471",
            "-e",
            "NB_DISABLE_GEOLOCATION=true",
            "--tmpfs",
            "/var/lib/netbird",
            "-v",
            config + ":/etc/netbird/config.yaml:ro",
            SERVER,
            "--config",
            "/etc/netbird/config.yaml",
        )
        namespace = "container:" + server
        docker("network", "connect", network, server)
        password = setup()
        peer = start(
            "--network",
            namespace,
            "--cap-add",
            "NET_ADMIN",
            "--cap-add",
            "SYS_RESOURCE",
            "--entrypoint",
            "netbird",
            CLIENT,
            "service",
            "run",
            "--log-file",
            "console",
            "--log-level",
            "error",
        )
        time.sleep(2)
        ip, fqdn = reference(peer, namespace, password)
        if args.relay:
            for direction, port in [("INPUT", "--dport"), ("OUTPUT", "--sport")]:
                docker(
                    "exec",
                    peer,
                    "iptables",
                    "-I",
                    direction,
                    "-i" if direction == "INPUT" else "-o",
                    "eth0",
                    "-p",
                    "udp",
                    port,
                    "51820",
                    "-j",
                    "DROP",
                )
        with helper(args, secrets.token_bytes(32)) as (_, read):
            browser = read("browser")["url"]
        api = admin(browser, password)
        group = next(g["id"] for g in api("groups") if g["name"] == "All")
        gateway = next(row["id"] for row in api("peers") if row["ip"] == ip)
        volume = str(ROOT / "scripts/netbird_echo.py") + ":/echo.py:ro"
        start(
            "--network",
            namespace,
            "--cap-drop",
            "ALL",
            "-v",
            volume,
            PYTHON,
            "python",
            "/echo.py",
            ip,
        )
        echo = start(
            "--network",
            network,
            "--cap-drop",
            "ALL",
            "-v",
            volume,
            PYTHON,
            "python",
            "-c",
            "import socket,runpy,sys; sys.argv=['/echo.py',socket.gethostbyname(socket.gethostname())];runpy.run_path('/echo.py',run_name='__main__')",
        )
        members = json.loads(docker("network", "inspect", network))[0]["Containers"]
        service = members[echo]["IPv4Address"].split("/")[0]
        args.gateway = members[server]["IPv4Address"].split("/")[0]
        dns = start(
            "--network",
            "container:" + echo,
            "--cap-drop",
            "ALL",
            PYTHON,
            "python",
            "-c",
            r"""
import socket, sys
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((sys.argv[1], 5353))
while True:
    query, source = udp.recvfrom(512)
    if b'pending' in query:
        print('pending', flush=True)
        continue
    if query.endswith(bytes.fromhex("00010001")):
        print(source[0], flush=True)
    flags = '8380' if b'truncated' in query else '8183' if b'missing' in query else '8180'
    ip = '127.0.0.1' if b'blocked' in query else sys.argv[1]
    udp.sendto(query[:2] + bytes.fromhex(flags+'0001000100000000') + query[12:] +
               bytes.fromhex('c00c000100010000001e0004') + socket.inet_aton(ip), source)
""",
            service,
        )
        route = api(
            "routes",
            dict(
                network=service + "/32",
                peer=gateway,
                network_id="lab",
                groups=[group],
                description="ephemeral",
                metric=100,
                enabled=True,
                masquerade=True,
                keep_route=False,
            ),
        )
        api(
            "dns/nameservers",
            dict(
                name="lab",
                description="ephemeral",
                groups=[group],
                primary=True,
                domains=[],
                enabled=True,
                search_domains_enabled=False,
                nameservers=[dict(ip=service, port=5353, ns_type="udp")],
            ),
        )
        api(
            "dns/nameservers",
            dict(
                name="split",
                description="ephemeral",
                groups=[group],
                primary=False,
                domains=["lab.test"],
                enabled=True,
                search_domains_enabled=False,
                nameservers=[dict(ip=service, port=5353, ns_type="udp")],
            ),
        )
        check_session(
            args,
            secrets.token_bytes(32),
            password,
            api,
            peer,
            ip,
            fqdn,
            service,
            echo,
            dns,
            route,
        )


if __name__ == "__main__":
    main()
