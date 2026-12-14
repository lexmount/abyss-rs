"""Local public OAuth client registration, consent, PKCE and rotating tokens for connector tests."""

import base64
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import subprocess
from threading import Thread
import hashlib
from http.server import BaseHTTPRequestHandler
import json
from time import monotonic, sleep
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener
import ssl


class OAuthReceiver(BaseHTTPRequestHandler):
    @property
    def base(self):
        return f"https://localhost:{self.server.server_port}"

    def reply(self, status, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        self.server.head_count = getattr(self.server, "head_count", 0) + 1
        if self.path in ("/post-public", "/post-protected"):
            return self.reply(404)
        if self.path == "/public":
            return self.reply(204)
        self.reply(
            401,
            headers={
                "WWW-Authenticate": f'Bearer resource_metadata="{self.base}/resource", scope="events.write"'
            },
        )

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/.well-known/oauth-protected-resource/post-protected":
            return self.reply(
                200,
                {
                    "resource": self.base + "/post-protected",
                    "authorization_servers": [self.base + "/tenant"],
                },
            )
        if path.path == "/resource":
            return self.reply(
                200,
                {
                    "resource": self.base + "/codex",
                    "authorization_servers": [self.base + "/tenant"],
                },
            )
        if path.path == "/.well-known/oauth-authorization-server/tenant":
            return self.reply(
                200,
                {
                    "issuer": self.base + "/tenant",
                    "authorization_endpoint": self.base + "/authorize",
                    "token_endpoint": self.base + "/token",
                    "registration_endpoint": self.base + "/register",
                    "code_challenge_methods_supported": ["S256"],
                    "authorization_response_iss_parameter_supported": True,
                },
            )
        if path.path == "/authorize":
            query = dict((k, v[0]) for k, v in parse_qs(path.query).items())
            assert query["redirect_uri"] == self.server.redirect
            assert (
                query["resource"] == self.base + "/codex"
                and query["scope"] == "events.write"
            )
            assert (
                query["client_id"] == "abyss-test"
                and query["code_challenge_method"] == "S256"
            )
            self.server.authorization = query
            body = (
                '<form method="post" action="/consent"><button name="approve" value="yes">Authorize Abyss</button></form>'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.reply(404)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == "/register":
            client = json.loads(data)
            assert client["token_endpoint_auth_method"] == "none"
            (self.server.redirect,) = client["redirect_uris"]
            assert urlsplit(self.server.redirect).hostname == "127.0.0.1"
            return self.reply(
                201, {"client_id": "abyss-test", "token_endpoint_auth_method": "none"}
            )
        if self.path == "/consent":
            assert parse_qs(data.decode())["approve"] == ["yes"]
            query = self.server.authorization
            callback = (
                query["redirect_uri"]
                + "?"
                + urlencode(
                    {
                        "state": query["state"],
                        "code": "fixture-code",
                        "iss": self.base + "/tenant",
                    }
                )
            )
            return self.reply(303, headers={"Location": callback})
        if self.path == "/token":
            form = {k: v[0] for k, v in parse_qs(data.decode()).items()}
            assert (
                form["client_id"] == "abyss-test"
                and form["resource"] == self.base + "/codex"
            )
            if form["grant_type"] == "authorization_code":
                digest = hashlib.sha256(form["code_verifier"].encode("ascii")).digest()
                assert (
                    base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
                    == self.server.authorization["code_challenge"]
                )
                assert (
                    form["redirect_uri"] == self.server.redirect
                    and form["code"] == "fixture-code"
                )
                self.server.generation = 0
            else:
                assert form["grant_type"] == "refresh_token"
                assert (
                    form["refresh_token"] == f"fixture-refresh-{self.server.generation}"
                )
                self.server.generation += 1
            n = self.server.generation
            return self.reply(
                200,
                {
                    "token_type": "Bearer",
                    "access_token": f"fixture-access-{n}",
                    "refresh_token": f"fixture-refresh-{n}",
                    "expires_in": 0 if n == 0 else 3600,
                },
            )
        if self.path == "/public":
            assert self.headers.get("Authorization") is None
            self.server.public_events.put(json.loads(data)["event"]["event_id"])
            return self.reply(204)
        if self.path == "/codex":
            n = getattr(self.server, "generation", 0)
            if (
                n < 1
                or self.headers.get("Authorization") != f"Bearer fixture-access-{n}"
            ):
                return self.reply(401)
            self.server.received.put((self.path, None, 204, json.loads(data)))
            return self.reply(204)
        self.reply(404)

    def log_message(self, *args):
        pass


@contextmanager
def local_connector_receiver(root):
    """An HTTPS receiver under the private CA created by the CLI fixture."""
    ca = root / "ca"
    key, csr, leaf = (
        root / name for name in ("localhost.key", "localhost.csr", "localhost.pem")
    )
    extensions = root / "localhost.ext"
    extensions.write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    for args in [
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            key,
            "-out",
            csr,
        ],
        [
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            ca / "abyss-root-ca.pem",
            "-CAkey",
            ca / "abyss-root-ca-key.pem",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            extensions,
            "-out",
            leaf,
        ],
    ]:
        subprocess.run(["openssl", *args], check=True, capture_output=True)
    with ThreadingHTTPServer(("127.0.0.1", 0), OAuthReceiver) as receiver:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(leaf, key)
        receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
        thread = Thread(target=receiver.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://localhost:{receiver.server_port}"
        finally:
            receiver.shutdown()
            thread.join()


def authorize(plugin, broker, receiver, control):
    base = f"https://localhost:{receiver.server_port}"

    def setup(op, **fields):
        result = control(plugin, {"op": op, **fields}, path="/v1/connectors/setup")
        assert "fixture-refresh" not in json.dumps(
            result
        ) and "fixture-access" not in json.dumps(result)
        return result

    for path in ("/public", "/post-public"):
        assert setup("start", url=base + path)["status"] == "ready"
        (public,) = control(plugin)
        assert not public["authenticated"] and not public["enabled"]
        control(plugin, {"op": "delete", "id": public["id"]})
    probes = receiver.head_count
    assert setup("start", url=base + "/codex", authentication="none") == {
        "status": "ready"
    }
    (anonymous,) = control(plugin)
    assert not anonymous["authenticated"] and receiver.head_count == probes
    control(plugin, {"op": "delete", "id": anonymous["id"]})
    control(
        plugin,
        {"op": "start", "url": base + "/public", "authentication": "oauth"},
        path="/v1/connectors/setup",
        expected=400,
    )
    assert not control(plugin)
    protected = setup("start", url=base + "/post-protected")
    assert protected["status"] == "waiting"
    assert setup("cancel", id=protected["id"])["status"] == "failed"
    cancelled = setup("start", url=base + "/codex")
    assert setup("cancel", id=cancelled["id"])["status"] == "failed"
    assert not control(plugin)
    declined = setup("start", url=base + "/codex")
    params = parse_qs(urlsplit(declined["authorization_url"]).query)
    callback = (
        params["redirect_uri"][0]
        + "?"
        + urlencode(
            {
                "state": params["state"][0],
                "iss": base + "/tenant",
                "error": "access_denied",
            }
        )
    )
    with build_opener(ProxyHandler({})).open(callback, timeout=5) as response:
        assert response.status == 200
    limit = monotonic() + 5
    while monotonic() < limit:
        outcome = setup("status", id=declined["id"])
        if outcome["status"] != "waiting":
            break
        sleep(0.05)
    assert outcome["status"] == "failed" and not control(plugin)
    flow = setup("start", url=base + "/codex", authentication="oauth")
    assert flow["status"] == "waiting" and not control(plugin)
    browser = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=ssl.create_default_context(cafile=str(broker.ca_file))),
    )
    with browser.open(flow["authorization_url"], timeout=5) as page:
        assert b"Authorize Abyss" in page.read()
    with browser.open(base + "/consent", data=b"approve=yes", timeout=5) as done:
        assert b"Return to Abyss" in done.read()
    limit = monotonic() + 10
    while monotonic() < limit:
        result = setup("status", id=flow["id"])
        if result["status"] != "waiting":
            break
        sleep(0.05)
    assert result["status"] == "ready", result
    plugin.restart()
    (row,) = control(plugin)
    assert row["authenticated"] and not row["enabled"]
    assert "fixture-refresh" not in json.dumps(
        row
    ) and "fixture-access" not in json.dumps(row)
    assert setup("start", url=base + "/public", authentication="none") == {
        "status": "ready"
    }
    anonymous = next(item for item in control(plugin) if not item["authenticated"])
    control(plugin, {"op": "set_enabled", "id": anonymous["id"], "enabled": True})
    return row
