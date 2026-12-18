"""One-purpose NetBird test responder. Bind only to the reference peer's overlay IP."""

import ipaddress
import json
import re
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        if not re.fullmatch(r"/probe/[0-9a-f]{32}", self.path):
            self.send_error(404)
            return
        result = {
            "path": self.path,
            "source": self.client_address[0],
            "destination": self.server.server_address[0],
            "receipt": secrets.token_hex(16),
        }
        body = json.dumps(result).encode()
        print(body.decode(), flush=True)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise ValueError("expected a peer address")
    ThreadingHTTPServer((str(ip), 8081), Echo).serve_forever()
