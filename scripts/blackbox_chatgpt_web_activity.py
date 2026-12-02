"""Check the broker's temporary web activity label using only loopback peers."""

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


def web_request(broker):
    # Send a decoded request to the fixture origin. The local next hop owns
    # this authority and never resolves or connects to a public service.
    with broker.connect("chatgpt.com:443") as stream:
        stream.sendall(
            b"POST /backend-api/f/conversation HTTP/1.1\r\n"
            b"Host: chatgpt.com:443\r\nOrigin: https://chatgpt.com\r\n"
            b"Sec-Fetch-Site: same-origin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        response = read_all(stream)
        assert response.endswith(b"secure"), response


def main():
    with ExitStack() as scope:
        directory = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        proxy = LocalServer(NextHop)
        scope.callback(proxy.close)
        proxy.origin = LocalServer(Origin)
        scope.callback(proxy.origin.close)
        proxy.tls_origin = LocalServer(Origin)
        scope.callback(proxy.tls_origin.close)
        proxy.plain_hosts = {"chatgpt.com"}
        broker = Broker(directory, proxy)
        scope.callback(broker.close)
        config = broker.request("GET", "/v1/hooks/config")
        config["harness_usage"]["enabled"] = True
        broker.request("PUT", "/v1/hooks/config", config)

        def activity():
            return broker.request("GET", "/v1/traffic/snapshot")["observed_agents"]

        assert activity() == []
        web_request(broker)
        deadline = time.monotonic() + 5
        while activity() != ["chatgpt-web"]:
            if time.monotonic() >= deadline:
                raise AssertionError("chatgpt-web missing from local traffic snapshot")
            time.sleep(0.05)
        assert len(proxy.origin.requests) == 1


if __name__ == "__main__":
    main()
    print(
        "PASS: same-origin conversation identified by the local broker without process metadata"
    )
