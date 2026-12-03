"""Exercise the browser Harness and shared conversation parser via loopback peers."""

import json
import tempfile
from contextlib import ExitStack
from pathlib import Path

from blackbox_abyss_broker_upstream import Broker, LocalServer, NextHop, read_all
from blackbox_chatgpt_conversation import Provider, example_turn, replay


def send_web_turn(broker, request):
    wire = json.dumps(request).encode()
    # The test next hop routes this authority exclusively to the loopback provider.
    with broker.connect("chatgpt.com:443") as stream:
        stream.sendall(
            b"POST /backend-api/f/conversation HTTP/1.1\r\n"
            b"Host: chatgpt.com:443\r\nOrigin: https://chatgpt.com\r\n"
            b"Sec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(wire)}\r\nConnection: close\r\n\r\n".encode()
            + wire
        )
        assert read_all(stream).startswith(b"HTTP/1.1 200")


def main():
    with ExitStack() as scope:
        directory = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        proxy = LocalServer(NextHop)
        scope.callback(proxy.close)
        proxy.origin = LocalServer(Provider)
        scope.callback(proxy.origin.close)
        proxy.tls_origin = LocalServer(Provider)
        scope.callback(proxy.tls_origin.close)
        proxy.plain_hosts = {"chatgpt.com"}
        broker = Broker(directory, proxy)
        scope.callback(broker.close)
        config = broker.request("GET", "/v1/hooks/config")
        usage = config["harness_usage"]
        assert usage["config"]["harnesses"]["chatgpt-web"]["enabled"] is False
        usage["enabled"] = True
        usage["config"]["harnesses"].update(
            {
                "chatgpt": {"enabled": False},
                "chatgpt-web": {
                    "enabled": True,
                    "content": {
                        "conversation_text": True,
                        "tool_calls": False,
                        "images": False,
                        "token_usage": False,
                    },
                },
            }
        )
        broker.request("PUT", "/v1/hooks/config", config)
        turns = [example_turn(n) for n in (1, 2)]
        replay(
            directory,
            broker,
            proxy.origin,
            turns,
            sender=send_web_turn,
            harness="chatgpt-web",
        )
        assert broker.request("GET", "/v1/traffic/snapshot")["observed_agents"] == [
            "chatgpt-web"
        ]


if __name__ == "__main__":
    main()
    print(
        "PASS: two browser turns produced four correlated chatgpt-web events with exact question and answer text"
    )
