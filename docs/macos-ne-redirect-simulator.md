# Verifying a redirected macOS TCP flow

Run `make test-blackbox-macos-ne-redirect` on macOS with the repository's Rust
toolchain. Cargo builds the broker and runs the custom-harness integration test
against that executable. The test uses loopback TCP and the broker's Unix
sockets. It requires no Network Extension installation, packet redirection,
administrator privileges, or provider account.

The simulator opens a single TCP flow over the broker's framed macOS ingress.
Its FlowOpen carries the test application's identity, a logical host, and the
original address of an ephemeral loopback upstream. FlowData carries an HTTP
Responses request with a unique session ID. A client-side FlowClose signals
the end of the request while the simulator continues reading the response.

The upstream must receive the expected request line and JSON body. The
simulator must receive HTTP 200 and the complete known JSON response. A
subscriber connected to the broker plugin socket before the request must
receive the corresponding request and response events with the same session
ID, provider, response ID, and expected user and assistant text. Each check
runs in the same test. A failure makes the command exit unsuccessfully.

The scenario exercises the broker's published adapter boundary. System
traffic selection and the OS Network Extension lifecycle require a native
adapter test. The local command and the macOS Rust CI job run the same
scenario.
