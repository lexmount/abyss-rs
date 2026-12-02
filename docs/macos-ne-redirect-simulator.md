# Verifying a redirected macOS TCP flow

Run `make test-blackbox-macos-ne-redirect` on macOS with the repository's Rust
toolchain. Cargo builds the broker and runs the custom-harness integration test
against that executable. The test uses loopback TCP and the broker's Unix
sockets. It requires no Network Extension installation, packet redirection,
administrator privileges, or provider account.

The observation scenario opens a single TCP flow over the broker's framed macOS ingress.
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
scenarios.

## Routing and failure isolation

The PR job and the local Make target also exercise two routing scenarios on
the same framed ingress used above. Each simulated flow has its own Unix
stream, flow ID and original loopback destination. Submitting a request and
reading its response are separate operations so the test controls the order
of completion.

* Open two flows to separate listeners. Verify both request paths and bodies
  at their respective origins before either replies. Complete the second
  response while the first is pending, then complete the first. Check each
  response frame's flow ID and each client's status and full body.
* Keep a TCP socket bound to an ephemeral loopback port without listening.
  Submit a flow to that port and check for the broker's HTTP 502 and
  `upstream_connection_failed` error. Submit a new flow through the same
  running broker and verify a full exchange with a listening origin.

The tests use the existing broker executable, ingress protocol and loopback
fixtures. Their names and individual results appear in the macOS Rust CI
step for simulated NE ingress.
