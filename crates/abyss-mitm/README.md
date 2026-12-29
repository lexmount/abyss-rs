# abyss-mitm

Shared TLS interception and HTTP stream handling for the
[Abyss endpoint runtime](https://github.com/lexmount/abyss-rs).

This library provides explicit and adapter-fed traffic handling, HTTP and
WebSocket relay hooks, TLS decryption policy, and root CA lifecycle APIs.
`MitmEngine` owns shared traffic processing; `CaStore` owns CA material loading
and generation. Platform redirection and product lifecycle remain with callers.

HTTPS interception supports HTTP/2 when both the client and origin negotiate
`h2`. Abyss selects a common ALPN protocol on both TLS legs, retaining HTTP/1
fallback and the existing HTTP/1 WebSocket path. HTTP/2 streams are independently
inspected, forwarded with bounded flow control, and captured, including trailers.
Authorities remain bound to the connection's original destination; a client must
open another connection for another host. HTTP/2 CONNECT and extended CONNECT,
cleartext h2c, and HTTP/3 are not implemented. See [the design](../../docs/http2-mitm.md).

HTTP forwarding preserves `Accept-Encoding`, original content headers, and body
bytes for every host and route. After transfer framing is removed, the background
hook worker decodes `Content-Encoding` for both requests and responses: gzip,
zlib-wrapped deflate, Brotli, zstd, and identity. Stacked codings are decoded in
reverse order, including repeated header fields.
When both captures already have usable uncompressed views, the hook worker
reuses their bytes and parsed JSON without scheduling a blocking decode task.
This includes valid `identity` codings and dechunked bodies. Either compressed
side, invalid encoding metadata, or a required output-limit adjustment uses
the blocking decoder.

`CapturedBody::bytes()` and `json()` expose the observation view; `raw_bytes()`
and `raw_truncated()` retain the encoded capture. Headers always describe the
raw representation. `decoding_status()` distinguishes complete, truncated,
pending, unsupported, corrupt, and budget-limited captures. Immediate relay
outcomes have pending encoded bodies; hooks receive the processed view.

Streaming observations use the engine's capture budget with a 16 MiB cap
on decoded output and intermediate layers. A forwarding control can choose
a separate `HTTP_INSPECTION_BYTES` limit for complete HTTP/1 and HTTP/2
requests and override it per head. The broker uses 64 MiB for wire and
decoded requests by default and [larger route-specific limits](../../docs/provider-request-limits.md)
for selected inference requests. Hooks reuse that capture. Responses keep their existing budget.
Decoding accepts at most four codings, bounds codec windows to
16 MiB, and checks the processing budget between bounded codec steps.
All layers share two seconds per body, eight seconds above 16 MiB of
inspection budget and sixty above 64 MiB. A capture/output limit retains a decoded prefix. Invalid or unsupported
encodings expose an empty observation view with explicit status. Failures and
hook queue pressure never change forwarded traffic. Transfer compression other
than chunk framing is reported as unsupported. WebSocket extension negotiation
remains separate; the relay still removes `Sec-WebSocket-Extensions` because it
does not implement `permessage-deflate`.

Interception requires clients to trust the configured CA. Certificate pinning,
mTLS, QUIC/HTTP/3, and application-specific trust stores can limit inspection.
MITM observation does not isolate an agent's filesystem or process access.

The TLS implementation uses AWS-LC and requires a native C/C++ build toolchain.
To install the standalone proxy, use `cargo install --locked abyss-broker`.
This crate is a library and does not install a command.

Licensed under MIT; see the included `LICENSE` file.
