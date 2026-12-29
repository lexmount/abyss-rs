# Large Codex requests under synchronous inspection

See [provider request limits](provider-request-limits.md) for the subsequent
route-specific limits and inspection framing changes.

## Why two limits matter

A short follow-up can resend a full conversation. A representative Responses
request is about 39 MB decoded and 28 MB on the wire with zstd. HTTP used the
16 MiB observation budget to retain the wire body and again to decode it. Either
check can reject the request before any inspector sees it. A separate limit
applies to serialized inspection JSON. It contains the decoded body, parsed
JSON and a normalized projection. Even the first two copies can exceed the
64 MiB plugin frame budget. Reassembled WebSocket messages can reach this second
check without passing through HTTP body retention.

## Transport and policy

Give inspected HTTP/1 and HTTP/2 requests a bounded 64 MiB budget for wire
retention, intermediate decoding and plaintext. Keep the existing 16 MiB
observation default for streaming traffic and responses. The fourfold increase
in inspected output also requires a larger decoding budget. All layers of an
inspected request with the extended budget share eight seconds. Responses and
streaming observation keep two seconds. Preserve the codec window and the
HTTP body read timeout. Retain one complete capture for
inspection and reuse it for observation. Only explicit edits replace wire bytes.
A block still returns 403 before forwarding. Invalid encoding, incomplete
inspection and unavailable plugins still fail closed.

The per-plugin deadline includes queueing, encoding, local transport, SDK
parsing and the reply. A 36 MiB history can generate over 108 MiB of JSON,
exhausting five seconds on slower hosts before the callback runs. Allow
fifteen seconds for requests with more than 16 MiB of UTF-8 or Base64 body
content. Smaller requests and all responses keep five seconds. The broker
still rejects a missed decision and never retries it.

Allow up to 256 MiB for an inspect_request sent to a request inspector that
advertises large_request_frames. This accommodates three copies of a typical
64 MiB JSON document and escaping overhead. Highly expanding payloads can still
exceed the limit. Stop encoding at the selected session's bound before writing
any bytes. Preserve the 64 MiB ceiling for unextended clients, other messages
and plugin input to the broker. This prevents a large request from evicting an
older inspector and silently changing policy on subsequent requests.

A large accepted request can produce an observation slightly larger than
64 MiB once metadata is included. Skip only an oversized best-effort event
before writing a header, and warn without recording its contents. This keeps
combined event and inspection connections active. Transport failures remain
fatal because the stream may contain a partial frame.

The Rust, TypeScript and Python request clients advertise the extension.
The TypeScript reader assembles fragments in linear time. Deploy the broker
before updating request inspectors because older brokers reject unknown
capabilities. Ship the model routing worker and broker together in the next
endpoint release. Packaged hosts adopt the published release separately.
No event schema, storage, routing or authentication changes are required.

## Verification

Use [the blocking suite](../scripts/blackbox_request_blocking.py) with a local
provider, the actual broker and a connected inspection plugin. Compare wire
bytes and decoded content, including consecutive follow-ups, a control request,
a blocked request and the old and new frame boundaries. Exercise both SDK
framing and MITM decoding limits in unit tests. The pull request records the
macOS baseline, candidate results and live Codex and dsh delivery checks.
