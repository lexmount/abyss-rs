# Provider-sized request inspection

A context window counts model tokens. It cannot bound a proxy's byte buffers:
an inline image is transported as Base64 and may use relatively few tokens.
The proxy should accept at least the provider's documented input on the
corresponding inference route. The provider decides what the model accepts.

## Request sizes

* [OpenAI image inputs](https://developers.openai.com/api/docs/guides/images-vision)
  allow a 512 MB request. Cover this size on Responses and Chat Completions,
  including compatible gateways and Codex. This is a compatibility target for
  Codex, whose ChatGPT endpoint has no separately published limit.
* [Claude Messages](https://platform.claude.com/docs/en/api/overview) allows
  128 MB and [Model Studio](https://help.aliyun.com/zh/model-studio/regions)
  has endpoints accepting 128 MiB. Reserve up to 128 MiB for these routes.
* [Gemini inline input](https://ai.google.dev/gemini-api/docs/file-input-methods)
  supports 100 MB. Cover this on generateContent, streamGenerateContent
  and Google Interactions requests.
* [DeepSeek vision](https://api-docs.deepseek.com/guides/vision/) allows
  48 MiB. Never lower the previous 64 MiB inspection allowance. Apply the
  existing allowance to unrelated paths.

Agent Hook classifies the original HTTP POST operation with its existing
host normalization and protocol detector. The broker maps that operation
to a byte budget. Only selected requests need complete HTTP wire retention
and decoding.
Preserve the response, streaming observation and codec window budgets. Share
the original bytes with fixed-length forwarding. Keep finite time limits.
For a Responses WebSocket, snapshot the client allowance before rewriting
the upstream path. Other upgrades and server messages keep their defaults.

## Inspection transport

A 512 MB JSON request cannot safely be repeated as text, parsed JSON and a
projection in one JSON frame. In particular, a Node.js string can be smaller
than that frame. Negotiate request_body_stream on request inspectors. Send
a small metadata frame, original content and the normalized projection as
separate length-prefixed parts under the same writer. The session snapshot
selects the reader format. Cache a projection only until the next edit or
format change. Share the captured body and parsed JSON with observation.
Bound the projection at 528,000,000 bytes to leave room for generated fields
while staying within a single JavaScript string on 64-bit Node.js. Rebuild parsed JSON
only when the broker found a JSON body. Deliver one complete ordinary SDK
callback and wait for its decision before forwarding. Retain original wire
bytes unless explicitly edited. Reject oversized, incomplete or invalid
inspection. Never ignore an inspector for a large message. Only an event subscriber
holds a broadcast receiver. This lets large observations drop after their
last consumer reads them. At shutdown the writer can send a close only
between messages, with a bounded grace period to finish a partial write.

Install the broker before the SDKs and routing worker. Existing readers keep
their negotiated 64 or 256 MiB ceiling and stay connected on rejection.
No changes to stored data, provider routing, or response inspection.

## Validation

Exercise route and protocol boundaries, truncated parts and legacy readers.
Use synthetic full-size data against a loopback provider, comparing the
received bytes and checking explicit denial, compressed requests and a short
follow-up. Verify the released SDK interfaces and real Codex and dsh traffic
separately. The PR records results and measured memory use.

After building the broker, run the opt-in boundary workload on a machine
with several GiB free. It includes a single 512 MB decoded body and its
projection on both sides of the socket. Memory varies with input structure
and concurrent requests. Do not size a deployment from the wire length.

```sh
ABYSS_TEST_PROVIDER_LIMITS=1 python3 scripts/blackbox_request_blocking.py
```
