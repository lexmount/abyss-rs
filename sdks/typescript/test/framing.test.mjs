import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { PassThrough } from "node:stream";
import test from "node:test";

import { PluginConnection } from "../dist/plugin/index.js";
import { readJsonFrames, writeJsonFrame } from "../dist/plugin/framing.js";

test("v1 carries JSON frames above the former 16 MiB limit", async () => {
  const stream = new PassThrough();
  const frames = readJsonFrames(stream);
  const received = frames.next();
  const text = "x".repeat(16 * 1024 * 1024 + 1);
  await writeJsonFrame(stream, { text });
  stream.end();
  assert.equal((await received).value.text, text);
  assert.equal((await frames.next()).done, true);
});

test("v1 rejects a frame above 64 MiB before reading its body", async () => {
  const stream = new PassThrough();
  const header = Buffer.alloc(4);
  header.writeUInt32BE(64 * 1024 * 1024 + 1);
  stream.end(header);
  await assert.rejects(
    readJsonFrames(stream).next(),
    /exceeds maximum 67108864/,
  );
});

test("request readers handle split headers, fragmented payloads and adjacent frames", async () => {
  const stream = new PassThrough();
  const frames = readJsonFrames(stream, true);
  const first = frames.next();
  stream.write(Buffer.from([0, 0]));
  await new Promise((resolve) => setImmediate(resolve));
  stream.write(Buffer.from([0, 2, 123]));
  await new Promise((resolve) => setImmediate(resolve));
  stream.end(Buffer.from([125, 0, 0, 0, 2, 91, 93]));
  assert.deepEqual((await first).value, {});
  assert.deepEqual((await frames.next()).value, []);
  assert.equal((await frames.next()).done, true);
});

test("request readers reject lengths above 256 MiB before allocation", async () => {
  const stream = new PassThrough();
  const header = Buffer.alloc(4);
  header.writeUInt32BE(256 * 1024 * 1024 + 1);
  const frames = readJsonFrames(stream, true);
  await writeJsonFrame(stream, { type: "broker_hello", protocol_version: 1 });
  stream.end(header);
  await frames.next();
  await assert.rejects(frames.next(), /exceeds maximum 268435456/);
});

test("mixed subscribers reject large handshake and non-request frames", async () => {
  const header = Buffer.alloc(4);
  const size = 64 * 1024 * 1024 + 1;
  header.writeUInt32BE(size);
  const handshake = new PassThrough();
  handshake.end(header);
  await assert.rejects(
    readJsonFrames(handshake, true).next(),
    /exceeds maximum 67108864/,
  );

  const stream = new PassThrough();
  const frames = readJsonFrames(stream, true);
  await writeJsonFrame(stream, { type: "broker_hello", protocol_version: 1 });
  await frames.next();
  const event = Buffer.alloc(size, 32);
  event.write('{"type":"agent_event"}');
  stream.write(header);
  stream.end(event);
  await assert.rejects(frames.next(), /only inspect_request/);
});

const sample = JSON.parse(
  await readFile(
    new URL(
      "../../../specs/broker-plugin-protocol/v1/fixtures/inspect-request.json",
      import.meta.url,
    ),
    "utf-8",
  ),
).context;
const projection = sample.agent;
const metadata = {
  type: "inspect_request_stream",
  parse_json: true,
  context: {
    ...sample,
    body: { encoding: "utf8", content: "" },
    json: null,
    agent: null,
  },
};

function prefix(size) {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(size);
  return bytes;
}

test("request parts tolerate split headers and adjacent frames", async () => {
  const stream = new PassThrough();
  const frames = readJsonFrames(stream, true);
  await writeJsonFrame(stream, { type: "broker_hello" });
  await frames.next();
  await writeJsonFrame(stream, metadata);
  const next = frames.next();
  const body = Buffer.from(' {"input":"hello"}\n');
  stream.write(prefix(body.length).subarray(0, 2));
  await new Promise((resolve) => setImmediate(resolve));
  stream.write(prefix(body.length).subarray(2));
  stream.write(body);
  await writeJsonFrame(stream, projection);
  await writeJsonFrame(stream, { type: "broker_close" });
  stream.end();
  assert.deepEqual((await next).value, {
    type: "inspect_request",
    context: {
      ...sample,
      body: { encoding: "utf8", content: body.toString() },
      json: { input: "hello" },
      agent: projection,
    },
  });
  assert.deepEqual((await frames.next()).value, { type: "broker_close" });
  assert.ok((await frames.next()).done);
});

test("request sections require negotiation, valid text and bounded lengths", async () => {
  const body = Buffer.concat([prefix(2), Buffer.from("{}")]);
  for (const [parts, enabled, error] of [
    [[], false, /unexpected request stream/],
    [[prefix(512_000_001)], true, /exceeds maximum 512000000/],
    [[body, prefix(528_000_001)], true, /exceeds maximum 528000000/],
    [[body], true, /incomplete request stream/],
    [[prefix(1), Buffer.from([255])], true, /invalid UTF-8/],
  ]) {
    const stream = new PassThrough();
    const frames = readJsonFrames(stream, enabled);
    await writeJsonFrame(stream, { type: "broker_hello" });
    await frames.next();
    await writeJsonFrame(stream, metadata);
    stream.end(Buffer.concat(parts));
    await assert.rejects(frames.next(), error);
  }
});

test("invalid metadata or projection never triggers the handler", async () => {
  const attachment = {
    position: 0,
    media_type: "image/png",
    byte_size: 1,
    sha256: "test",
  };
  for (const [header, part] of [
    [
      { ...metadata, context: { ...metadata.context, request_id: undefined } },
      projection,
    ],
    [
      { ...metadata, context: { ...metadata.context, request_id: 23 } },
      projection,
    ],
    ...[
      { path: null },
      { path: undefined },
      { websocket: "false" },
      { sequence: 0 },
      { headers: 4 },
      { headers: [["one"]] },
      { auth_token_writable: "no" },
      { harness: { id: "codex" } },
      { source_process: { pid: 1 } },
      { unexpected: true },
    ].map((patch) => [
      { ...metadata, context: { ...metadata.context, ...patch } },
      projection,
    ]),
    ...[{ position: 2 ** 32 }, { content_base64: null }].map((patch) => [
      metadata,
      { ...projection, attachments: [{ ...attachment, ...patch }] },
    ]),
    ...["item_id", "name", "call_id"].map((key) => [
      metadata,
      {
        ...projection,
        conversation: {
          ...projection.conversation,
          entries: [{ ...projection.conversation.entries[0], [key]: null }],
        },
      },
    ]),
    [metadata, { ...projection, unknown: true }],
    [metadata, { type: "broker_close", code: 100, reason: "done" }],
    [metadata, { type: "agent_event" }],
    [metadata, { ...projection, conversation: {} }],
    [metadata, { ...projection, protocol: null }],
  ]) {
    const stream = new PassThrough();
    const frames = readJsonFrames(stream, true);
    await writeJsonFrame(stream, { type: "broker_hello" });
    await frames.next();
    let calls = 0;
    const connection = new PluginConnection(stream, frames, () => {
      calls++;
      return { action: "allow" };
    });
    await writeJsonFrame(stream, header);
    await writeJsonFrame(stream, { input: "test" });
    await writeJsonFrame(stream, part);
    stream.end();
    await assert.rejects(
      connection.nextEvent(),
      /invalid request (projection|stream metadata)/,
    );
    assert.equal(calls, 0);
  }
});

test("JSON whitespace is restricted to the broker's ASCII set", async () => {
  const stream = new PassThrough();
  const frames = readJsonFrames(stream, true);
  await writeJsonFrame(stream, { type: "broker_hello" });
  await frames.next();
  await writeJsonFrame(stream, metadata);
  const body = Buffer.from("\u00a0{}");
  stream.write(prefix(body.length));
  stream.write(body);
  await writeJsonFrame(stream, projection);
  stream.end();
  await assert.rejects(frames.next(), /decode broker plugin JSON/);
});
