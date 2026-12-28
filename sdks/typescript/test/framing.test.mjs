import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import test from "node:test";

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
