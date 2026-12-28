/** Length-prefixed JSON codec for plugin protocol version 1. */

import type { Socket } from "node:net";

import { decodeConversation, decodeAttachment } from "../event.js";
import { BrokerPluginError } from "./errors.js";

const FRAME_HEADER_BYTES = 4;
const MAX_JSON_FRAME_BYTES = 64 * 1024 * 1024;
const MAX_REQUEST_FRAME_BYTES = 256 * 1024 * 1024;
const MAX_STREAM_BODY_BYTES = 512_000_000;
const MAX_STREAM_PROJECTION_BYTES = 528_000_000;

export async function writeJsonFrame(
  socket: Socket,
  value: unknown,
): Promise<void> {
  const payload = Buffer.from(JSON.stringify(value), "utf8");
  if (payload.length > MAX_JSON_FRAME_BYTES) {
    throw new BrokerPluginError(
      `plugin frame payload length ${payload.length} exceeds maximum ${MAX_JSON_FRAME_BYTES}`,
    );
  }
  const header = Buffer.allocUnsafe(FRAME_HEADER_BYTES);
  header.writeUInt32BE(payload.length);
  await new Promise<void>((resolve, reject) => {
    socket.write(Buffer.concat([header, payload]), (error) => {
      if (error === null || error === undefined) {
        resolve();
      } else {
        reject(error);
      }
    });
  });
}

export async function* readJsonFrames(
  socket: Socket,
  largeRequests = false,
): AsyncGenerator<unknown> {
  const parts = readSections(socket);
  let maximum = MAX_JSON_FRAME_BYTES;
  try {
    while (true) {
      const next = await parts.next(maximum);
      if (next.done) return;
      const frame = decodeJson(decodeText(next.value));
      const kind = isObject(frame) ? frame.type : undefined;
      if (
        next.value.length > MAX_JSON_FRAME_BYTES &&
        kind !== "inspect_request"
      ) {
        throw new BrokerPluginError(
          "only inspect_request may exceed the default frame limit",
        );
      }
      if (isObject(frame) && kind === "inspect_request_stream") {
        if (maximum !== MAX_REQUEST_FRAME_BYTES) {
          throw new BrokerPluginError("unexpected request stream");
        }
        yield await readRequestParts(parts, frame);
      } else {
        yield frame;
      }
      // Only extend the limit after the caller accepts the handshake.
      if (largeRequests) maximum = MAX_REQUEST_FRAME_BYTES;
    }
  } finally {
    await parts.return();
  }
}

type Sections = AsyncGenerator<Buffer, void, number>;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function decodeText(section: Buffer): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      section,
    );
  } catch {
    throw new BrokerPluginError("invalid UTF-8 plugin payload");
  }
}

function decodeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new BrokerPluginError("decode broker plugin JSON frame");
  }
}

async function readPart(parts: Sections, maximum: number): Promise<string> {
  const next = await parts.next(maximum);
  if (next.done) throw new BrokerPluginError("incomplete request stream");
  return decodeText(next.value);
}

async function readRequestParts(
  parts: Sections,
  frame: Record<string, unknown>,
) {
  const context = frame.context;
  if (
    !isObject(context) ||
    typeof context.request_id !== "string" ||
    !isObject(context.body) ||
    context.body.encoding !== "utf8" ||
    context.body.content !== "" ||
    context.json !== null ||
    context.agent !== null ||
    typeof frame.parse_json !== "boolean"
  )
    throw new BrokerPluginError("invalid request stream metadata");
  const body = await readPart(parts, MAX_STREAM_BODY_BYTES);
  context.body.content = body;
  if (frame.parse_json) {
    const value = decodeJson(body.trim());
    if (value === null || typeof value !== "object") {
      throw new BrokerPluginError("expected a JSON object or array");
    }
    context.json = value;
  }
  const projection = decodeJson(
    await readPart(parts, MAX_STREAM_PROJECTION_BYTES),
  );
  if (projection !== null) validateProjection(projection);
  context.agent = projection;
  return { type: "inspect_request", context };
}

// A control or event frame must never complete an interrupted request.
function validateProjection(value: unknown): void {
  if (
    !isObject(value) ||
    "type" in value ||
    typeof value.protocol !== "string" ||
    typeof value.provider !== "string" ||
    !(value.model === null || typeof value.model === "string") ||
    !(
      value.previous_response_id === null ||
      typeof value.previous_response_id === "string"
    ) ||
    !("tools" in value) ||
    !Array.isArray(value.attachments)
  )
    throw new BrokerPluginError("invalid request projection");
  try {
    decodeConversation(value.conversation);
    value.attachments.forEach(decodeAttachment);
  } catch {
    throw new BrokerPluginError("invalid request projection");
  }
}

async function* readSections(socket: Socket): Sections {
  let maximum = MAX_JSON_FRAME_BYTES;
  // Fill each frame once. Concatenating the growing prefix for every socket
  // chunk can exhaust the inspection deadline before a large callback runs.
  const header = Buffer.allocUnsafe(FRAME_HEADER_BYTES);
  let target = header;
  let filled = 0;
  for await (const rawChunk of socket) {
    const chunk = Buffer.isBuffer(rawChunk)
      ? rawChunk
      : Buffer.from(rawChunk as Uint8Array);
    let offset = 0;
    while (offset < chunk.length) {
      const copied = chunk.copy(target, filled, offset);
      offset += copied;
      filled += copied;
      if (filled < target.length) continue;
      filled = 0;
      if (target === header) {
        const length = header.readUInt32BE(0);
        if (length > maximum) {
          throw new BrokerPluginError(
            `plugin frame payload length ${length} exceeds maximum ${maximum}`,
          );
        }
        target = Buffer.allocUnsafe(length);
        if (length > 0) continue;
      }
      maximum = yield target;
      target = header;
    }
  }
  if (target !== header || filled !== 0) {
    throw new BrokerPluginError("broker plugin stream ended within a frame");
  }
}
