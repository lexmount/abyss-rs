/** Length-prefixed JSON codec for plugin protocol version 1. */

import type { Socket } from "node:net";

import { BrokerPluginError } from "./errors.js";

const FRAME_HEADER_BYTES = 4;
const MAX_JSON_FRAME_BYTES = 64 * 1024 * 1024;
const MAX_REQUEST_FRAME_BYTES = 256 * 1024 * 1024;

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
  const maximum = largeRequests
    ? MAX_REQUEST_FRAME_BYTES
    : MAX_JSON_FRAME_BYTES;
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
      try {
        const frame: unknown = JSON.parse(target.toString("utf8"));
        target = header;
        yield frame;
      } catch (error) {
        throw new BrokerPluginError("decode broker plugin JSON frame", {
          cause: error,
        });
      }
    }
  }
  if (target !== header || filled !== 0) {
    throw new BrokerPluginError("broker plugin stream ended within a frame");
  }
}
