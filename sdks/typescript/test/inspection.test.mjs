import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { BrokerPlugin } from "../dist/plugin/index.js";
import { readJsonFrames, writeJsonFrame } from "../dist/plugin/framing.js";

for (const decision of [
  { action: "allow" },
  { action: "block", reason: "test policy" },
  {
    action: "modify",
    actions: [
      { op: "set_auth_token", value: "allocated" },
      { op: "set_auth_token", value: "subscription", scheme: "bearer" },
      { op: "remove_auth_token" },
      { op: "set_model", value: "new" },
      { op: "remove_model" },
    ],
  },
])
  test(`request handler sends ${decision.action} without context comparison`, async () => {
    const root = await mkdtemp(join(tmpdir(), "abyss-inspector-"));
    const endpoint =
      process.platform === "win32"
        ? `\\\\.\\pipe\\abyss-inspector-${process.pid}`
        : join(root, "plugin.sock");
    const request = JSON.parse(
      await readFile(
        new URL(
          "../../../specs/broker-plugin-protocol/v1/fixtures/inspect-request.json",
          import.meta.url,
        ),
        "utf8",
      ),
    );
    const entry =
      decision.action === "allow"
        ? { kind: "script", path: "/opt/agent.js" }
        : { kind: "module", runtime: "python", name: "agent.main" };
    request.context.source_process = {
      pid: 42,
      pid_version: null,
      name: null,
      executable_path: null,
      application_id: null,
      entry_point: entry,
      working_directory: null,
    };
    let resolveSession, rejectSession;
    const session = new Promise((resolve, reject) => {
      resolveSession = resolve;
      rejectSession = reject;
    });
    const server = createServer((socket) => {
      (async () => {
        const frames = readJsonFrames(socket)[Symbol.asyncIterator]();
        const hello = (await frames.next()).value;
        assert.equal(hello.type, "plugin_hello");
        assert.deepEqual(hello.capabilities, [
          "agent_request",
          "large_request_frames",
          "request_body_stream",
        ]);
        await writeJsonFrame(socket, {
          type: "broker_hello",
          protocol_version: 1,
        });
        await writeJsonFrame(socket, request);
        assert.deepEqual((await frames.next()).value, {
          type: "inspect_response",
          request_id: "request-123",
          decision,
        });
        await writeJsonFrame(socket, {
          type: "broker_close",
          code: 100,
          reason: "test complete",
        });
        socket.end();
      })().then(resolveSession, rejectSession);
    });
    try {
      await new Promise((resolve) => server.listen(endpoint, resolve));
      const close = await new BrokerPlugin({
        consumerId: "sdk-inspector",
        endpoint,
        agentEvents: false,
        onAgentRequest(context) {
          assert.deepEqual(context.source_process.entry_point, entry);
          assert.equal(context.agent.model, "gpt-test");
          context.agent.model = "local-only";
          return decision;
        },
      }).run();
      assert.equal(close.code, 100);
      await session;
    } finally {
      await new Promise((resolve) => server.close(resolve));
      await rm(root, { recursive: true, force: true });
    }
  });

test(
  "response-only callback reads the parsed exchange and sends out-of-order correlated decisions",
  { timeout: 5000 },
  async () => {
    const fixture = JSON.parse(
      await readFile(
        new URL(
          "../../../specs/broker-plugin-protocol/v1/fixtures/inspect-agent-response.json",
          import.meta.url,
        ),
        "utf8",
      ),
    );
    const root = await mkdtemp(join(tmpdir(), "abyss-response-"));
    const endpoint =
      process.platform === "win32"
        ? String.raw`\\.\pipe\abyss-response-${process.pid}`
        : join(root, "plugin.sock");
    const server = createServer();
    let release;
    const gate = new Promise((resolve) => {
      release = resolve;
    });
    const session = new Promise((resolve, reject) => {
      server.once("connection", (socket) => {
        (async () => {
          const frames = readJsonFrames(socket)[Symbol.asyncIterator]();
          assert.deepEqual((await frames.next()).value.capabilities, [
            "agent_response",
          ]);
          await writeJsonFrame(socket, {
            type: "broker_hello",
            protocol_version: 1,
          });
          fixture.context.stream_id = "a";
          await writeJsonFrame(socket, fixture);
          await writeJsonFrame(socket, {
            ...fixture,
            context: {
              ...fixture.context,
              stream_id: "b",
              request_id: "second",
            },
          });
          assert.deepEqual((await frames.next()).value, {
            type: "inspect_response",
            request_id: "second",
            decision: { action: "allow" },
          });
          release();
          assert.deepEqual((await frames.next()).value, {
            type: "inspect_response",
            request_id: fixture.context.request_id,
            decision: { action: "block", reason: "fixture response" },
          });
          await writeJsonFrame(socket, {
            type: "broker_close",
            code: 100,
            reason: "done",
          });
        })()
          .then(resolve, reject)
          .finally(() => socket.end());
      });
    });
    try {
      await new Promise((resolve) => server.listen(endpoint, resolve));
      const plugin = new BrokerPlugin({
        endpoint,
        consumerId: "response-sdk",
        agentEvents: false,
        async onAgentResponse(context) {
          assert.equal(context.related_request_id, "request-123");
          assert.equal(context.events[1].side, "response");
          if (context.stream_id === "b") return { action: "allow" };
          assert.equal(context.stream_id, "a");
          await gate;
          return { action: "block", reason: "fixture response" };
        },
      });
      await Promise.all([plugin.run(), session]);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      await rm(root, { recursive: true, force: true });
    }
  },
);
