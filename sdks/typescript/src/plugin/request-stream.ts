/** Check the v1 request envelope before handing a reconstructed message to policy. */
import {
  record,
  stringField,
  choiceField,
  nonNegativeIntegerField,
  rejectUnknown,
  decodeConversation,
  decodeAttachment,
} from "../event.js";
import { BrokerPluginError } from "./errors.js";

type Fields = Record<string, unknown>;

function nullableStrings(fields: Fields, names: string[]) {
  for (const key of names) if (fields[key] !== null) stringField(fields, key);
}

function validateSource(value: unknown) {
  const source = record(value, "source_process");
  const ids = ["pid", "pid_version"];
  const names = [
    "name",
    "executable_path",
    "application_id",
    "working_directory",
  ];
  rejectUnknown(source, [...ids, ...names, "entry_point"], "source_process");
  for (const key of ids)
    if (source[key] !== null) nonNegativeIntegerField(source, key);
  nullableStrings(source, names);
  if (source.entry_point === null) return;
  const entry = record(source.entry_point, "entry_point");
  choiceField(entry, "kind", ["script", "module"]);
  if (entry.kind === "script") {
    rejectUnknown(entry, ["kind", "path"], "script");
    if (!stringField(entry, "path")) throw new TypeError("empty script path");
  } else {
    rejectUnknown(entry, ["kind", "runtime", "name"], "module");
    choiceField(entry, "runtime", ["python"]);
    const name = stringField(entry, "name");
    if (
      name.length > 255 ||
      !/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$/.test(name)
    ) {
      throw new TypeError("invalid module name");
    }
  }
}

function validateHarness(value: unknown) {
  const harness = record(value, "harness");
  const names = ["version", "turn_id", "subagent_id", "parent_subagent_id"];
  rejectUnknown(harness, ["id", ...names, "purpose"], "harness");
  stringField(harness, "id");
  nullableStrings(harness, names);
  if (harness.purpose !== null)
    choiceField(harness, "purpose", ["session_title", "compaction", "prewarm"]);
}

export function requestMetadata(frame: Fields) {
  try {
    rejectUnknown(
      frame,
      ["type", "context", "parse_json"],
      "inspect_request_stream",
    );
    const context = record(frame.context, "context");
    const text = [
      "flow_id",
      "request_id",
      "ingress",
      "destination",
      "method",
      "path",
    ];
    const nullable = [
      "destination_host",
      "server_name",
      "authority",
      "proxy_endpoint",
      "auth_token",
    ];
    const flags = ["websocket", "auth_token_writable", "model_writable"];
    rejectUnknown(
      context,
      [
        ...text,
        ...nullable,
        ...flags,
        "source_process",
        "harness",
        "sequence",
        "message_type",
        "parsing_status",
        "headers",
        "body",
        "json",
        "agent",
      ],
      "context",
    );
    for (const key of text) stringField(context, key);
    nullableStrings(context, nullable);
    if (context.harness !== null) validateHarness(context.harness);
    if (context.source_process !== null) validateSource(context.source_process);
    if (context.message_type !== null)
      choiceField(context, "message_type", ["text", "binary"]);
    choiceField(context, "parsing_status", [
      "parsed",
      "unknown_protocol",
      "invalid_payload",
    ]);
    const body = record(context.body, "body");
    rejectUnknown(body, ["encoding", "content"], "body");
    if (
      typeof frame.parse_json !== "boolean" ||
      flags.some((key) => typeof context[key] !== "boolean") ||
      nonNegativeIntegerField(context, "sequence") === 0 ||
      !Array.isArray(context.headers) ||
      !context.headers.every(
        (pair) =>
          Array.isArray(pair) &&
          pair.length === 2 &&
          pair.every((v) => typeof v === "string"),
      ) ||
      body.encoding !== "utf8" ||
      body.content !== "" ||
      context.json !== null ||
      context.agent !== null
    )
      throw new TypeError("invalid metadata");
    return context as Fields & { body: Fields };
  } catch {
    throw new BrokerPluginError("invalid request stream metadata");
  }
}

// A control or event frame must never complete an interrupted request.
export function validateProjection(value: unknown): void {
  try {
    const agent = record(value, "agent");
    rejectUnknown(
      agent,
      [
        "protocol",
        "provider",
        "model",
        "conversation",
        "attachments",
        "tools",
        "previous_response_id",
      ],
      "agent",
    );
    stringField(agent, "protocol");
    stringField(agent, "provider");
    nullableStrings(agent, ["model", "previous_response_id"]);
    if (!Array.isArray(agent.attachments) || !("tools" in agent))
      throw new TypeError("incomplete projection");
    decodeConversation(agent.conversation);
    agent.attachments.forEach(decodeAttachment);
  } catch {
    throw new BrokerPluginError("invalid request projection");
  }
}
