# Test a capture policy with synthetic events

Run `abyss test-capture` before applying a content policy. Each argument names
a JSON case. The runner reads its runtime-policy TOML and its synthetic HTTP
exchange relative to the case file. The working directory and the installed
broker's configuration are independent of the case.

```sh
cargo build -p abyss-cli
target/debug/abyss test-capture examples/capture-policy/{usage-only,allow-tools}.json
```

The examples share one JSON request and response. Both expect token counts and
empty user text. The second also checks the captured tool arguments.
To exercise the failure path, copy the example directory, set `tool_calls` to
`false` in `allow-tools.toml`, and rerun both cases from the copy.

## Execution and assertions

The CLI constructs a decoded HTTP POST exchange with the supplied process
name, URL, headers, and JSON bodies. The response has status 200. It passes
the exchange through the same harness gate, parser and normalizer used by the
broker. A case-local sink collects the public Agent events in publication order.
Each case starts with fresh hook state. Timestamps are fixed at the Unix epoch.
The command operates at the decoded exchange boundary. Network routing, TLS,
streaming transports and delivery are outside its scope.

The `expect` array specifies the exact number and order of events. Each entry
maps JSON Pointers into its event to exact JSON values. An empty array expects
no events. Only listed fields are compared. A missing field differs from JSON
null. Each failed comparison identifies the case, event index, field, expected
value and observation. A bad input or failed assertion causes a nonzero exit
after the remaining cases run.

The change is confined to the endpoint CLI and consumes the existing runtime
policy and plugin event contracts. It requires no service updates or migrations.
The CLI integration test exercises the published examples and the tool-switch
failure through the built executable.
