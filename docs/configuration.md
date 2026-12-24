# Endpoint configuration

The open endpoint runtime uses three configuration files with deliberately
different owners.

| File | Format | Owner | Contents |
| --- | --- | --- | --- |
| `broker-config.toml` | TOML | Open runtime | Static diagnostics, CA store, and proxy ingress. |
| `runtime-policy.toml` | TOML | Open runtime | Dynamic TLS-decryption and Agent Hook policy. |
| `product-config.json` | JSON | Product distributor | Delivery destination, authentication mode, optional control-plane URL, and optional product integration. |

The open CLI defaults for the first two files live in
`crates/abyss-broker-config/defaults/`. They contain no deployment endpoints. The CLI can
seed these public defaults when the files are missing and preserves existing
files during subsequent starts.

`abyss config context off` retains token usage and the identifying metadata
needed to associate it with a device, Harness, model, and session. It disables
conversation text, tool calls and results, and image attachments in both the
global content policy and existing per-Harness overrides.
`abyss config context on` enables all of these content categories again. Both commands retain token
usage and preserve Harness enablement and matching rules. The broker persists
the policy and applies it to subsequent event processing; previously captured
events, including pending delivery retries, are not rewritten or deleted.

For a personal `abyss deploy-local` destination, begin a user message with
`%abyss%` to retain only token accounting from that exchange on in this
session. [Session privacy](../crates/abyss-delivery-plugin/README.md#personal-session-privacy)
explains the required product opt-in and limits. This setting applies only
to optional backend delivery. It leaves inspection and audit subscriptions
unchanged.

Linux reuses the matching installed CA and a healthy, authenticated CLI-owned
broker without sudo. First-time CA installation, service startup, an explicit
service-user selection, or a requested port change can still require sudo.

[Kimi Code CLI](observe-kimi-code.md) uses the built-in `kimi-code` harness.
The same Moonshot API hosts can serve [DeepSeek Harness](kimi.md). Each
client has its own capture switch and content overrides.

[Kiro CLI](observe-kiro-cli.md) uses the built-in `kiro-cli` harness.
Its setup guide covers the model hosts, certificate bundle and how to
enable observation with an existing policy.

The CLI's packaged policy enables DeepSeek Harness and intercepts
`api.deepseek.com`, `open.bigmodel.cn`, `api.z.ai`, `api.moonshot.cn`, and
`api.moonshot.ai`, and the Qwen API hosts listed below. DSH Web (`dsh web`),
headless launchers (including `dsh-headless`), and
[dsh-tui](https://github.com/ccch1mneyyy/dsh-TUI) using the DSH backend share
the same request identity and use the existing protocol parsers. Run an
installed client through the proxy with:

```bash
abyss run -- dsh web
abyss run -- dsh-headless <arguments>
abyss run -- dsh-tui
abyss config harness disable deepseek-harness
abyss config harness enable deepseek-harness
```

For Node-based clients such as DSH, configure `NODE_EXTRA_CA_CERTS` yourself before
launching the client. Point it at the `abyss-root-ca.pem` in your configured CA directory,
or a PEM bundle containing that certificate and any other extra CAs you need:

```bash
export NODE_EXTRA_CA_CERTS='/absolute/path/to/abyss-root-ca.pem'
abyss run -- dsh web
```

You can place the export in your shell profile for future sessions. `abyss run`
inherits this variable unchanged, and `abyss proxy env` prints only proxy
variables. API credentials and model selection remain the client's configuration.

Claude Code also supports persistent certificate setup through
`abyss config harness enable claude-code`. This command backs up
`~/.claude/settings.json`, merges the Abyss root certificate with any existing
CA bundle referenced by its `env.NODE_EXTRA_CA_CERTS`, and writes
`~/.claude/abyss-ca-bundle.pem`. It updates that settings entry to point to the
managed bundle while preserving other settings. Disabling capture leaves this
certificate configuration in place. This setup is scoped to Claude Code;
it does not change the shell environment.

For the Web UI, start the local Abyss environment with `abyss deploy-local start`
if no deployment is configured, then run `abyss run -- dsh web` from the intended
workspace directory. DSH opens its browser interface or prints a full login URL
to open manually. Keep the terminal running while using the Web UI, and open
`abyss dashboard` from another terminal to review captured activity.

The proxy and CA environment belongs to the DSH server process that sends model
requests; the browser connects directly to the local Web UI and needs no proxy
configuration. Restart an already-running Web server through `abyss run` to
apply that environment. DSH flags are forwarded unchanged, for example:

```bash
abyss run -- dsh web --no-open --host 127.0.0.1 --port 3080
```

Existing runtime-policy files are preserved on upgrade. DSH identification is
built in and enabled by default, including with policies that have no DSH entry.
To observe DeepSeek API traffic with an older policy, add the following TLS rule
(or update its existing entry):

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-deepseek-api"
enabled = true
action = "intercept"
destination_hosts = ["api.deepseek.com"]
```

For GLM, add a separate rule for its official API hosts:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-glm-api"
enabled = true
action = "intercept"
destination_hosts = ["open.bigmodel.cn", "api.z.ai"]
```

Both standard and Coding Plan Chat Completions paths use the shared parser.
Custom gateways require their own TLS rule. See [GLM with DSH](glm.md) for
model configuration and session attribution details.

For Kimi, add the official Moonshot API hosts:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-kimi-api"
enabled = true
action = "intercept"
destination_hosts = ["api.moonshot.cn", "api.moonshot.ai"]
```

See [Kimi with DSH](kimi.md) for Responses, Chat Completions, and Messages
configuration. The rule selects only these API hosts, not the entire Moonshot domain.

For Qwen, add the Model Studio API hosts and regional workspace endpoints:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-qwen-api"
enabled = true
action = "intercept"
destination_hosts = [
    "dashscope.aliyuncs.com",
    "dashscope-intl.aliyuncs.com",
    "dashscope-us.aliyuncs.com",
    "coding.dashscope.aliyuncs.com",
    "coding-intl.dashscope.aliyuncs.com",
    "cn-hongkong.dashscope.aliyuncs.com",
    "*.cn-beijing.maas.aliyuncs.com",
    "*.ap-southeast-1.maas.aliyuncs.com",
    "*.us-east-1.maas.aliyuncs.com",
    "*.eu-central-1.maas.aliyuncs.com",
    "*.ap-northeast-1.maas.aliyuncs.com",
    "*.cn-hongkong.maas.aliyuncs.com",
    "api.qwen.ai",
    "maas.qianwenaiapi.com",
    "token-plan.maas.qianwenaiapi.com",
    "maas.qwencloudapi.com",
    "token-plan.maas.qwencloudapi.com",
]
```

These rules target Model Studio API endpoints, not the entire `aliyuncs.com`
domain. See [Qwen with DSH](qwen.md) for the three compatible APIs, client
configuration, and session attribution.

For MiniMax, add its current domestic and international API hosts and the
legacy domestic API hostname:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-minimax-api"
enabled = true
action = "intercept"
destination_hosts = ["api.minimax.cn", "api.minimax.io", "api.minimaxi.com"]
```

New CLI policies include this rule. Existing policies need the explicit update;
custom gateways need their own host rule. See [MiniMax with DSH](minimax.md)
for Messages, Chat Completions, and Responses configuration and live validation.

Cline CLI shares `api.cline.bot` between model traffic and authentication.
The default TLS policy leaves this host in passthrough because HTTP paths
are unavailable when choosing a TLS action. If testing an older preview,
remove any `decrypt-cline-api` intercept rule from the local policy.
For authorized observation, point an isolated `cline` profile at a dedicated
model gateway via `CLINE_API_BASE_URL` and select only that gateway for
capture. See [Cline CLI session attribution](cline-cli.md).

The built-in DSH detector recognizes the literal, case-sensitive
`deepseek-harness/` prefix in the model request's User-Agent without source
process metadata. Its optional policy entry controls enablement and content
capture, following the same format as other built-in Harnesses:

```toml
[hooks.harness_usage.config.harnesses."deepseek-harness"]
enabled = true
```

WorkBuddy is built in as `workbuddy` and enabled by default. Its detector uses
exact WorkBuddy executable/helper names (including case-insensitive Windows
`WorkBuddy.exe` and `WorkBuddyAI.exe` basenames) or the macOS
`com.tencent.workbuddy.mac` application ID and its known
helper IDs. Generic Electron, Node, standalone CodeBuddy, gateway hostnames, and
conversation headers alone do not identify WorkBuddy. Explicit-proxy traffic
without source process metadata therefore cannot be attributed to WorkBuddy.

```toml
[hooks.harness_usage.config.harnesses.workbuddy]
enabled = true
```

WorkBuddy does not accept custom matchers, like other built-in identities.
`X-Conversation-ID` continues through the shared protocol session resolver;
`X-Conversation-Request-ID` declares the user turn and is not used as a session
identifier.

Custom Harnesses can declare `process_names` and `application_ids` matchers in
`runtime-policy.toml`; these use exact matches against platform-supplied source
metadata.
Populated fields in one matcher must all match; values within a field and
separate matchers are alternatives. Exactly one enabled Harness must match.
Hermes is also built in; see [client setup and session handling](hermes.md).
Its explicit identity takes precedence over Codex/Claude Code compatibility
fingerprints, including when capture for that client is disabled. Other ambiguous
matches are skipped. Request headers provide attribution, not authenticated process identity.

[Droid CLI](observe-droid.md) uses `droid`. Its leading `factory-cli/`
User-Agent product identifies BYOK model calls on every provider protocol.

[Freebuff CLI](observe-freebuff.md) uses `freebuff` for model calls
through a user-supplied provider. Calls without an explicit session
use the standard OpenAI HTTP `flow-` fallback.

[Goose](observe-goose.md) uses `goose`. Its `Agent-Session-Id` header
identifies it only with Goose's `YYYYMMDD_N` session shape. Other built-in
header and process identities, Kiro CLI on its supported routes, and matching
custom harnesses take precedence even when disabled. A Goose header takes
precedence over the Continue CLI system prompt.

For session grouping, explicit product session IDs take precedence over
the Goose header. Only requests identified as `goose` use it as a fallback.

[Grok Build CLI](observe-grok-build.md) uses `grok-build`. Its client
identifier takes precedence over the Cursor compatibility User-Agent
even when observation is disabled.

[Kilo Code CLI](observe-kilocode-cli.md) uses `kilocode-cli`. Its identity takes
precedence over the OpenCode User-Agent that some of its providers send, even
when observation is disabled. Existing custom matchers for `kilocode-cli` take
precedence over built-in detection.

Cursor Local is built in as `cursor`; see [supported clients and native session
headers](cursor.md). The ordinary Cursor cloud CLI uses a separate, unsupported
RPC protocol.

Cline CLI is built in as `cline-cli` and enabled by default. Its explicit
`X-CLIENT-TYPE: cline-cli` declaration identifies the terminal client. Existing custom `cline-cli` matchers keep
precedence over built-in detection. See
[Cline CLI session attribution](cline-cli.md) for provider support and limits.

OpenCode is built in as `opencode` and enabled by default. Its native User-Agent
identifies the client independently of the provider; native headers preserve
sessions across tool calls and resumed processes. See [OpenCode setup and
session handling](opencode.md), including the limits of user-turn attribution.

[Crush](observe-crush.md) is enabled by default as `crush`. Its model
User-Agent identifies the client, and `x-session-id` groups its requests.
Existing custom matchers for `crush` take precedence over built-in detection.

[GitHub Copilot CLI](observe-github-copilot-cli.md) is enabled by default as
`copilot-cli`. Its `copilot-agent-runtime/` User-Agent identifies the client on
the Copilot API and on BYOK providers, and `X-Client-Session-Id` groups its
requests. Existing custom matchers for `copilot-cli` take precedence over
built-in detection.

[Continue CLI](observe-continue-cli.md) (`cn`) is enabled by default as
`continue-cli`. The opening sentence of its system prompt identifies the client.
Session IDs follow the selected provider protocol's standard rules, including
its fallback when the CLI sends no session ID. Header-based
identities take precedence, and existing custom matchers for `continue-cli`
replace built-in detection.

[MiMo Code](observe-mimo-code.md) (`mimo`) is enabled by default as `mimo-code`.
Its User-Agent identifies the client and `x-session-affinity` groups its requests.
Existing custom matchers for `mimo-code` replace built-in detection. A source
matcher that selects a different custom name also retains its priority.

[Muse Code](observe-muse-code.md) (`muse`) is enabled by default as `muse-code`.
Its User-Agent identifies the client, and its root session header keeps subagents
and background reminder agents in the conversation that started them. Existing
custom matchers for `muse-code` replace built-in detection. A source matcher that
selects a different custom name also retains its priority. The default TLS policy leaves
`api.meta.ai` and `auth.meta.com` on passthrough. See the linked design for the
optional host-wide API rule and its exposure to request inspection plugins.

[Pi](observe-pi.md) (`pi`) is enabled by default as `pi`. Its User-Agent or,
where it presents a provider's own client, the opening of its system prompt
identifies it. It takes precedence over `claude-code`, whose User-Agent it sends
with a Claude sign-in. Existing custom matchers for `pi` replace built-in
detection, and a source matcher that selects a different custom name retains its
priority.

[Qwen Code](observe-qwen-code.md) (`qwen`) is enabled by default as `qwen-code`.
It presents Claude Code's product to Anthropic-compatible gateways, and those
requests are now recorded as `qwen-code` under its own policy: settings for
`claude-code` no longer cover them, and disabling `qwen-code` does not turn them
into `claude-code` events. Existing custom matchers for `qwen-code` replace
built-in detection.

[ZCode CLI](observe-zcode-cli.md) (`zcode`) is enabled by default as `zcode-cli`.
Its User-Agent and `X-Title: Z Code@cli` identify the terminal client, and
`x-session-id` groups its requests. The CLI ignores the standard proxy variables;
set `ZCODE_HTTP_PROXY` and `ZCODE_AGENT_CA_CERT` instead, as described there.
Existing custom matchers for `zcode-cli` replace built-in detection.

TLS traffic must also be selected for interception by the MITM policy.
HTTP compression negotiation and forwarded bytes are preserved. The background
MITM hook worker decodes request/response `Content-Encoding` before Agent parsing
(gzip, deflate, Brotli, zstd, identity, and stacked codings), independent of
hostname and route. Encoded captures remain available separately; unsupported or
invalid encodings cannot be mistaken for plaintext. Capture and decoding limits
affect observation only; see [abyss-mitm](../crates/abyss-mitm/README.md).

Harness matching does not select or customize a protocol parser. Recognized
traffic is parsed using its existing wire protocol, such as OpenAI Responses
or Chat Completions. Configuring a new Harness does not add support for extra
provider fields or supply session/turn identifiers absent from its requests.

`product-config.json` has no embedded default in this repository. A deployment
or package must supply it. The CLI validates `schema_version = 1`, requires
`product.kind = "cli"`, rejects platform-adapter configuration, and passes the
same file to `abyss-delivery-plugin`. When
`delivery_worker.authentication.mode` is `none`, `authorization_header_file`,
or `cookie_header_file`, `product.control_plane` may be omitted and proxy
commands do not require terminal login. Static credential files are resolved
relative to `product-config.json`. The `managed_bearer` mode requires
`product.control_plane` and preserves the terminal login flow. An optional
`product.dashboard.url` is shown by `abyss status` and `abyss proxy start`, and
opened in the default browser by `abyss dashboard`.
Configure `delivery_worker.delivery.batch` to collect short bursts before uploading. See the [batch settings and example](../crates/abyss-delivery-plugin/README.md#batch-uploads).

Product URLs, SSO settings, update settings, and managed credentials belong in
the distributing repository.

`abyss deploy-local start` creates a narrowly scoped local `product-config.json`
for the SQLite+FTS backend and refuses to replace a file owned by another
deployment. Product deployment packages should include all three configuration
files and preserve existing files byte-for-byte. Hosted or signed product
installers, artifact origins, and release lifecycles remain outside this open
runtime repository.

The broker REST API binds a dynamic loopback endpoint and publishes its address,
PID, and token path in `runtime/startup-info.json`. Temporary files such as
control tokens, startup records, delivery control records, spool files, locks,
and logs are runtime state and must not be added to a configuration schema.

Closed Host packages may apply a different ownership lifecycle, but those
profiles, installers, platform adapter settings, and product update rules are
owned by the product distribution and service repositories rather than this
project.

### TLS rules for processes sharing one executable

`mitm.tls_decryption.rules[].process_entry_points` contains tagged execution
entries. Script entries use `{ kind = "script", path = "/opt/agent/daemon.js" }`;
module entries use `{ kind = "module", runtime = "python", name = "agent.main" }`.
Both use the same `source_process.entry_point` metadata and rule matcher. Entries
in the array use OR, while populated selector dimensions use AND. A single rule
can select both script and module entries.

REST GET/PUT, TOML persistence, diagnostics, plugin request metadata and all SDKs
use this object shape. A configured selector does not discover a source process
or read its arguments. Linux explicit proxy
ingress supplies no entry metadata, so populated entry selectors do not match it.

For example, place a background-service bypass before broader gateway intercept
rules, while the sibling CLI continues to use those intercept rules:

```toml
[[mitm.tls_decryption.rules]]
id = "passthrough-agent-background-service"
enabled = true
action = "passthrough"
application_ids = ["com.example.agent"]
process_entry_points = [{ kind = "script", path = "/Applications/Example.app/Contents/Resources/app.asar/main/daemon.js" }]
destination_hosts = []
```

An empty `destination_hosts` array applies to every TLS destination of that
matched process, including connections without SNI. This is process-level
selection; it does not select individual HTTP paths within that process.

The macOS framed ingress and Windows WFP ingress resolve Node/Electron script
entries from native process arguments and retain the full absolute script path,
including any `.app` directory. Windows packaged `WorkBuddy.exe` and
`WorkBuddyAI.exe` runtimes use the same direct-script parser. If the application
moves, update the configured path accordingly.
Script paths must be absolute according to the broker's operating system.
Validation and matching use Rust's `std::path`: Unix uses rooted paths, while
Windows also requires a drive or UNC prefix. Paths are compared by their components,
so repeated separators and `.` are normalized. No filesystem access, symlink
resolution, or `..` reduction is performed. Names remain case-sensitive, with no
regex, glob, or suffix expansion; characters such as `*` and `?` are literal.

Extraction is conservative: only absolute script arguments in recognized
Node/Electron launch forms are supported. Eval/print modes, renderer options,
unknown runtime options, relative scripts, permissions failures, and exited
processes leave entry metadata absent. Entry scripts need not have an extension:
WorkBuddy's `cli\bin\codebuddy` is a supported direct entry.
Recognized pre-script options are `--`, `--optimize-for-size`, `--no-warnings`,
`--enable-source-maps`, and numeric `--max-semi-space-size=` / `--max-old-space-size=`.
Arguments following the script and environment variables are not retained in
flow metadata. Entry points appear as `source_process.entry_point` in support
diagnostics. This metadata describes a process role, not an executable-integrity
or authorization guarantee; combine it with application identity.

Entry-point lookup uses only the source PID and reads native process arguments
for each connection. Results are not cached, so a later connection cannot reuse
an old entry point after PID reuse. PID-only lookup does not verify process
incarnation between flow creation and lookup. Explicit proxy ingress currently
provides no entry-point metadata and therefore cannot match a populated
entry-point selector. Existing source/host rules still apply.

Windows queries the WFP-supplied PID with `PROCESS_QUERY_LIMITED_INFORMATION`,
reading the executable and command line through one process handle. Command-line
tokenization preserves Windows quoting and empty arguments. The native query is
bounded, and unsupported queries, denied access, invalid Unicode, or exited
processes leave entry metadata absent without failing the connection. Native API
calls run in the ingress's blocking task. No driver ABI change is required.
Windows process-name selectors ignore ASCII case; entry paths retain the shared
case-sensitive component comparison. Use the exact entry shown in diagnostics.

For a Windows installation under `C:\Apps\WorkBuddy`, put the daemon exception
before the CLI rule and any broader intercept rules:

```toml
[[mitm.tls_decryption.rules]]
id = "workbuddy-daemon"
action = "passthrough"
process_names = ["WorkBuddyAI.exe"]
process_entry_points = [{ kind = "script", path = 'C:\Apps\WorkBuddy\resources\app.asar\main\daemon-app-server-entry.js' }]

[[mitm.tls_decryption.rules]]
id = "workbuddy-cli"
action = "intercept"
process_names = ["WorkBuddyAI.exe"]
process_entry_points = [{ kind = "script", path = 'C:\Apps\WorkBuddy\resources\app.asar.unpacked\cli\bin\codebuddy' }]
```

The Host adapter must first redirect the candidate executable's connections to
the broker. TLS rules only apply after WFP ingress receives a connection.

To verify a running Windows WFP broker, use PowerShell 7 and
`scripts/tests/windows_process_entry_points.ps1` with `-BrokerStartupInfo`,
`-WorkBuddyExePath`, `-RootCertificatePath`, and `-OutputPath`. The executable
must already be redirected to that broker. The test runs controlled scripts
with the real WorkBuddy runtime, including a path containing spaces and Unicode
and an extensionless CLI entry. It checks actual TLS certificates and WFP flow
diagnostics for daemon passthrough, CLI interception, and an unmatched sibling.
It restores the original TLS policy even on failure. It does not send a model
prompt or start another WorkBuddy application session.

Internally, `ProcessContextResolver` delegates entry lookup to one shared
pipeline. A `Box<dyn ProcessArgumentsProvider>` reads the executable and argv;
a registry of `Box<dyn RuntimeEntryPointResolver>` implementations recognizes
the runtime, parses its command and resolves the execution path. Native API
access stays in `sys/`; runtime-specific parsing stays in
`process_context/runtime/`. Absolute path normalization is separate from command
syntax. Adding a runtime does not require changing the pipeline or
platform reader. The macOS reader uses `KERN_PROCARGS2`; Windows uses
`QueryFullProcessImageNameW`, a dynamically resolved `NtQueryInformationProcess`
command-line query, and `CommandLineToArgvW`. Linux selects an unavailable reader,
without discovering connection owners.

## Redirect an upstream domain

Use `action = "redirect"` in an ordered MITM rule to intercept traffic and forward
it to a configured domain using the original protocol and port. Selection happens
before target DNS and TCP; the original provider does not need to be reachable.

```toml
[[mitm.tls_decryption.rules]]
id = "openai-to-deepseek"
action = "redirect"
destination_hosts = ["api.openai.com"]
target = "api.deepseek.com"
```

Place the rule before other matching rules. `target` is required only for
`redirect`; defaults cannot redirect. Supply a domain without a scheme, port or path.
The original protocol, port, path and query are retained, while
Host and upstream TLS identity follow the target. Any configured upstream proxy
is retained. Auth tokens and model changes remain plugin actions.

Apply through `PUT /v1/mitm/config` or edit the startup policy. See the
[redirect design and sequence](mitm-redirect-design.md), including a Codex/DeepSeek
plugin example and the deferred explicit CONNECT behavior.

## SOCKS5 next hop

`upstream.protocol = "socks5"` selects TCP CONNECT through a
`socks5://host:port` endpoint. The broker resolves the proxy host only; target
domains are resolved by SOCKS5. The existing timeout and absolute credentials
file settings apply, while `ca_file` is HTTPS-only. See the
[broker configuration examples](../crates/abyss-broker/README.md#forward-through-another-explicit-proxy)
and [SOCKS5 design](socks5.md) for authentication and rollout details.


### Python module entries on shared interpreters

`process_entry_points` entries with `kind = "module"` and `runtime = "python"`
select exact, case-sensitive dotted ASCII module names (up to 255 bytes),
independently of the interpreter install path. For example:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-python-agent"
action = "intercept"
process_names = ["python.exe", "pythonw.exe"]
process_entry_points = [{ kind = "module", runtime = "python", name = "example_agent.main" }]
destination_hosts = ["api.example.com"]

[[mitm.tls_decryption.rules]]
id = "passthrough-python"
action = "passthrough"
process_names = ["python.exe", "pythonw.exe"]
```

Place these rules before broad destination rules. Script and module selectors
share the same validation path. Invalid paths or module names are rejected during
policy validation (REST HTTP 400); malformed entry shapes are rejected during
deserialization (HTTP 422).

Windows WFP and macOS ingress use the same native argv provider and runtime
resolver pipeline as Node/Electron. Recognized Python interpreter names include
`python`, `pythonw`, optional numeric versions and `.exe`. `py.exe` launchers and
arbitrary renamed executables are not treated as Python. Only interpreter `-m`
execution mode yields a module in `source_process.entry_point`. Inline code (`-c`), scripts,
stdin, unknown flags, invalid module names, and unreadable/exited processes leave
it absent. Arguments after the module, environment variables and full command
lines are never stored or logged. This is role attribution, not code authenticity
or an import-resolution sandbox.

Python uses the same ordered TLS policy as Node/Electron on both platforms.
The first matching rule selects the action; otherwise the configured default
applies. With the rules above, other modules and connections with unreadable argv
match the Python passthrough rule before reaching broad destination rules. If
source identity is unavailable, source-specific rules do not match and evaluation
continues normally. Explicit proxies supply no module metadata. Rule order is
part of the configuration: a broad intercept or redirect rule placed first takes
precedence, and an intercept default remains an intercept default.
