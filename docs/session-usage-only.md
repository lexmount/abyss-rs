# Personal session usage-only delivery

A user of a personal store can stop sending conversation content for the rest
of one session by starting a user message with the literal `%abyss%`. This
includes the triggering exchange. Earlier uploads and pending retries keep
their original semantics. Other sessions continue normally.

## Authority and scope

The product owner must explicitly allow this choice for a single-user
destination with a fixed credential. The personal `deploy-local` generator
does so on first setup and preserves an existing deployment’s choice. Existing product files default to no delegation. Managed bearer
credentials can change owners and anonymous delivery cannot establish an
owner, so neither mode delegates. Keep delegation off for shared or required
audit destinations. A message cannot enable it or change authorization.

Only the official backend uploader applies the preference. Broker retention,
request and response inspection, model traffic, independent audit subscribers
and operator-managed HTTPS connectors are separate and unchanged. An operator
must make those sinks clear to users. This feature cannot retract content or
recognize a command the broker never observed or already omitted.

## Delivery

Use request-side role information from the existing plugin protocol. Check
the current user input at byte zero, without trimming or searching other
roles. Exclude subagent and side requests as triggers. Identify a message
by contiguous user parts with the same item ID. Compare the first seven
bytes across these parts, including empty and split leading blocks. Protocols without item IDs
cannot distinguish adjacent user messages from blocks of one message, so
the first block in the final user run is the boundary there. This accounts
for runtime context appended by DSH. DSH can send a title request first.
For its dedicated title prompt, read only the structured human messages
in the JSON array and apply the same prefix rule. Otherwise a derived
title can disclose the first prompt before the main exchange arrives.

[Crush](observe-crush.md) also sends a title concurrently. For its dedicated
title call, check the beginning of the wrapped user text. Its main call can
begin with an empty-todo reminder in a separate user block. Skip just that
leading reminder before checking the first input. Both calls carry the same
session hash.

A stable session ID is necessary for
cross-turn behavior. For the Messages parser's host-wide unattributed
placeholder, scope a choice to the provider response ID shared by both sides.
If neither identity exists, only the command itself can be identified.
Once selected, a private marker next to the personal spool identifies
the session by a digest of its harness and session ID. Each owner uses an
isolated state directory as for credentials and retries. No message text
is stored in the marker. Keep it across restarts and history compaction.
A state error must never cause a fallback to full content delivery. Windows
can report a missing marker when a regular file occupies its parent path.
On a miss, ensure the private state directory exists and is usable before
allowing content into a batch or the retry spool.

Apply this choice under the delivery lock before immediate upload or batch
sizing. Skip sides with no usage. Project other sides onto the existing ingest
schema with only accounting dimensions, event identity, timestamp, side,
session, purpose, omission markers and the original six counters. Never
serialize conversations, attachments, transport headers, paths or optional
exchange identifiers into this projection. Keep request input/cache and
response output/reasoning separate. Existing event IDs give replay the same
idempotency as normal ingestion. Replay consumes the already projected
request, with no second policy decision.

No protocol, database, SDK, service or dashboard migration is needed.
Older endpoint releases do not implement this option.

## Verification

Exercise role and prefix boundaries, policy precedence, session isolation,
zero usage, state failures, restarts and failed upload replay. Run the real
delivery executable against a loopback destination for both immediate and
batched inputs. Compare live Codex and DSH traffic with backend records and
check the outgoing JSON before storage. See the [delivery tests](../crates/abyss-delivery-plugin/tests/)
and the validation report linked from the pull request.
