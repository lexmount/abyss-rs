# Shortening the five headless model workflows

A full PR round starts at the first workflow creation and ends when the last
harness finishes aggregation. The [baseline PR](https://github.com/lexmount/abyss-rs/pull/154)
at `964202b580e33494bb2442dc99380cc872b66bcf` took 1,450 seconds for 55
passing cases. Each case acquired one of three provider slots before installing
tools, compiling the same binaries, starting services and exercising the model.
DeepSeek alone had 22 such jobs. The target is at most 600 seconds for the
same workload including queue time.

## Execution

The five entry workflows keep their triggers, filters and independent results.
Each enabled plan builds the locked broker and delivery plugin once without
provider credentials. Its dependent jobs download only those two executables
from the same workflow run. The explicit binary directory replaces the stack's
local build and both executable lookups. Local runs and randomized E2E still
build from the checkout by default. Independent builds avoid waiting on another
workflow or trusting artifacts from an earlier revision.

The filtered flat plan remains authoritative. Partition it by provider into
batches of at most six IDs, so one hosted runner installs one pinned client
and uses one credential. Reserve one of the [same three repository groups](ci-provider-concurrency.md)
per batch with native job concurrency. Give Hermes its own slot for three-turn
sessions, pair DSH with Claude Code and Crush with Codex. Rotate additional
batches for large overrides. Fixed placement avoids serial admission jobs and
polling. An unrelated run can delay a batch even when a different slot is free.

Within each batch, run the original CLI once per ID in sequence. Share the
executable installation and Docker image cache. Give every case its own
runtime path, processes, CA, broker, delivery spool, database and hidden
challenge. Continue after a case failure and propagate failure to the job.
Upload only the individual result JSON files, grouped by batch. A job rerun
repeats that batch. The existing aggregator compares all reports with the
original plan and fails missing, extra, duplicate, mismatched or unsuccessful
results. No client prompts, provider calls, verification rules, product APIs
or stored data change.

## Verification

Run the [orchestration suite](../scripts/agent_matrix_ci/README.md), Ruff and
actionlint. Check partitioning, namespace compatibility, credential routing,
failure propagation, skip paths and executable selection. Dispatch the five
unfiltered workflows together on the same commit. Match IDs against baseline
artifacts and require every real client and aggregation to pass. Compare the
earliest creation and latest completion across all five. See the
[task runs](https://github.com/lexmount/abyss-rs/actions?query=branch%3Atask%2Fmodel-matrix-under-ten-minutes)
and the PR for the run links, case inventory and measured intervals.
