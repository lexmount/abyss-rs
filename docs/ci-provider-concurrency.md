# Three live CI jobs per provider

The five headless matrices, both Codex black-box jobs, randomized Codex E2E
and Claude Code black-box share credentials across PRs and manual runs.
Serial execution leaves runner capacity idle. A per-matrix parallelism limit
alone would allow separate callers to exceed the provider budget.

## Scheduling and ownership

1. Keep the filtered plan as the source of truth for aggregation. Group its
   cells by catalog provider for scheduling. Each provider fans out up to
   three concurrent cell calls per harness to bound the number of requests
   entering the shared queue, even with model overrides. Other providers have
   independent matrices. Each live cell keeps its own VM, timeout, selected
   secret, case ID and artifact.
2. Before each live job, call the same provider-specific admission workflow.
   GitHub serializes selection for that provider with `queue: max`. Only the
   front selector needs a runner. It uses the read-only [active concurrency
   groups API](https://docs.github.com/en/rest/actions/concurrency-groups)
   to choose a free group, waiting if all three are busy. The original
   `abyss-e2e-provider-<provider>` counts as slot one so jobs on older refs
   still participate. Slots two and three append `-2` and `-3`.
3. The live job uses the selected group with [native job concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)
   from setup through cleanup. The API snapshot guides placement. GitHub
   enforces mutual exclusion even if another job claims the group during
   handoff or a failed job is rerun with a previous selection. In that race
   a job can wait on its chosen group. Completion and cancellation release
   locks automatically. No writable credentials or external state are needed.

Selection costs one short job per case and up to one polling runner per
saturated provider. The poll interval limits API traffic. GitHub's queue
limit of 100 pending jobs per group and job time limits still apply.
Independent manual dispatches use distinct workflow keys. A newer commit on
the same PR still supersedes its previous run. Provider errors and missing
results remain failures. Product code, stored data and local runs are unchanged.

## Validation

Run the [orchestration tests](../scripts/agent_matrix_ci/README.md) and
actionlint. Dispatch multiple harnesses against the same revision with at
least four ready cases for one provider and concurrent work for another.
Compare the complete plan against executed case names and aggregation.
Sweep live job start and end timestamps across runs, including legacy E2E
jobs, counting ends before starts at equal times. Check a peak of three,
reuse after completion, and overlap with a different provider. See the
[task runs](https://github.com/lexmount/abyss-rs/actions?query=branch%3Aci%2Fci-provider-concurrency)
and PR for evidence.
