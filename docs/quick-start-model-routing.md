# A routed request in the Quick Start

The example follows the Codex session launched earlier in the English Quick
Start. Home in the [terminal dashboard](tui.md) lists agents observed by the
local broker in the past minute. After importing a provider catalog, the user
can [select a model](optimize-model-route.md#cli-workflow) for that harness.
The example uses a credential alias from the user's catalog. The
[compatibility matrix](../scripts/agent_matrix_ci/catalog.py) includes Codex
using the Responses API with DeepSeek's `deepseek-v4-pro`.

The solid arrows trace one request from Codex through the local broker to
DeepSeek. A dotted branch carries the broker's activity snapshot to the TUI.
Both SVGs use the same geometry and labels. A native HTML picture element
selects the dark palette and supplies a light fallback with alternative text.

Verify the example against the CLI, route catalog and TUI behavior. Render
the Quick Start at desktop and mobile widths in both color schemes and check
that the selected image loads and its links resolve. The pull request links
to the rendered README for visual review.
