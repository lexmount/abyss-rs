"""Schedule an already filtered harness plan on the shared provider locks."""

import json
import sys
from collections import defaultdict

from scripts.ci.provider_slot import provider_groups

# Pair short plans with longer ones and isolate three-turn Hermes sessions.
FIRST_SLOT = {
    "deepseek-harness": 0,
    "claude-code": 0,
    "crush": 1,
    "codex": 1,
    "hermes": 2,
}
BATCH_SIZE = 6


def batches(cells: list[dict]) -> list[dict]:
    """Group a single harness by credential and bound rerun cost for overrides."""
    providers = defaultdict(list)
    for cell in cells:
        providers[cell["provider"]].append(cell)

    result = []
    for provider, cases in providers.items():
        groups = provider_groups(provider)
        first = FIRST_SLOT[cases[0]["harness"]]
        for offset in range(0, len(cases), BATCH_SIZE):
            index = offset // BATCH_SIZE
            batch = cases[offset : offset + BATCH_SIZE]
            result.append(
                {
                    "id": f"{provider}-{index + 1}",
                    "group": groups[(first + index) % len(groups)],
                    "secret": cases[0]["secret"],
                    "cases": " ".join(case["id"] for case in batch),
                }
            )
    return result


if __name__ == "__main__":
    print(json.dumps({"include": batches(json.load(sys.stdin)["include"])}))
