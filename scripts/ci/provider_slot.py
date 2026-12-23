"""Select a free Actions group. The consuming job takes the actual lock."""

import json
import os
import subprocess
import sys
import time


def provider_groups(provider: str) -> tuple[str, ...]:
    """Keep the original group as slot one for jobs running older revisions."""
    base = f"abyss-e2e-provider-{provider}"
    return base, f"{base}-2", f"{base}-3"


def available_group(provider: str, active: set[str]) -> str | None:
    return next(
        (group for group in provider_groups(provider) if group not in active), None
    )


def active_groups() -> set[str]:
    """Read every page. An API error must never be interpreted as an empty list."""
    pages = subprocess.check_output(
        [
            "gh",
            "api",
            "--paginate",
            "--slurp",
            "-H",
            "X-GitHub-Api-Version: 2026-03-10",
            f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/concurrency_groups?per_page=100",
        ]
    )
    return {
        group["group_name"].lower()
        for page in json.loads(pages)
        for group in page["concurrency_groups"]
    }


def wait_for_group(provider: str) -> str:
    """Only the head of each provider's admission queue polls GitHub."""
    while True:
        group = available_group(provider, active_groups())
        if group:
            return group
        print(f"All three {provider} slots are busy. Waiting.", file=sys.stderr)
        time.sleep(30)


if __name__ == "__main__":
    print(wait_for_group(sys.argv[1]))
