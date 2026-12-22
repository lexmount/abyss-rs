"""Provider admission, execution locks and the real matrix planning step."""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.agent_matrix_ci.catalog import HARNESS_PROTOCOLS, MatrixCatalog
from scripts.ci import provider_slot

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
BASE = "abyss-e2e-provider-deepseek"


class ProviderSlotTests(unittest.TestCase):
    def test_exhaustion_and_reuse_across_callers(self):
        active = set()
        for expected in (BASE, BASE + "-2", BASE + "-3"):
            group = provider_slot.available_group("deepseek", active)
            self.assertEqual(group, expected)
            active.add(group)
        self.assertIsNone(provider_slot.available_group("deepseek", active))
        self.assertEqual(
            provider_slot.available_group("openai", active), "abyss-e2e-provider-openai"
        )
        for released in active:
            self.assertEqual(
                provider_slot.available_group("deepseek", active - {released}), released
            )

    @patch.dict(os.environ, GITHUB_REPOSITORY="example/repo")
    @patch("scripts.ci.provider_slot.time.sleep")
    @patch("scripts.ci.provider_slot.subprocess.check_output")
    def test_wait_for_a_release_across_paginated_snapshots(self, request, sleep):
        first = {"concurrency_groups": [{"group_name": BASE.upper()}]}
        last = {"concurrency_groups": [{"group_name": BASE + "-3"}]}
        busy = {"concurrency_groups": [{"group_name": BASE + "-2"}]}
        request.side_effect = [
            json.dumps([first, busy, last]),
            json.dumps([first, last]),
        ]
        self.assertEqual(provider_slot.wait_for_group("deepseek"), BASE + "-2")
        sleep.assert_called_once()
        self.assertIn("--paginate", request.call_args.args[0])

    def test_every_consumer_takes_the_selected_lock(self):
        selector = (WORKFLOWS / "e2e-provider-slot.yml").read_text()
        self.assertIn("group: abyss-e2e-admission-${{ inputs.provider }}", selector)
        self.assertIn("queue: max", selector)
        self.assertIn("cancel-in-progress: false", selector)
        for workflow, job, key, provider in (
            ("agent-model-cell", "run", "slot", "${{ inputs.provider }}"),
            ("codex-blackbox", "sdk-inspection", "sdk-inspection-slot", "openai"),
            ("codex-blackbox", "codex-upload", "codex-upload-slot", "openai"),
            ("codex-agent-e2e", "agent-e2e", "agent-e2e-slot", "openai"),
            (
                "claude-code-blackbox",
                "claude-code-upload",
                "claude-code-upload-slot",
                "deepseek",
            ),
        ):
            with self.subTest(job=job):
                source = (WORKFLOWS / f"{workflow}.yml").read_text()
                before, after = source.split(f"\n  {job}:\n")
                call = before.split(f"\n  {key}:\n")[1]
                self.assertIn("uses: ./.github/workflows/e2e-provider-slot.yml", call)
                self.assertIn(f"provider: {provider}\n", call)
                execution = after.split("    steps:")[0]
                self.assertIn(f"needs: {key}\n", execution)
                self.assertIn(f"needs.{key}.outputs.group", execution)
                self.assertIn("queue: max", execution)
                self.assertIn("cancel-in-progress: false", execution)


class ProviderPlanTests(unittest.TestCase):
    def test_workflow_partitions_every_enabled_case_exactly_once(self):
        workflow = (WORKFLOWS / "agent-model-matrix.yml").read_text()
        script = textwrap.dedent(
            workflow.split("id: plan\n")[1].split("run: |\n")[1].split("\n  matrix:")[0]
        )
        for harness in HARNESS_PROTOCOLS:
            with self.subTest(harness=harness), tempfile.TemporaryDirectory() as root:
                output = Path(root) / "output"
                env = dict(
                    os.environ,
                    HARNESS=harness,
                    FORK="false",
                    SKIP="false",
                    MODEL="",
                    PROTOCOL="",
                    PROVIDER="",
                    ABYSS_E2E_MODELS="",
                    ABYSS_E2E_ENDPOINTS="",
                    GITHUB_OUTPUT=str(output),
                    GITHUB_STEP_SUMMARY=str(Path(root) / "summary"),
                )
                subprocess.run(["bash", "-c", script], cwd=ROOT, env=env, check=True)
                records = dict(
                    line.split("=", 1) for line in output.read_text().splitlines()
                )
                planned = json.loads(records["matrix"])["include"]
                self.assertCountEqual(
                    planned,
                    [
                        case.as_dict()
                        for case in MatrixCatalog().cases(harness=harness)
                        if case.secret != "CLAUDE_CODE_API_KEY"
                        and case.provider != "glm"
                    ],
                )
                scheduled = []
                for group in json.loads(records["providers"])["include"]:
                    for cell in json.loads(group["cells"])["include"]:
                        self.assertEqual(cell["provider"], group["provider"])
                        self.assertEqual(cell["secret"], group["secret"])
                        scheduled.append(cell)
                self.assertCountEqual(scheduled, planned)
