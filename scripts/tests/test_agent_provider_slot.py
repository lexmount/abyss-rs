"""Provider admission, execution locks and the real matrix planning step."""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from scripts.agent_matrix_ci.catalog import HARNESS_PROTOCOLS, MatrixCatalog
from scripts.ci import matrix_batches, provider_slot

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
    def plan(self, harness, **filters):
        workflow = (WORKFLOWS / "agent-model-matrix.yml").read_text()
        script = textwrap.dedent(
            workflow.split("id: plan\n")[1]
            .split("run: |\n")[1]
            .split("\n      - name:")[0]
        )
        with tempfile.TemporaryDirectory() as root:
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
                GITHUB_ACTOR="test",
                GITHUB_SHA="test",
            )
            env.update(filters)
            subprocess.run(["bash", "-c", script], cwd=ROOT, env=env, check=True)
            return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def test_workflow_partitions_every_enabled_case_exactly_once(self):
        workload = Counter()
        for harness in HARNESS_PROTOCOLS:
            with self.subTest(harness=harness):
                records = self.plan(harness)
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
                by_id = {cell["id"]: cell for cell in planned}
                scheduled = []
                batches = json.loads(records["batches"])["include"]
                self.assertEqual(len({batch["id"] for batch in batches}), len(batches))
                for batch in batches:
                    for case_id in batch["cases"].split():
                        cell = by_id[case_id]
                        self.assertIn(
                            batch["group"],
                            provider_slot.provider_groups(cell["provider"]),
                        )
                        self.assertEqual(cell["secret"], batch["secret"])
                        workload[batch["group"]] += 1
                        scheduled.append(cell)
                self.assertCountEqual(scheduled, planned)
        self.assertEqual(sum(workload.values()), 55)
        self.assertEqual(sorted(workload.values())[-3:], [6, 8, 8])

    def test_batches_share_native_provider_locks(self):
        caller = (WORKFLOWS / "agent-model-matrix.yml").read_text()
        self.assertIn("group: ${{ matrix.group }}", caller)
        workflow = (WORKFLOWS / "agent-model-batch.yml").read_text()
        self.assertIn("group: ${{ inputs.group }}", workflow)
        self.assertIn("queue: max", workflow)
        self.assertIn("cancel-in-progress: false", workflow)

    def test_skips_and_dispatch_filters(self):
        for options in (
            {"FORK": "true"},
            {"SKIP": "true"},
            {"PROVIDER": "glm"},
            {"PROVIDER": "anthropic"},
        ):
            records = self.plan("hermes", **options)
            self.assertEqual(records["enabled"], "false")
            self.assertNotIn("batches", records)
        selected = self.plan(
            "hermes", PROVIDER="deepseek", MODEL="deepseek-flash", PROTOCOL="chat"
        )
        (case,) = json.loads(selected["matrix"])["include"]
        (batch,) = json.loads(selected["batches"])["include"]
        self.assertEqual(batch["cases"], case["id"])

    def test_large_model_overrides_rotate_bounded_batches(self):
        overrides = {"deepseek": {"responses": [f"model-{i}" for i in range(19)]}}
        cases = MatrixCatalog(json.dumps(overrides)).cases(
            harness="codex", provider="deepseek"
        )
        batches = matrix_batches.batches([case.as_dict() for case in cases])
        self.assertEqual([len(b["cases"].split()) for b in batches], [6, 6, 6, 1])
        self.assertEqual(
            [b["group"] for b in batches], [BASE + "-2", BASE + "-3", BASE, BASE + "-2"]
        )
        self.assertEqual(
            [c for b in batches for c in b["cases"].split()], [c.id for c in cases]
        )

    def test_batch_runs_every_case_and_preserves_failures(self):
        workflow = (WORKFLOWS / "agent-model-batch.yml").read_text()
        script = textwrap.dedent(
            workflow.split("MATRIX_CASES:")[1]
            .split("run: |\n")[1]
            .split("\n      - name:")[0]
        )
        cases = MatrixCatalog().cases(harness="codex", provider="deepseek")
        with tempfile.TemporaryDirectory() as root:
            env = {
                "PATH": os.environ["PATH"],
                "RUNNER_TEMP": root,
                "MATRIX_CASES": " ".join(c.id for c in cases),
            }
            # The real CLI must emit both failure reports without a credential.
            result = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", script],
                cwd=ROOT,
                env=env,
                check=False,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 1)
            for case in cases:
                path = Path(root) / "cells" / case.id / "artifacts/result.json"
                report = json.loads(path.read_text())
                self.assertEqual(report["case"], case.as_dict())
                self.assertEqual(report["status"], "error")
                self.assertIn(case.secret, report["error"])
