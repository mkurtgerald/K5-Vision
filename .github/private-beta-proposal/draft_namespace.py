"""Bind native output names to the real Actions run and attempt.

Input names and native receipt contents are unchanged. A prior attempt's output
can never satisfy a current attempt's output download through this adapter.
"""

from __future__ import annotations

import os
import re

LANES = (
    "focused-setup",
    "focused-onvif",
    "focused-cameras",
    "camera",
    "motion",
    "service",
    "time",
    "clock1",
    "clock2",
    "upgrade",
    "boot",
    "integration-admission",
    "rollback",
    "rollback-boot",
)
OUTPUT_NAMES = frozenset(
    {
        "candidate-setup.exe",
        "candidate-metadata.zip",
        "rollback-fault-setup.exe",
        "rollback-fault-package.json",
        "build-receipt.json",
        "primary-proof.zip",
    }
    | {lane + suffix for lane in LANES for suffix in ("-receipt.json", "-proof.zip")}
)


class NamespacedWorkspace:
    def __init__(self, workspace, *, run_id=None, attempt=None):
        run_id = os.environ.get("GITHUB_RUN_ID") if run_id is None else run_id
        attempt = os.environ.get("GITHUB_RUN_ATTEMPT") if attempt is None else attempt
        if not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]*", run_id):
            raise RuntimeError("Real output producer run is required")
        if not isinstance(attempt, str) or not re.fullmatch(r"[1-9][0-9]*", attempt):
            raise RuntimeError("Real output producer attempt is required")
        self.workspace = workspace
        self.prefix = "run-" + run_id + "-attempt-" + attempt + "-"

    def __getattr__(self, name):
        return getattr(self.workspace, name)

    def upload(self, name, path):
        if name not in OUTPUT_NAMES:
            raise RuntimeError("Native output is outside the finite approved inventory")
        return self.workspace.upload(self.prefix + name, path)

    def download(self, name, output, **kwargs):
        actual = self.prefix + name if name in OUTPUT_NAMES else name
        return self.workspace.download(actual, output, **kwargs)
