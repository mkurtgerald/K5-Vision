"""Run the unchanged full desktop/clock gate through private file custody.

This is temporary qualification orchestration, not product code. The supported
legacy verifier accepts exact installer/source identities without GitHub
artifact IDs. It rechecks the full native GUI, analytics and real-clock journey.
No dedicated-clock receipt or overall beta qualification is claimed here.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

SOURCE_PINS = {
    "tests/integration/test_windows_desktop_app.py": "d4d516fa50900c132bdd9c47726456c5c5ebf5848779aa513605eae203dad4d9",
    "tests/integration/windows_vm_clock.py": "a43fb41cc3ad80ea84040c22691d20703906f884d6b586b6ccd3c86110ea10a5",
    "scripts/verify_windows_vm_clock_receipt.py": "38d658b372c7eba6b5f1eea9acad223ce5a4a542acd62d22bf6bfafcd5bcf241",
}
INPUT_NAMES = (
    "K5_MEDIAMTX_DONOR_EXE",
    "K5_CADDY_DONOR_EXE",
    "K5_DONOR_FFMPEG",
    "K5_DONOR_FFPROBE",
    "K5_OPERATOR_PERSON_FIXTURE",
)


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_host(environment):
    require(
        os.name == "nt"
        and sys.platform == "win32"
        and sys.maxsize > 2**32
        and sys.version_info[:3] == (3, 12, 10),
        "Clock qualification requires native pinned Windows x64 Python",
    )
    require(
        all(
            environment.get(key) == value
            for key, value in {
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_OS": "Windows",
            }.items()
        ),
        "Clock qualification requires the disposable Windows runner",
    )


def plan(
    *, python, product, work, environment, setup, expected_head, setup_sha256, lane
):
    """Validate owned inputs and form the original commands without executing."""
    require(lane in {"legacy-clock-1", "legacy-clock-2"}, "Clock lane differs")
    require(
        re.fullmatch(r"[0-9a-f]{40}", expected_head) is not None,
        "Source identity differs",
    )
    require(
        re.fullmatch(r"[0-9a-f]{64}", setup_sha256) is not None,
        "Setup identity differs",
    )
    python, product, work, setup = map(Path, (python, product, work, setup))
    require(
        python.is_file() and not python.is_symlink(), "Development interpreter absent"
    )
    require(setup.is_file() and not setup.is_symlink(), "Admitted Setup absent")
    require(digest(setup) == setup_sha256, "Admitted Setup changed")
    with setup.open("rb") as stream:
        require(stream.read(2) == b"MZ", "Setup is not a native executable")
    for name, expected in SOURCE_PINS.items():
        path = product / name
        require(
            path.is_file() and not path.is_symlink() and digest(path) == expected,
            "Clock qualification source changed",
        )
    for name in INPUT_NAMES:
        require(bool(environment.get(name)), "Clock prerequisite absent: " + name)
        path = Path(environment[name])
        require(
            path.is_file() and not path.is_symlink(),
            "Clock prerequisite changed: " + name,
        )
    xml, receipt = work / (lane + ".xml"), work / (lane + ".json")
    require(
        not xml.exists() and not receipt.exists(), "Clock proof output already exists"
    )
    env = dict(environment)
    # Clear irrelevant transport variables rather than manufacture artifact IDs.
    for key in tuple(env):
        if (
            key.startswith("K5_VM_CLOCK_PRIMARY_")
            or key == "K5_VM_CLOCK_SETUP_ARTIFACT_ID"
        ):
            env.pop(key)
    env.update(
        K5_VM_CLOCK_ACCEPTANCE="1",
        K5_OPERATOR_BROWSER_ACCEPTANCE="1",
        K5_OPERATOR_BROWSER_CHANNEL="msedge",
        K5_BETA_HEAD_SHA=expected_head,
        K5_DESKTOP_HEAD_SHA=expected_head,
        K5_DESKTOP_SETUP=str(setup.resolve()),
        K5_DESKTOP_SETUP_SHA256=setup_sha256,
    )
    commands = [
        {
            "label": lane + "_actual_full_gui_clock",
            "argv": [
                str(python),
                "-m",
                "pytest",
                "tests/integration/test_windows_desktop_app.py",
                "-o",
                "addopts=",
                "--no-cov",
                "-s",
                "--tb=short",
                "-o",
                "faulthandler_timeout=400",
                "--junitxml=" + str(xml),
            ],
            # This process bound includes pytest import and cleanup. The actual
            # unchanged test and verifier independently require total <360s.
            "timeout": 720,
        },
        {
            "label": lane + "_strict_legacy_clock_receipt",
            "argv": [
                str(python),
                str(product / "scripts/verify_windows_vm_clock_receipt.py"),
                str(xml),
                str(receipt),
                "--scope",
                "legacy",
                "--expected-head",
                expected_head,
                "--installer-sha256",
                setup_sha256,
            ],
            "timeout": 30,
        },
    ]
    return {"commands": commands, "environment": env, "xml": xml, "receipt": receipt}


def run(
    *,
    checked,
    steps,
    python,
    product,
    work,
    environment,
    setup,
    expected_head,
    setup_sha256,
    lane,
):
    """Execute only on the opted-in disposable Windows VM, preserving guards."""
    require_host(environment)
    selected = plan(
        python=python,
        product=product,
        work=work,
        environment=environment,
        setup=setup,
        expected_head=expected_head,
        setup_sha256=setup_sha256,
        lane=lane,
    )
    for command in selected["commands"]:
        checked(
            command["argv"],
            Path(product),
            command["label"],
            steps,
            timeout=command["timeout"],
            env=selected["environment"],
        )
    require(
        digest(Path(setup)) == setup_sha256, "Setup changed during clock qualification"
    )
    wrapper = json.loads(selected["receipt"].read_text(encoding="utf-8"))
    require(
        wrapper.get("schema_version") == "1"
        and wrapper.get("lane") == "desktop-vm-clock"
        and wrapper.get("head_sha") == expected_head
        and wrapper.get("installer_sha256") == setup_sha256,
        "Clock verifier output identity differs",
    )
    return {
        "lane": lane,
        "scope": "original full-desktop legacy clock journey",
        "source_head": expected_head,
        "setup_sha256": setup_sha256,
        "passed": True,
        "dedicated_clock_scope": False,
        "full_beta_qualified": False,
        "junit_path": str(selected["xml"]),
        "verified_receipt_path": str(selected["receipt"]),
    }
