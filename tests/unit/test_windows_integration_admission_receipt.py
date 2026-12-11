"""Reject partial or source-mismatched installed admission evidence."""

from __future__ import annotations

import json
import runpy
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

V = runpy.run_path(
    str(Path(__file__).parents[2] / "scripts/verify_windows_integration_admission_receipt.py")
)
PINS = {"expected_head": "a" * 40, "installer_sha256": "b" * 64, "manifest_sha256": "c" * 64}


def receipt():
    return {
        **dict.fromkeys(V["TRUE"], True),
        "schema_version": 1,
        "head_sha": PINS["expected_head"],
        "installer_sha256": PINS["installer_sha256"],
        "platform": "Windows",
        "duration_seconds": 170.5,
        "regression_processes_observed": 30,
        "all_installed_process_regressions": {
            **PINS,
            "head_sha": PINS["expected_head"],
            "source_sha256": V["digest"](V["ROOT"] / "src/k5vision/operator_integrations.py"),
            "tests_sha256": {
                name: V["digest"](V["ROOT"] / "tests/unit" / name)
                for name in (
                    "test_operator_integration_admission_processes.py",
                    "test_operator_pull_revocation_processes.py",
                )
            },
            "installed_imports": True,
            "spawned_installed_interpreter": True,
            "passed": 25,
            "failed": 0,
            "skipped": 0,
            "owned_cleanup": True,
        },
    }


def valid_receipt():
    value = receipt()
    del value["all_installed_process_regressions"]["expected_head"]
    return value


def report(tmp_path, value, *, failure=False, duplicate=False):
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", tests="1", failures="0", errors="0", skipped="0")
    case = ET.SubElement(suite, "testcase", name=V["TEST"])
    if failure:
        ET.SubElement(case, "failure")
    properties = ET.SubElement(suite, "properties")
    for _ in range(2 if duplicate else 1):
        ET.SubElement(properties, "property", name=V["PROPERTY"], value=json.dumps(value))
    path = tmp_path / "admission.xml"
    ET.ElementTree(root).write(path, encoding="utf-8")
    return path


def test_accepts_only_all_25_same_source_installed_process_regressions(tmp_path):
    value = valid_receipt()
    assert V["verify"](report(tmp_path, value), **PINS) == value


@pytest.mark.parametrize("key", sorted(V["TRUE"]))
def test_rejects_missing_native_installation_or_cleanup_witness(tmp_path, key):
    value = valid_receipt()
    value[key] = False
    with pytest.raises(ValueError):
        V["verify"](report(tmp_path, value), **PINS)


@pytest.mark.parametrize(
    ("key", "replacement"),
    [
        ("passed", 24),
        ("passed", True),
        ("failed", 1),
        ("skipped", 1),
        ("source_sha256", "d" * 64),
        ("head_sha", "e" * 40),
        ("manifest_sha256", "f" * 64),
        ("installer_sha256", "f" * 64),
        ("installed_imports", False),
        ("spawned_installed_interpreter", False),
        ("owned_cleanup", False),
        ("tests_sha256", {}),
    ],
)
def test_rejects_partial_regressions_or_mismatched_installed_bytes(tmp_path, key, replacement):
    value = valid_receipt()
    value["all_installed_process_regressions"][key] = replacement
    with pytest.raises(ValueError):
        V["verify"](report(tmp_path, value), **PINS)


@pytest.mark.parametrize("seconds", [0, 300, float("nan"), float("inf"), True])
def test_preserves_independent_five_minute_lane_bound(tmp_path, seconds):
    value = valid_receipt()
    value["duration_seconds"] = seconds
    with pytest.raises(ValueError):
        V["verify"](report(tmp_path, value), **PINS)


@pytest.mark.parametrize("count", [0, 1, True, 4097])
def test_requires_actual_native_observation_of_regression_descendants(tmp_path, count):
    value = valid_receipt()
    value["regression_processes_observed"] = count
    with pytest.raises(ValueError):
        V["verify"](report(tmp_path, value), **PINS)


@pytest.mark.parametrize("failure,duplicate", [(True, False), (False, True)])
def test_rejects_failed_test_or_ambiguous_property(tmp_path, failure, duplicate):
    with pytest.raises(ValueError):
        V["verify"](report(tmp_path, valid_receipt(), failure=failure, duplicate=duplicate), **PINS)
