"""Admit the separate same-installer, 25-process-regression Windows lane."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST = "test_native_windows_installed_integration_admission"
PROPERTY = "integration_admission_windows_receipt"
HASH = re.compile(r"[0-9a-f]{64}\Z")
TRUE = {
    "actual_gui_installer",
    "actual_scm_service",
    "service_removed_on_uninstall",
    "owned_cleanup",
    "no_console_windows",
}


def require(value):
    if not value:
        raise ValueError("Installed integration admission evidence refused")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate(value, *, expected_head, installer_sha256, manifest_sha256):
    require(type(value) is dict)
    require(
        set(value)
        == TRUE
        | {
            "schema_version",
            "head_sha",
            "installer_sha256",
            "platform",
            "duration_seconds",
            "all_installed_process_regressions",
            "regression_processes_observed",
        }
    )
    require(re.fullmatch(r"[0-9a-f]{40}", expected_head) is not None)
    require(HASH.fullmatch(installer_sha256) and HASH.fullmatch(manifest_sha256))
    require(type(value["schema_version"]) is int and value["schema_version"] == 1)
    require(value["head_sha"] == expected_head and value["installer_sha256"] == installer_sha256)
    require(value["platform"] == "Windows" and all(value[key] is True for key in TRUE))
    require(
        type(value["regression_processes_observed"]) is int
        and 2 <= value["regression_processes_observed"] <= 4096
    )
    seconds = value["duration_seconds"]
    require(type(seconds) in (int, float) and math.isfinite(seconds) and 0 < seconds < 300)
    result = value["all_installed_process_regressions"]
    require(
        type(result) is dict
        and set(result)
        == {
            "head_sha",
            "manifest_sha256",
            "installer_sha256",
            "source_sha256",
            "tests_sha256",
            "installed_imports",
            "spawned_installed_interpreter",
            "passed",
            "failed",
            "skipped",
            "owned_cleanup",
        }
    )
    require(
        result["head_sha"] == expected_head
        and result["installer_sha256"] == installer_sha256
        and result["manifest_sha256"] == manifest_sha256
        and result["source_sha256"] == digest(ROOT / "src/k5vision/operator_integrations.py")
        and all(
            result[key] is True
            for key in ("installed_imports", "spawned_installed_interpreter", "owned_cleanup")
        )
    )
    require(
        all(type(result[key]) is int for key in ("passed", "failed", "skipped"))
        and result["passed"] == 25
        and result["failed"] == result["skipped"] == 0
    )
    require(
        result["tests_sha256"]
        == {
            name: digest(ROOT / "tests/unit" / name)
            for name in (
                "test_operator_integration_admission_processes.py",
                "test_operator_pull_revocation_processes.py",
            )
        }
    )
    return value


def verify(report, **pins):
    require(report.is_file() and report.stat().st_size <= 4 * 1024**2)
    root = ET.parse(report).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    require(bool(suites))
    require(sum(int(suite.get("tests", "0")) for suite in suites) == 1)
    require(
        all(
            int(suite.get(field, "0")) == 0
            for suite in suites
            for field in ("failures", "errors", "skipped")
        )
    )
    cases = root.findall(".//testcase")
    require(len(cases) == 1 and cases[0].get("name") == TEST)
    require(not any(cases[0].find(name) is not None for name in ("failure", "error", "skipped")))
    properties = root.findall(".//property[@name='" + PROPERTY + "']")
    require(len(properties) == 1)
    return validate(json.loads(properties[0].attrib["value"]), **pins)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--installer-sha256", required=True)
    parser.add_argument("--payload-manifest-sha256", required=True)
    options = parser.parse_args()
    receipt = verify(
        options.report,
        expected_head=options.expected_head,
        installer_sha256=options.installer_sha256,
        manifest_sha256=options.payload_manifest_sha256,
    )
    options.output.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
