"""Execute the actual native journal path validator on adversarial Windows names.

The probe compiles the production method verbatim. It exercises path policy;
filesystem custody, Task Scheduler and recovery still require Windows proof.
"""

from __future__ import annotations

import json
import os
import runpy
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXTRACT = runpy.run_path(str(ROOT / "scripts/probe_windows_legacy_profiles.py"))["_extract"]


def test_actual_native_journal_paths_reject_escape_devices_and_aliases(tmp_path):
    powershell = shutil.which("pwsh") or shutil.which("powershell")
    if not powershell:
        local = Path("/workspace/.k5-tools/powershell-7.5.4/pwsh")
        if local.is_file():
            powershell = str(local)
    if not powershell:
        pytest.skip("PowerShell/.NET is required to execute the actual native C# validator")
    source = (ROOT / "windows/desktop/K5UpgradeTransaction.cs").read_text(encoding="utf-8")
    method = EXTRACT(source, "internal static bool UpgradeValidRelative(")
    probe = tmp_path / "Probe.cs"
    probe.write_text(
        "using System; public static class K5UpgradePathProbe {\n"
        + method.replace("internal static", "public static", 1)
        + "\n}\n",
        encoding="utf-8",
    )
    valid = [
        "identity/users.sqlite3",
        ".state/recordings.json",
        "licenses/GPL-3.0.txt",
        "runtime/CONsole.py",
        "資料/設定.json",
        "literal/%2e%2e/file.txt",
    ]
    invalid = [
        "../outside",
        "/absolute",
        "C:/outside",
        "C:\\outside",
        "a//b",
        "a/../b",
        "a/./b",
        "a/",
        "a\\b",
        "a\x00b",
        "a\x01b",
        "a\nb",
        "a\rb",
        "a:b",
        'a"b',
        "a<b",
        "a>b",
        "a|b",
        "a?b",
        "a*b",
        "a.",
        "a ",
        "CON",
        "con.txt",
        "NUL",
        "PRN.log",
        "AUX",
        "CLOCK$",
        "CONIN$",
        "CONOUT$",
        "COM1",
        "com9.txt",
        "LPT1/x",
        "LPT9",
        "COM¹",
        "LPT²",
        "LPT³.log",
        "con .txt",
        "a" * 4097,
    ]
    cases = [
        {"id": index, "path": value, "allow_root": False, "expected": True}
        for index, value in enumerate(valid)
    ]
    first_invalid = len(cases)
    cases.extend(
        {"id": first_invalid + index, "path": value, "allow_root": True, "expected": False}
        for index, value in enumerate(invalid)
    )
    cases.extend(
        [
            {"id": "root", "path": "", "allow_root": True, "expected": True},
            {"id": "empty-file", "path": "", "allow_root": False, "expected": False},
            {"id": "null", "path": None, "allow_root": True, "expected": False},
        ]
    )
    inputs = tmp_path / "cases.json"
    inputs.write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
    script = tmp_path / "probe.ps1"
    script.write_text(
        "param([string]$Source,[string]$Cases)\n"
        "$ErrorActionPreference='Stop'\n"
        "Add-Type -Path $Source\n"
        "$items=@(Get-Content -Raw -LiteralPath $Cases | ConvertFrom-Json)\n"
        "$result=@(foreach($item in $items){\n"
        "  @{id=$item.id;accepted=[K5UpgradePathProbe].GetMethod('UpgradeValidRelative').Invoke("
        "$null,@($item.path,[bool]$item.allow_root))}\n"
        "})\n"
        "$result | ConvertTo-Json -Depth 4 -Compress\n",
        encoding="utf-8",
    )
    environment = dict(os.environ)
    environment.update(
        XDG_CACHE_HOME=str(tmp_path / "cache"),
        XDG_CONFIG_HOME=str(tmp_path / "config"),
        XDG_DATA_HOME=str(tmp_path / "data"),
    )
    result = subprocess.run(
        [
            powershell,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(script),
            "-Source",
            str(probe),
            "-Cases",
            str(inputs),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=45,
        env=environment,
    )
    actual = json.loads(result.stdout)
    assert len(actual) == len(cases)
    for expected, observed in zip(cases, actual, strict=True):
        assert observed["id"] == expected["id"]
        assert observed["accepted"] is expected["expected"], expected["path"]
