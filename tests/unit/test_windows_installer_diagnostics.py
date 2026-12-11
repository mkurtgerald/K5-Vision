"""Execute production finite error-code admission under .NET, without OS mutation."""

from __future__ import annotations

import os
import runpy
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXTRACT = runpy.run_path(str(ROOT / "scripts/probe_windows_legacy_profiles.py"))["_extract"]
CONTROLS = r"""

using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
public static class K5UpgradeDiagnosticsProbe {
    private static RefusalPhase refusalPhase;
    private static Action action;
    private sealed class UpgradeOperationLease : IDisposable { public void Dispose() {} }
    private static int UpgradeExecute(string operation, string root) { action(); return 0; }
    private static int ExecuteCore(string operation, string root) { action(); return 0; }
    private static int count;
    private static void Check(bool value) {
        if(!value) throw new InvalidOperationException("Diagnostic contract failed");
        count++;
    }
    public static int Run() {
        foreach (RefusalPhase phase in Enum.GetValues(typeof(RefusalPhase))) {
            refusalPhase=phase;
            foreach(int error in new[]{0,5,65535,-1,65536})
                Check(FailureCode(error) ==
                    ((int)phase << 16 | (error>=0 && error<=65535?error:0)));
        }
        refusalPhase=RefusalPhase.UpgradeRecoveryRegister;
        Check(ExceptionFailureCode(new COMException(
            "synthetic scheduler",unchecked((int)0x80041315)))
            == (36<<16 | 0x1315));
        Check(ExceptionFailureCode(new COMException(
            "synthetic Win32 HRESULT",unchecked((int)0x80070005)))
            == (36<<16 | 5));
        Check(ExceptionFailureCode(new COMException("synthetic E_FAIL",unchecked((int)0x80004005)))
            == (36<<16 | 0x4005));
        Check(ExceptionFailureCode(new Win32Exception(5)) == (36<<16 | 5));
        Check(ExceptionFailureCode(new FileNotFoundException("synthetic")) == (36<<16 | 2));
        Check(ExceptionFailureCode(new UnauthorizedAccessException("synthetic")) == (36<<16 | 5));
        Check(ExceptionFailureCode(new FormatException("synthetic")) == (36<<16));
        Refused original=new Refused(5);
        Refused captured=new Refused(new COMException(
            "synthetic scheduler",unchecked((int)0x80041315)));
        refusalPhase=RefusalPhase.UpgradeAbortCleanup;
        Check(ExceptionFailureCode(original) == (36<<16 | 5));
        Check(ExceptionFailureCode(captured) == (36<<16 | 0x1315));
        action=()=>{
            refusalPhase=RefusalPhase.UpgradeRecoveryLaunch;
            throw new COMException("synthetic",unchecked((int)0x80041315));
        };
        Check(Execute("upgrade-probe", "unused") == (37<<16 | 0x1315));
        action=()=>{refusalPhase=RefusalPhase.CodePreparation;throw new Win32Exception(5);};
        Check(Execute("probe", "unused") == (43<<16 | 5));
        action=()=>{
            refusalPhase=RefusalPhase.UpgradeRecoveryActor;Refused refusal=new Refused(5);
            refusalPhase=RefusalPhase.UpgradeAbortCleanup;throw refusal;
        };
        Check(Execute("upgrade-probe", "unused") == (38<<16 | 5));
        action=()=>{};
        Check(Execute("upgrade-probe", "unused") == 0);
        return count;
    }
}
"""


def test_upgrade_failures_preserve_finite_stage_and_actual_error_detail(tmp_path):
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        local = Path("/workspace/.k5-tools/powershell-7.5.4/pwsh")
        if local.is_file():
            shell = str(local)
    if not shell:
        pytest.skip("PowerShell/.NET is required for actual C# error-code controls")
    source = (ROOT / "windows/desktop/K5ServiceInstallation.cs").read_text(encoding="utf-8")
    parts = [
        EXTRACT(source, marker)
        for marker in (
            "private enum RefusalPhase",
            "private static int FailureCode(",
            "private sealed class Refused",
            "private static int NativeHResult(",
            "private static int ExceptionFailureCode(",
            "internal static int Execute(",
        )
    ]
    code = CONTROLS.replace(
        "    private static RefusalPhase refusalPhase;",
        "\n".join(parts) + "\n    private static RefusalPhase refusalPhase;",
    )
    probe = tmp_path / "Probe.cs"
    probe.write_text(code, encoding="utf-8")
    script = tmp_path / "probe.ps1"
    script.write_text(
        "param([string]$Source)\n$ErrorActionPreference='Stop'\n"
        "Add-Type -Path $Source\n[K5UpgradeDiagnosticsProbe]::Run()\n",
        encoding="utf-8",
    )
    environment = dict(
        os.environ,
        XDG_CACHE_HOME=str(tmp_path / "cache"),
        XDG_CONFIG_HOME=str(tmp_path / "config"),
        XDG_DATA_HOME=str(tmp_path / "data"),
    )
    result = subprocess.run(
        [
            shell,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(script),
            "-Source",
            str(probe),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=45,
        env=environment,
    )
    assert result.stdout.strip() == "173"
