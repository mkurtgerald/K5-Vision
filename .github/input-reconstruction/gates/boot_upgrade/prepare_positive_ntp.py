"""One pinned normal-boot extension after the original sign-out witness."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE_PROBE = "31bfe2b1b1be7f5b7a90dbbe2825b1d442bdf15cc11857119ab9895c3e4071b9"
BASE_OUTER = "8c74c61bd21ddacd4ed4d114bc54b6170b9a3d2ea682c808098c82843256e0b1"
BASE_WITNESS = "d45055119637a5fb5a2849e8ba4871b2012875e33d79d639f79355a9c9a9b419"
EXTENSION_MANIFEST_SHA = "0d988d1e0b6036a63426fded40d2ae4c5aea178fac0fca15d8e9d6638430a5bb"
ANCHOR = "    $receipt.recording_after_actual_signout=$true\n"
EXTENSION = r"""
    # Separate-kernel local NTP proof, only after all recording intervals sealed.
    $receipt.stage='positive_native_time'
    . (Join-Path $PSScriptRoot 'positive-ntp\Invoke-OwnedPositiveNativeTime.ps1')
    $positiveArguments=@{
        Session=$direct;OwnedVmId=$vmId;Root=$root;HostAddress=$hostIPAddress;GuestAddress=$guestIP
        Head=$ProductHead;SetupSha=$SetupSha256;LauncherSha=$env:K5_POSITIVE_NTP_LAUNCHER_SHA
        ManifestSha=$env:K5_POSITIVE_NTP_MANIFEST_SHA;BootId=$signout.boot_id;Transfer=$transfer
        Python=$env:K5_POSITIVE_NTP_PYTHON;GuardSource=$env:K5_POSITIVE_NTP_GUARD_SOURCE
        ToolsRoot=(Join-Path $PSScriptRoot 'positive-ntp')
    }
    $positiveTime=Invoke-OwnedPositiveNativeTime @positiveArguments
    $receipt['positive_native_time']=$positiveTime
    if($positiveTime.passed -ne $true){throw 'Actual native local NTP acceptance failed'}
"""


def require(value, message="Pinned positive time extension differs"):
    if not value:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replace_once(source, old, new):
    require(source.count(old) == 1)
    return source.replace(old, new)


def checked(path, row):
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1)
    require(path.stat().st_size == row["bytes"] and digest(path) == row["sha256"])


def prepare(output, *, base=None, companions=None):
    base = ROOT if base is None else Path(base)
    companions = ROOT / "positive-ntp" if companions is None else Path(companions)
    require(not output.exists())
    manifest = json.loads((base / "boot-tool-manifest.json").read_bytes())
    rows = manifest["files"]
    expected = {
        "qa/probe_windows_guest_recording.ps1",
        "qa/windows_guest_witness.ps1",
        "qa/windows_guest_bootstrap.cs",
        "qa/windows_guest_bootstrap_controls.cs",
        "qa/windows_guest_boot_sequence_controls.ps1",
        "qa/windows_guest_logon_identity_controls.ps1",
        "run_planned_boot.ps1",
    }
    require(len(rows) == 7 and {row["path"] for row in rows} == expected)
    for row in rows:
        checked(base / row["path"], row)
    require(digest(base / "qa/probe_windows_guest_recording.ps1") == BASE_PROBE)
    require(digest(base / "qa/windows_guest_witness.ps1") == BASE_WITNESS)
    require(digest(base / "run_planned_boot.ps1") == BASE_OUTER)
    extension_path = companions / "positive-ntp-tools.json"
    require(extension_path.is_file() and not extension_path.is_symlink())
    require(digest(extension_path) == EXTENSION_MANIFEST_SHA)
    extension = json.loads(extension_path.read_bytes())
    names = {"positive_ntp_host.py", "positive_ntp_guest.py", "Invoke-OwnedPositiveNativeTime.ps1"}
    require(set(extension["files"]) == names)
    for name, row in extension["files"].items():
        checked(companions / name, row)
    probe = (base / "qa/probe_windows_guest_recording.ps1").read_text()
    extended = replace_once(probe, ANCHOR, ANCHOR + EXTENSION)
    require(extended.replace(EXTENSION, "", 1) == probe)
    probe_sha = hashlib.sha256(extended.encode()).hexdigest()
    outer = (base / "run_planned_boot.ps1").read_text()
    outer = replace_once(outer, BASE_PROBE, probe_sha)
    outer = replace_once(
        outer,
        " [Parameter(Mandatory=$true)][string]$FFprobe\n",
        " [Parameter(Mandatory=$true)][string]$FFprobe,\n"
        " [Parameter(Mandatory=$true)][string]$GuardSource,\n"
        " [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$LauncherSha,\n"
        " [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSha\n",
    )
    env_anchor = "$env:K5_DONOR_FFPROBE=$FFprobe\n"
    outer = replace_once(
        outer,
        env_anchor,
        env_anchor
        + "$env:K5_POSITIVE_NTP_PYTHON=$Python\n$env:K5_POSITIVE_NTP_GUARD_SOURCE=$GuardSource\n"
        "$env:K5_POSITIVE_NTP_LAUNCHER_SHA=$LauncherSha\n$env:K5_POSITIVE_NTP_MANIFEST_SHA=$ManifestSha\n",
    )
    companion_copy = """$positiveTools=Join-Path $QaRoot 'positive-ntp'
$positiveDestination=Join-Path (Resolve-Path guest-native-build).Path 'positive-ntp'
New-Item -ItemType Directory -Path $positiveDestination -ErrorAction Stop|Out-Null
"""
    for name in sorted(names | {"positive-ntp-tools.json"}):
        checksum = digest(companions / name)
        companion_copy += (
            "$positiveSource=Join-Path $positiveTools '" + name + "'\n"
            "if((Get-Item -LiteralPath $positiveSource).Attributes "
            "-band [IO.FileAttributes]::ReparsePoint -or "
            "(Get-FileHash -LiteralPath $positiveSource -Algorithm SHA256).Hash"
            ".ToLowerInvariant() -cne '" + checksum + "'){throw 'Positive NTP companion changed'}\n"
            "Copy-Item -LiteralPath $positiveSource -Destination "
            "(Join-Path $positiveDestination '" + name + "') -ErrorAction Stop\n"
        )
    outer = replace_once(outer, "$sourceHashes=@{}\n", companion_copy + "$sourceHashes=@{}\n")
    receipt_anchor = (
        " schema_version=1; scope='planned-shutdown-start-recording'; "
        + "source_head=$ProductHead;\n"
    )
    outer = replace_once(
        outer,
        receipt_anchor,
        receipt_anchor + " positive_native_time=$evidence.positive_native_time;\n",
    )
    output.mkdir()
    for row in rows:
        if row["path"].startswith("qa/"):
            shutil.copyfile(base / row["path"], output / Path(row["path"]).name)
    (output / "probe_windows_guest_recording.ps1").write_text(
        extended, encoding="utf-8", newline="\n"
    )
    (output / "run_planned_boot.ps1").write_text(outer, encoding="utf-8", newline="\n")
    (output / "positive-ntp").mkdir()
    for name in names | {"positive-ntp-tools.json"}:
        shutil.copyfile(companions / name, output / "positive-ntp" / name)
    receipt = {
        "schema_version": 1,
        "scope": "one explicit normal-boot positive local NTP extension",
        "base_probe_sha256": BASE_PROBE,
        "base_outer_sha256": BASE_OUTER,
        "base_witness_sha256": BASE_WITNESS,
        "extension_sha256": hashlib.sha256(EXTENSION.encode()).hexdigest(),
        "companion_manifest_sha256": EXTENSION_MANIFEST_SHA,
        "result_probe_sha256": probe_sha,
        "result_outer_sha256": digest(output / "run_planned_boot.ps1"),
        "original_recording_body_unchanged": True,
        "insertions_after_signout": 1,
        "pending_boot_extended": False,
        "actual_native_execution_performed": False,
    }
    (output / "positive-extension.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return output / "run_planned_boot.ps1", receipt
