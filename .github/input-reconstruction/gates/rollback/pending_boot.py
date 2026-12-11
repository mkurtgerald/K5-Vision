"""Explicit extension of the pinned planned-boot harness for pending updates.

The six explicitly pinned QA inputs are copied without runtime editing. A separately hashed runtime copy of
the host controller adds three bounded hooks while retaining all existing VM,
audit, boot-sequence, sign-out, retained-media and decode assertions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent
QA = ROOT.parent / "boot_upgrade"
HASH = re.compile(r"[0-9a-f]{64}\Z")

STAGE_ANCHOR = "    Copy-Item -LiteralPath $SetupPath -Destination (Join-Path $guestRoot 'K5VisionSetup.exe')\n"
PREPARE_ANCHOR = "    $receipt.stage='real_guest_reboot'\n"
VERIFY_ANCHOR = "    $receipt.recording_after_reboot_before_login=$true\n"
BASE_CONTROLLER_SHA256 = (
    "31bfe2b1b1be7f5b7a90dbbe2825b1d442bdf15cc11857119ab9895c3e4071b9"
)

STAGE = r"""
    $pendingStage=(Resolve-Path -LiteralPath $env:K5_GUEST_ROLLBACK_STAGE).Path
    $pendingManifest=Join-Path $pendingStage 'stage-manifest.json'
    if((Get-FileHash -LiteralPath $pendingManifest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $env:K5_GUEST_ROLLBACK_STAGE_SHA256){throw 'Pending guest test stage differs'}
    $pendingTarget=Join-Path $guestRoot 'rollback-proof'
    if(Test-Path -LiteralPath $pendingTarget){throw 'Pending guest stage already exists'}
    Copy-Item -LiteralPath $pendingStage -Destination $pendingTarget -Recurse -ErrorAction Stop
    foreach($directory in @((Get-Item -LiteralPath $pendingTarget))+@(Get-ChildItem -LiteralPath $pendingTarget -Directory -Recurse)){
        if($directory.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Pending guest stage directory alias refused'}
        $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));$acl.SetAccessRuleProtection($true,$false)
        foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
        Set-Acl -LiteralPath $directory.FullName -AclObject $acl
    }
    foreach($file in Get-ChildItem -LiteralPath $pendingTarget -File -Recurse){
        if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Pending guest stage file alias refused'}
        $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));$acl.SetAccessRuleProtection($true,$false)
        foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))}
        Set-Acl -LiteralPath $file.FullName -AclObject $acl
    }
"""

PREPARE = r"""
    $pendingRaw=Invoke-Command -Session $direct -ScriptBlock {
        $result=& 'C:\K5GuestWitness\rollback-proof\runtime\python.exe' -I -B 'C:\K5GuestWitness\rollback-proof\guest_pending_update.py' prepare
        if($LASTEXITCODE -ne 0 -or @($result).Count -ne 1){throw 'Pending guest upgrade preparation failed'}
        $result
    } -ErrorAction Stop
    $pending=$pendingRaw|ConvertFrom-Json
    if($pending.schema_version -ne 1 -or $pending.head_sha -cne $ProductHead -or $pending.setup_sha256 -cne $SetupSha256 -or $pending.owned_setup_terminated_after_replacement -ne $true -or $pending.owned_system_actor_held_until_planned_shutdown -ne $true -or $pending.pending_transaction_verified -ne $true){throw 'Pending guest upgrade checkpoint differs'}
    $receipt.pending_upgrade_preboot=$pending
"""

VERIFY = r"""
    $pendingRecoveredRaw=Invoke-Command -Session $direct -ScriptBlock {
        $result=& 'C:\K5GuestWitness\rollback-proof\runtime\python.exe' -I -B 'C:\K5GuestWitness\rollback-proof\guest_pending_update.py' verify
        if($LASTEXITCODE -ne 0 -or @($result).Count -ne 1){throw 'Automatic pending-upgrade boot recovery failed'}
        $result
    } -ErrorAction Stop
    $pendingRecovered=$pendingRecoveredRaw|ConvertFrom-Json
    if($pendingRecovered.schema_version -ne 1 -or $pendingRecovered.head_sha -cne $ProductHead -or $pendingRecovered.setup_sha256 -cne $SetupSha256 -or $pendingRecovered.actual_pending_transaction_before_planned_shutdown -ne $true -or $pendingRecovered.automatic_boot_trigger_recovery_without_setup_retry -ne $true -or $pendingRecovered.complete_prior_app_and_uninstaller_restored -ne $true -or $pendingRecovered.complete_scm_and_uninstall_registry_restored -ne $true -or $pendingRecovered.compatible_users_cameras_mfa_storage_retained -ne $true -or $pendingRecovered.recovery_actor_retired_after_boot -ne $true -or $pendingRecovered.recovery_task_retired_after_boot -ne $true -or $pendingRecovered.setup_retry_performed -ne $false -or $pendingRecovered.hard_reset_performed -ne $false){throw 'Pending-upgrade boot recovery witness differs'}
    $receipt.pending_upgrade_postboot=$pendingRecovered
"""


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extend_controller(source):
    require(
        hashlib.sha256(source.encode()).hexdigest() == BASE_CONTROLLER_SHA256,
        "Pinned original guest controller changed",
    )
    for anchor in (STAGE_ANCHOR, PREPARE_ANCHOR, VERIFY_ANCHOR):
        require(source.count(anchor) == 1, "Pending boot extension point differs")
    return (
        "# Explicit pending-update extension of the retained controller; three added hooks.\n"
        + source.replace(STAGE_ANCHOR, STAGE_ANCHOR + STAGE)
        .replace(PREPARE_ANCHOR, PREPARE + PREPARE_ANCHOR)
        .replace(VERIFY_ANCHOR, VERIFY_ANCHOR + VERIFY)
    )


def prepare_controller(output):
    require(not output.exists(), "Extended guest controller already exists")
    output.mkdir()
    manifest = json.loads((QA / "boot-tool-manifest.json").read_bytes())
    original_hashes = {}
    for row in manifest["files"]:
        if not row["path"].startswith("qa/"):
            continue
        source = QA / row["path"]
        require(
            source.is_file()
            and not source.is_symlink()
            and source.stat().st_size == row["bytes"]
            and digest(source) == row["sha256"],
            "Pinned original QA source differs",
        )
        original_hashes[source.name] = digest(source)
        shutil.copyfile(source, output / source.name)
    require(len(original_hashes) == 6, "Original guest QA inventory differs")
    controller = output / "probe_windows_guest_recording.ps1"
    controller.write_text(
        extend_controller(controller.read_text()), encoding="utf-8", newline="\n"
    )
    extended_sha = digest(controller)
    outer = (QA / "run_planned_boot.ps1").read_text()
    require(
        outer.count(BASE_CONTROLLER_SHA256) == 1,
        "Original outer controller admission differs",
    )
    outer_path = output / "run_pending_boot.ps1"
    outer_path.write_text(
        "# Pending-update lane: this runtime controller copy has three explicit added hooks.\n"
        + outer.replace(BASE_CONTROLLER_SHA256, extended_sha),
        encoding="utf-8",
        newline="\n",
    )
    result = {
        "schema_version": 1,
        "scope": "explicit pending-update extension",
        "original_qa_sha256": original_hashes,
        "extended_controller_sha256": extended_sha,
        "extended_outer_sha256": digest(outer_path),
        "original_qa_sources_modified": False,
        "inserted_hooks": 3,
    }
    (output / "extension-source.json").write_text(
        json.dumps(result, sort_keys=True, indent=2) + "\n"
    )
    return outer_path, result


def validate(raw, package):
    require(
        raw.get("outcome") == "installer_guest_recording_observed"
        and raw.get("cleanup_complete") is True,
        "Original guest outcome failed",
    )
    require(
        raw.get("product_head") == package["head_sha"]
        and raw.get("installer_sha256") == package["setup_sha256"]
        and raw.get("reboot_operation") == "planned-shutdown-start",
        "Pending guest source differs",
    )
    for key in (
        "actual_guest_boot",
        "recording_after_reboot_before_login",
        "recording_after_actual_signout",
        "retained_media_decoded",
        "postboot_prelogin_media_decoded",
        "planned_final_off_boundary_verified",
        "planned_boundary_dismounted_before_start",
    ):
        require(raw.get(key) is True, "Original planned guest witness is incomplete")
    before, after = (
        raw.get("pending_upgrade_preboot"),
        raw.get("pending_upgrade_postboot"),
    )
    require(
        type(before) is dict and type(after) is dict,
        "Pending guest recovery witness absent",
    )
    for value in (before, after):
        require(
            type(value.get("schema_version")) is int and value["schema_version"] == 1,
            "Pending witness schema differs",
        )
        require(
            value.get("head_sha") == package["head_sha"]
            and value.get("setup_sha256") == package["setup_sha256"],
            "Pending transaction installer differs",
        )
    for key in (
        "owned_setup_terminated_after_replacement",
        "owned_system_actor_held_until_planned_shutdown",
        "pending_transaction_verified",
        "recovery_task_configuration_verified",
        "recovery_task_acl_verified",
        "recovery_guard_acl_verified",
        "replacement_directory_identity_changed",
    ):
        require(before.get(key) is True, "Pending actor custody is incomplete")
    require(
        before.get("actor_guard_sha256") == package["launcher_sha256"],
        "Pending actor does not execute the canonical guard",
    )
    for key in (
        "pending_journal_sha256",
        "recovery_task_xml_sha256",
        "recovery_guard_acl_sha256",
    ):
        require(
            type(before.get(key)) is str and HASH.fullmatch(before[key]),
            "Pending custody digest differs",
        )
    for key in ("setup_pid", "actor_pid"):
        require(
            type(before.get(key)) is int and 0 < before[key] <= 2**32 - 1,
            "Pending native PID differs",
        )
    for key in ("setup_created_100ns", "actor_created_100ns"):
        value = before.get(key)
        require(
            type(value) is str
            and value.isascii()
            and value.isdecimal()
            and 0 < int(value) <= 2**64 - 1,
            "Pending native birth differs",
        )
    for key in (
        "actual_pending_transaction_before_planned_shutdown",
        "automatic_boot_trigger_recovery_without_setup_retry",
        "complete_prior_app_and_uninstaller_restored",
        "complete_scm_and_uninstall_registry_restored",
        "compatible_users_cameras_mfa_storage_retained",
        "recovery_actor_retired_after_boot",
        "recovery_task_retired_after_boot",
    ):
        require(after.get(key) is True, "Automatic pending boot recovery is incomplete")
    require(
        after.get("setup_retry_performed") is False
        and after.get("hard_reset_performed") is False,
        "Unsupported boot recovery claim",
    )
    for value in (
        before.get("prior_directory_file_id"),
        before.get("replacement_directory_file_id"),
        after.get("prior_directory_file_id"),
        after.get("restored_directory_file_id"),
    ):
        require(
            type(value) is str
            and value.isascii()
            and value.isdecimal()
            and 0 < int(value) <= 2**128 - 1,
            "Pending native directory identity differs",
        )
    require(
        before["prior_directory_file_id"]
        == after["prior_directory_file_id"]
        == after["restored_directory_file_id"]
        and before["replacement_directory_file_id"]
        != before["prior_directory_file_id"],
        "Pending boot did not restore the original native directory identity",
    )
    for prefix in ("app_inventory", "authorities"):
        require(
            after[prefix + "_sha256_before"] == after[prefix + "_sha256_after"]
            and type(after[prefix + "_sha256_before"]) is str
            and HASH.fullmatch(after[prefix + "_sha256_before"]),
            "Prior pending-upgrade state changed",
        )
    return {
        "schema_version": 1,
        "scope": "pending-update-planned-shutdown-start-recovery",
        "source_head": package["head_sha"],
        "setup_sha256": package["setup_sha256"],
        "actual_pending_upgrade_boot_recovery": True,
        "recording_after_recovery_before_login": True,
        "compatible_site_authorities_retained": True,
        "hard_reset_qualified": False,
        "product_qualification": False,
    }


def run(
    options,
    python,
    environment,
    product,
    result_dir,
    steps,
    package,
    command,
    tools,
    metadata_root,
):
    del tools
    stage = result_dir / "pending-boot-stage"
    command(
        [
            str(python),
            "-I",
            "-B",
            str(ROOT / "stage_pending_boot.py"),
            "--product",
            str(product),
            "--dependency-root",
            str(options.work / "inputs/dependencies"),
            "--output",
            str(stage),
            "--package",
            str(metadata_root / "desktop-package.json"),
        ],
        product,
        result_dir,
        "pending_boot_test_tools",
        steps,
        environment=environment,
        timeout=180,
    )
    controller_root = result_dir / "pending-boot-controller"
    outer, extension = prepare_controller(controller_root)
    env = dict(
        environment,
        K5_GUEST_ROLLBACK_STAGE=str(stage),
        K5_GUEST_ROLLBACK_STAGE_SHA256=digest(stage / "stage-manifest.json"),
    )
    shell = (
        Path(os.environ["SYSTEMROOT"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    command(
        [
            str(shell),
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(outer),
            "-QaRoot",
            str(controller_root),
            "-WorkRoot",
            str(result_dir),
            "-SetupPath",
            environment["K5_DESKTOP_SETUP"],
            "-ProductHead",
            package["head_sha"],
            "-SetupSha256",
            package["setup_sha256"],
            "-Python",
            str(python),
            "-MediaMTX",
            environment["K5_MEDIAMTX_DONOR_EXE"],
            "-FFmpeg",
            environment["K5_DONOR_FFMPEG"],
            "-FFprobe",
            environment["K5_DONOR_FFPROBE"],
        ],
        product,
        result_dir,
        "pending_upgrade_planned_guest_boot",
        steps,
        environment=env,
        timeout=36 * 60,
    )
    raw_path = result_dir / "windows-guest-recording.json"
    original = json.loads(
        (result_dir / "guest-qualified-receipt.json").read_text(encoding="utf-8-sig")
    )
    require(
        original["source_head"] == package["head_sha"]
        and original["setup_sha256"] == package["setup_sha256"]
        and original["scope"] == "planned-shutdown-start-recording"
        and original["hard_reset_qualified"] is False
        and original["raw_proof_sha256"] == digest(raw_path)
        and all(
            original[key] is True
            for key in (
                "actual_guest_boot",
                "recording_after_reboot_before_login",
                "recording_after_actual_signout",
                "retained_media_decoded",
                "postboot_prelogin_media_decoded",
            )
        ),
        "Original planned-boot receipt or raw evidence differs",
    )
    raw = json.loads(raw_path.read_text(encoding="utf-8-sig"))
    result = validate(raw, package)
    result.update(raw_proof_sha256=digest(raw_path), extension_source=extension)
    (result_dir / "rollback-boot-qualified-receipt.json").write_text(
        json.dumps(result, sort_keys=True, indent=2) + "\n"
    )
    return result
