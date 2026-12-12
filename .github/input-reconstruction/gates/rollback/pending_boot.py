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
BASE_CONTROLLER_SHA256 = "0213887ded174ea0b77e370c3ef11fef501ba84f05820b86d6a0c4a57a49698d"

CHECKPOINT_HELPERS = r"""
function Invoke-PendingGuestCheckpoint([string]$Mode) {
    $fallback=@{schema_version=1;mode=$Mode;protocol_valid=$false;invocation_failed=$true;exit_code=$null;stdout_count=0;stdout_overflow=$false;raw_result=$null;guest_failure=$null;witness_matches=$false;private_files=@{}}
    try{
        if($Mode -notin @('prepare','verify')){return $fallback}
        $remote=@(Invoke-Command -Session $direct -ArgumentList $Mode -ScriptBlock {
            param($mode)
            $ErrorActionPreference='Stop'
            function Read-PendingFiniteFailure([string]$Text) {
                try{
                    if($Text.Length -gt 4096){return $null}
                    $value=$Text|ConvertFrom-Json
                    $names=@($value.PSObject.Properties.Name)
                    $allowed=@('schema_version','status','mode','phase','failure_type','native_code','native_code_kind','source_frames')
                    if($names.Count -ne 8 -or @($names|Where-Object{$_ -notin $allowed}).Count -ne 0){return $null}
                    $phases=@('arguments','stage_runtime','stage_environment','stage_manifest','stage_files','stage_input','rollback_import','canonical_setup','snapshot_service_import','snapshot_service','snapshot_app','snapshot_registry','snapshot_scm','snapshot_authorities','canonical_payload','native_import','native_owner','setup_launch','setup_birth','pending_journal','pending_replacement','pending_directories','setup_owner','recovery_actor','recovery_authority','actor_command','recovery_task','setup_pins','actor_pause','setup_termination','pending_checkpoint','checkpoint_write','pending_timeout','prepare_cleanup','verify_checkpoint','verify_recovery','verify_directory','verify_snapshot','verify_actor','result_output','unavailable')
                    $classes=@('OSError','PermissionError','FileNotFoundError','FileExistsError','TimeoutError','ValueError','TypeError','RuntimeError','AssertionError','KeyError','ImportError','ModuleNotFoundError','AttributeError','NameError','SyntaxError','OperationalError','DatabaseError','IntegrityError','ProgrammingError','InterfaceError','DataError','InternalError','NotSupportedError','Error','AccessDenied','NoSuchProcess','ZombieProcess','ArgumentError','TimeoutExpired','WindowsIdentitySecurityError','OwnershipFailure','JSONDecodeError','UnicodeDecodeError','other')
                    if(($value.schema_version -isnot [int] -and $value.schema_version -isnot [long]) -or $value.schema_version -ne 1 -or $value.status -isnot [string] -or $value.status -cne 'failed' -or $value.mode -isnot [string] -or $value.mode -cne $mode -or $value.phase -isnot [string] -or $value.phase -cnotin $phases -or $value.failure_type -isnot [string] -or $value.failure_type -cnotin $classes -or $value.native_code_kind -isnot [string] -or $value.native_code_kind -cnotin @('none','winerror','errno','hresult_low16')){return $null}
                    if($null -eq $value.native_code){if($value.native_code_kind -cne 'none'){return $null}}
                    elseif(($value.native_code -isnot [int] -and $value.native_code -isnot [long]) -or $value.native_code -lt 0 -or $value.native_code -gt 65535 -or $value.native_code_kind -ceq 'none'){return $null}
                    if($value.source_frames -isnot [array] -or $value.source_frames.Count -gt 6){return $null}
                    foreach($frame in $value.source_frames){
                        $keys=@($frame.PSObject.Properties.Name)
                        if($keys.Count -ne 2 -or @($keys|Where-Object{$_ -notin @('file','line')}).Count -ne 0 -or $frame.file -isnot [string] -or $frame.file -cnotin @('guest_pending_update.py','test_windows_update_rollback.py','windows_service_acceptance.py','windows_process_identity.py','windows_identity_security.py') -or ($frame.line -isnot [int] -and $frame.line -isnot [long]) -or $frame.line -lt 1 -or $frame.line -gt 20000){return $null}
                    }
                    return $value
                }catch{return $null}
            }
            function Pending-PrivateMetadata([string]$Path,[long]$Maximum) {
                $note=@{present=$false;admitted=$false;bytes=0;sha256=$null}
                try{
                    if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){return $note}
                    $note.present=$true;$info=Get-Item -LiteralPath $Path -Force
                    if(($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $info.Length -gt $Maximum){return $note}
                    $hash=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
                    if((Get-Item -LiteralPath $Path -Force).Length -ne $info.Length){return $note}
                    $note.admitted=$true;$note.bytes=[long]$info.Length;$note.sha256=$hash
                }catch{}
                return $note
            }
            $folder='C:\K5GuestWitness\rollback-proof'
            $result=@();$code=$null;$failed=$false
            $prior=$ErrorActionPreference
            try{
                # Native stderr is not an unchecked remoting error stream.
                # The helper publishes its own finite failure witness instead.
                $ErrorActionPreference='Continue';$global:LASTEXITCODE=$null
                $result=@(& 'C:\K5GuestWitness\rollback-proof\runtime\python.exe' -I -B 'C:\K5GuestWitness\rollback-proof\guest_pending_update.py' $mode 2>$null)
                $code=$global:LASTEXITCODE
            }catch{$failed=$true}finally{$ErrorActionPreference=$prior}
            if($code -isnot [int]){$code=$null;$failed=$true}
            $line=$null
            if($result.Count -eq 1 -and $result[0] -is [string] -and $result[0].Length -le 65536){$line=$result[0]}
            $failure=$null
            if($code -ne 0 -and $null -ne $line){$failure=Read-PendingFiniteFailure $line}
            $witness=Join-Path $folder ('pending-failure-'+$mode+'.json')
            $files=@{failure_witness=(Pending-PrivateMetadata $witness 4096);setup_log=(Pending-PrivateMetadata (Join-Path $folder 'pending-setup-private.log') 4194304)}
            $matches=$false
            if($files.failure_witness.admitted -and $null -ne $failure){
                try{
                    $text=[IO.File]::ReadAllText($witness,[Text.UTF8Encoding]::new($false,$true))
                    $private=Read-PendingFiniteFailure $text
                    $matches=($null -ne $private -and [string]::Equals($text.Trim(),$line.Trim(),[StringComparison]::Ordinal))
                }catch{$matches=$false}
            }
            $envelope=@{schema_version=1;mode=$mode;protocol_valid=$true;invocation_failed=$failed;exit_code=$code;stdout_count=[int][Math]::Min(64,$result.Count);stdout_overflow=($result.Count -gt 64);raw_result=$(if(-not $failed -and $code -eq 0){$line}else{$null});guest_failure=$failure;witness_matches=$matches;private_files=$files}
            $envelope|ConvertTo-Json -Depth 8 -Compress
        } -ErrorAction Stop)
        if($remote.Count -ne 1 -or $remote[0] -isnot [string] -or $remote[0].Length -gt 131072){return $fallback}
        $value=$remote[0]|ConvertFrom-Json
        $names=@($value.PSObject.Properties.Name)
        $allowed=@('schema_version','mode','protocol_valid','invocation_failed','exit_code','stdout_count','stdout_overflow','raw_result','guest_failure','witness_matches','private_files')
        if($names.Count -ne $allowed.Count -or @($names|Where-Object{$_ -notin $allowed}).Count -ne 0 -or ($value.schema_version -isnot [int] -and $value.schema_version -isnot [long]) -or $value.schema_version -ne 1 -or $value.mode -isnot [string] -or $value.mode -cne $Mode -or $value.protocol_valid -isnot [bool] -or $value.protocol_valid -ne $true -or $value.invocation_failed -isnot [bool] -or $value.stdout_overflow -isnot [bool] -or $value.witness_matches -isnot [bool] -or ($value.stdout_count -isnot [int] -and $value.stdout_count -isnot [long]) -or $value.stdout_count -lt 0 -or $value.stdout_count -gt 64){return $fallback}
        if($null -ne $value.exit_code -and (($value.exit_code -isnot [int] -and $value.exit_code -isnot [long]) -or $value.exit_code -lt -2147483648 -or $value.exit_code -gt 2147483647)){return $fallback}
        if($null -ne $value.raw_result -and ($value.raw_result -isnot [string] -or $value.raw_result.Length -gt 65536)){return $fallback}
        if($null -ne $value.guest_failure){
            $failure=$value.guest_failure;$keys=@($failure.PSObject.Properties.Name)
            if($keys.Count -ne 8 -or @($keys|Where-Object{$_ -notin @('schema_version','status','mode','phase','failure_type','native_code','native_code_kind','source_frames')}).Count -ne 0 -or ($failure.schema_version -isnot [int] -and $failure.schema_version -isnot [long]) -or $failure.schema_version -ne 1 -or $failure.status -isnot [string] -or $failure.status -cne 'failed' -or $failure.mode -isnot [string] -or $failure.mode -cne $Mode -or $failure.phase -isnot [string] -or $failure.phase -cnotmatch '^[a-z_]{1,48}$' -or $failure.failure_type -isnot [string] -or $failure.failure_type -cnotmatch '^[A-Za-z]{1,48}$' -or $failure.native_code_kind -isnot [string] -or $failure.native_code_kind -cnotin @('none','winerror','errno','hresult_low16')){return $fallback}
            if($null -eq $failure.native_code){if($failure.native_code_kind -cne 'none'){return $fallback}}
            elseif(($failure.native_code -isnot [int] -and $failure.native_code -isnot [long]) -or $failure.native_code -lt 0 -or $failure.native_code -gt 65535 -or $failure.native_code_kind -ceq 'none'){return $fallback}
            if($failure.source_frames -isnot [array] -or $failure.source_frames.Count -gt 6){return $fallback}
            foreach($frame in $failure.source_frames){
                $keys=@($frame.PSObject.Properties.Name)
                if($keys.Count -ne 2 -or @($keys|Where-Object{$_ -notin @('file','line')}).Count -ne 0 -or $frame.file -isnot [string] -or $frame.file -cnotin @('guest_pending_update.py','test_windows_update_rollback.py','windows_service_acceptance.py','windows_process_identity.py','windows_identity_security.py') -or ($frame.line -isnot [int] -and $frame.line -isnot [long]) -or $frame.line -lt 1 -or $frame.line -gt 20000){return $fallback}
            }
        }
        return $value
    }catch{return $fallback}
}
function Save-PendingPrivateEvidence([string]$Mode,$Envelope) {
    $results=@{}
    $roles=@(
        @{key='failure_witness';remote=('C:\K5GuestWitness\rollback-proof\pending-failure-'+$Mode+'.json');local=('pending-'+$Mode+'-failure-private.json');maximum=4096},
        @{key='setup_log';remote='C:\K5GuestWitness\rollback-proof\pending-setup-private.log';local='pending-setup-private.log';maximum=4194304}
    )
    foreach($role in $roles){
        $note=@{retained=$false};$results[$role.key]=$note;$created=$false;$destination=$null
        try{
            $metadata=$Envelope.private_files.($role.key)
            if($metadata.admitted -isnot [bool] -or $metadata.admitted -ne $true){continue}
            if(($metadata.bytes -isnot [int] -and $metadata.bytes -isnot [long]) -or $metadata.bytes -lt 0 -or $metadata.bytes -gt $role.maximum -or $metadata.sha256 -isnot [string] -or $metadata.sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Private pending metadata differs'}
            $destination=Join-Path (Get-Location).Path $role.local
            if(Test-Path -LiteralPath $destination){throw 'Private pending output already exists'}
            Copy-Item -FromSession $direct -LiteralPath $role.remote -Destination $destination -ErrorAction Stop
            $created=$true;$info=Get-Item -LiteralPath $destination -Force
            if($info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $info.Length -ne $metadata.bytes -or (File-Digest $destination) -cne $metadata.sha256){throw 'Private pending copy differs'}
            $note.retained=$true;$note.bytes=$metadata.bytes;$note.sha256=$metadata.sha256
        }catch{$note.capture_failed=$true}finally{if($created -and -not $note.retained){Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue}}
    }
    return $results
}
"""

STAGE = (
    r"""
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
    + CHECKPOINT_HELPERS
)

PREPARE = r"""
    $pendingRun=Invoke-PendingGuestCheckpoint 'prepare'
    if($pendingRun.protocol_valid -ne $true -or $pendingRun.invocation_failed -ne $false -or $pendingRun.exit_code -ne 0 -or $pendingRun.stdout_count -ne 1 -or $pendingRun.stdout_overflow -ne $false -or $null -eq $pendingRun.raw_result){
        $receipt.pending_upgrade_prepare_failure=@{protocol_valid=$pendingRun.protocol_valid;invocation_failed=$pendingRun.invocation_failed;exit_code=$pendingRun.exit_code;stdout_count=$pendingRun.stdout_count;stdout_overflow=$pendingRun.stdout_overflow;guest_failure=$pendingRun.guest_failure;witness_matches=$pendingRun.witness_matches}
        $receipt.pending_upgrade_prepare_failure.private_files=Save-PendingPrivateEvidence 'prepare' $pendingRun
        throw 'Pending guest upgrade preparation failed'
    }
    $pending=$pendingRun.raw_result|ConvertFrom-Json
    if($pending.schema_version -ne 1 -or $pending.head_sha -cne $ProductHead -or $pending.setup_sha256 -cne $SetupSha256 -or $pending.owned_setup_terminated_after_replacement -ne $true -or $pending.owned_system_actor_held_until_planned_shutdown -ne $true -or $pending.pending_transaction_verified -ne $true){throw 'Pending guest upgrade checkpoint differs'}
    $receipt.pending_upgrade_preboot=$pending
"""

VERIFY = r"""
    $pendingRun=Invoke-PendingGuestCheckpoint 'verify'
    if($pendingRun.protocol_valid -ne $true -or $pendingRun.invocation_failed -ne $false -or $pendingRun.exit_code -ne 0 -or $pendingRun.stdout_count -ne 1 -or $pendingRun.stdout_overflow -ne $false -or $null -eq $pendingRun.raw_result){
        $receipt.pending_upgrade_verify_failure=@{protocol_valid=$pendingRun.protocol_valid;invocation_failed=$pendingRun.invocation_failed;exit_code=$pendingRun.exit_code;stdout_count=$pendingRun.stdout_count;stdout_overflow=$pendingRun.stdout_overflow;guest_failure=$pendingRun.guest_failure;witness_matches=$pendingRun.witness_matches}
        $receipt.pending_upgrade_verify_failure.private_files=Save-PendingPrivateEvidence 'verify' $pendingRun
        throw 'Automatic pending-upgrade boot recovery failed'
    }
    $pendingRecovered=$pendingRun.raw_result|ConvertFrom-Json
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
    controller.write_text(extend_controller(controller.read_text()), encoding="utf-8", newline="\n")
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
        after.get("setup_retry_performed") is False and after.get("hard_reset_performed") is False,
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
        and before["replacement_directory_file_id"] != before["prior_directory_file_id"],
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
    shell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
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
