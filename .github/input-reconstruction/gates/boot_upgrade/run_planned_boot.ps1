# Private transport and finite setup diagnostics; all native controls,
# recording assertions, audit boundaries and original deadlines are retained.
param(
 [Parameter(Mandatory=$true)][string]$QaRoot,
 [Parameter(Mandatory=$true)][string]$WorkRoot,
 [Parameter(Mandatory=$true)][string]$SetupPath,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$ProductHead,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$SetupSha256,
 [Parameter(Mandatory=$true)][string]$Python,
 [Parameter(Mandatory=$true)][string]$MediaMTX,
 [Parameter(Mandatory=$true)][string]$FFmpeg,
 [Parameter(Mandatory=$true)][string]$FFprobe
)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows'){throw 'Disposable Windows compute required'}
$env:K5_GUEST_PRODUCT_HEAD=$ProductHead
$env:K5_GUEST_SETUP_SHA256=$SetupSha256
$env:K5_GUEST_REBOOT_OPERATION='planned-shutdown-start'
$env:K5_GUEST_BOOTSTRAP_OBSERVATION='false'
$env:K5_MEDIAMTX_DONOR_EXE=$MediaMTX
$env:K5_DONOR_FFMPEG=$FFmpeg
$env:K5_DONOR_FFPROBE=$FFprobe
$QaRoot=(Resolve-Path -LiteralPath $QaRoot).Path
$WorkRoot=(Resolve-Path -LiteralPath $WorkRoot).Path
Push-Location -LiteralPath $WorkRoot
try {
New-Item -ItemType Directory -Path guest-native-build -ErrorAction Stop | Out-Null
foreach($name in @('probe_windows_guest_recording.ps1','windows_guest_witness.ps1','windows_guest_bootstrap.cs','windows_guest_bootstrap_controls.cs','windows_guest_boot_sequence_controls.ps1','windows_guest_logon_identity_controls.ps1')) {
 $source=Join-Path $QaRoot $name
 if((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'QA source alias refused'}
 Copy-Item -LiteralPath $source -Destination (Join-Path 'guest-native-build' $name) -ErrorAction Stop
}
$sourceHashes=@{}
foreach ($file in Get-ChildItem -LiteralPath guest-native-build -File) {
  $sourceHashes[$file.Name]=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($file.Extension -eq '.ps1') {
    $tokens=$null; $errors=$null
    [Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors) | Out-Null
    if (@($errors).Count) { throw 'Guest controller source did not parse' }
  }
}
if ($sourceHashes['probe_windows_guest_recording.ps1'] -ne '31bfe2b1b1be7f5b7a90dbbe2825b1d442bdf15cc11857119ab9895c3e4071b9') { throw 'Native guest controller Git blob differs' }
if ($sourceHashes['windows_guest_witness.ps1'] -ne 'd45055119637a5fb5a2849e8ba4871b2012875e33d79d639f79355a9c9a9b419') { throw 'Native guest witness Git blob differs' }
if ($sourceHashes['windows_guest_bootstrap.cs'] -ne 'b8ef1a885d876d0a66833b3350221bd66794f972843e418815628278b9163909' -or
    $sourceHashes['windows_guest_bootstrap_controls.cs'] -ne '4757e92ab04d387d9d04f0572949c1224dbfa2f25222cb5680290577ec30c837') { throw 'Guest GUI bootstrap controls source differs' }
if ($sourceHashes['windows_guest_boot_sequence_controls.ps1'] -ne '84204b182165214c3cf46558ff812c87892b6213a0529d7641a2ea3606cb48c0') { throw 'Native boot sequence controls source differs' }
if ($sourceHashes['windows_guest_logon_identity_controls.ps1'] -ne '7cdaac46bfb21e52a0fe717683adc52f3192ccf860d7cc2561acfbb89482f1fb') { throw 'Native logon identity controls source differs' }
$compiler=Join-Path $env:SYSTEMROOT 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$buildRoot=(Resolve-Path -LiteralPath guest-native-build).Path
$helperSource=(Get-Item -LiteralPath (Join-Path $buildRoot 'windows_guest_bootstrap.cs')).FullName
$helperOutput=Join-Path $buildRoot 'windows_guest_bootstrap.exe'
$compileArguments=@('/nologo','/target:winexe','/platform:x64','/optimize+',
  '/r:System.Core.dll','/r:System.Web.Extensions.dll','/r:System.ServiceProcess.dll',
  ('/out:'+$helperOutput),$helperSource)
& $compiler @compileArguments
if ($LASTEXITCODE -ne 0) { throw 'Native Framework guest GUI bootstrap did not compile' }
$controlsOutput=Join-Path $buildRoot 'windows_guest_bootstrap_controls.exe'
$controlsArguments=@('/nologo','/target:exe','/platform:x64','/optimize+',
  '/r:System.Core.dll','/r:System.Web.Extensions.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll',
  ('/out:'+$controlsOutput),(Join-Path $buildRoot 'windows_guest_bootstrap_controls.cs'))
& $compiler @controlsArguments
if ($LASTEXITCODE -ne 0) { throw 'Native Framework GUI controls regression did not compile' }
& $controlsOutput $helperOutput
if ($LASTEXITCODE -ne 0) { throw 'Native GUI readiness or diagnostic privacy regression failed' }
# Test only the QA helper's TOTP codec, using a public RFC seed and an
# independent Python standard-library result before any guest download.
@'
import base64, hashlib, hmac, struct, time
key=base64.b32decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
digest=hmac.new(key,struct.pack('>Q',int(time.time())//30),hashlib.sha1).digest()
offset=digest[-1]&15
print(f'{(struct.unpack(">I",digest[offset:offset+4])[0]&0x7fffffff)%1000000:06d}')
'@ | Set-Content -LiteralPath guest-native-build/totp-reference.py -Encoding ascii
@'
param([string]$Assembly)
$ErrorActionPreference='Stop'
$loaded=[Reflection.Assembly]::LoadFile($Assembly)
$type=$loaded.GetType('WindowsGuestBootstrap',$true)
$method=$type.GetMethod('Totp',[Reflection.BindingFlags]'Static,NonPublic')
$method.Invoke($null,@('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'))
'@ | Set-Content -LiteralPath guest-native-build/totp-native.ps1 -Encoding ascii
$before=(& $Python guest-native-build/totp-reference.py).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Public TOTP reference unavailable' }
$actual=(& (Join-Path $env:SYSTEMROOT 'System32/WindowsPowerShell/v1.0/powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File guest-native-build/totp-native.ps1 -Assembly (Resolve-Path guest-native-build/windows_guest_bootstrap.exe).Path).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Compiled QA TOTP codec did not run' }
$after=(& $Python guest-native-build/totp-reference.py).Trim()
if ($LASTEXITCODE -ne 0 -or $actual -notin @($before,$after)) { throw 'Compiled QA TOTP codec disagreed with independent reference' }
# Compile the exact literal native witness class and exercise its ABI,
# refusal controls and actual same-boot x64/build26100 read before a VM.
# The paired host reads never claim an actual guest reboot.
$counterOutput=& (Join-Path $env:SYSTEMROOT 'System32/WindowsPowerShell/v1.0/powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $buildRoot 'windows_guest_boot_sequence_controls.ps1') -Source (Join-Path $buildRoot 'windows_guest_witness.ps1')
if ($LASTEXITCODE -ne 0) { throw 'Native boot sequence ABI or read controls failed' }
$counter=$counterOutput | ConvertFrom-Json
if ($counter.schema_version -ne 1 -or $counter.diagnostic_only -ne $true -or $counter.product_qualification -ne $false -or
    $counter.native_same_boot_read_observed -ne $true -or $counter.actual_guest_reboot_observed -ne $false -or
    $counter.contract_controls_passed -ne 34 -or $counter.source_sha256 -ne $sourceHashes['windows_guest_witness.ps1'] -or
    $counter.vendor_wdk_header_sha256 -ne '2d82908d3c5cfda7214a1d299dc730fd4863c090df7d146a62b0f7fb080320f7' -or
    $counter.vendor_sdk_mapping_header_sha256 -ne '832f26c59686cf6864da83681f97fc6fee3a7006399c48efa777d4330a499efb') { throw 'Native boot read controls receipt differs' }
$counterOutput
# Exercise actual helpers and the host census validator in native PS5
# with fixed fake events before downloading or starting any VM.
$logonOutput=& (Join-Path $env:SYSTEMROOT 'System32/WindowsPowerShell/v1.0/powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $buildRoot 'windows_guest_logon_identity_controls.ps1') -Source (Join-Path $buildRoot 'windows_guest_witness.ps1') -ExpectedSourceSha256 $sourceHashes['windows_guest_witness.ps1'] -ControllerSource (Join-Path $buildRoot 'probe_windows_guest_recording.ps1') -ExpectedControllerSha256 $sourceHashes['probe_windows_guest_recording.ps1']
if ($LASTEXITCODE -ne 0) { throw 'Native logon identity controls failed' }
$logon=$logonOutput | ConvertFrom-Json
if ($logon.schema_version -ne 1 -or $logon.diagnostic_only -ne $true -or $logon.product_qualification -ne $false -or
    $logon.windows_powershell_major -ne 5 -or $logon.edition -cne 'Desktop' -or $logon.source_sha256 -cne $sourceHashes['windows_guest_witness.ps1'] -or
    $logon.contract_controls_passed -ne 165 -or $logon.namespace_cases -ne 6 -or $logon.invalid_sid_cases -ne 8 -or
    $logon.reserved_os_classification_cases -ne 92 -or $logon.host_census_cases -ne 46 -or
    $logon.controller_source_sha256 -cne $sourceHashes['probe_windows_guest_recording.ps1'] -or
    $logon.actual_boot_actor_observed -ne $false -or $logon.human_or_unclassified_interactive_refusals_preserved -ne $true -or
    $logon.planned_reserved_os_type2_classification_controls_passed -ne $true -or $logon.hard_reset_exemption_enabled -ne $false) { throw 'Native logon identity controls receipt differs' }
$logonOutput
$sourceHashes['windows_guest_bootstrap.exe']=(Get-FileHash -LiteralPath guest-native-build/windows_guest_bootstrap.exe -Algorithm SHA256).Hash.ToLowerInvariant()
@{schema_version=1; diagnostic_only=$true; product_qualification=$false; harness_head=$env:GITHUB_SHA;
  product_head=$env:K5_GUEST_PRODUCT_HEAD; installer_sha256=$env:K5_GUEST_SETUP_SHA256;
  image_sha256='2d175924c8e647969a82e36f931b22397108bd94a030e0e947b7e66e47e0be9a';
  source_hashes=$sourceHashes; native_boot_sequence_read=$counter; native_logon_identity_controls=$logon; reboot_operation=$env:K5_GUEST_REBOOT_OPERATION; run_id=$env:GITHUB_RUN_ID; run_attempt=$env:GITHUB_RUN_ATTEMPT} |
  ConvertTo-Json -Depth 5 | Set-Content -LiteralPath windows-guest-recording-provenance.json -Encoding utf8

$ErrorActionPreference='Stop'
$controller=(Resolve-Path guest-native-build/probe_windows_guest_recording.ps1).Path
$setup=(Resolve-Path -LiteralPath $SetupPath).Path
if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SetupSha256) { throw 'Supplied private installer identity differs' }
$helper=(Resolve-Path guest-native-build/windows_guest_bootstrap.exe).Path
$observationArguments=@()
if ($env:K5_GUEST_BOOTSTRAP_OBSERVATION -eq 'true') { $observationArguments=@('-BootstrapObservation') }
& (Join-Path $env:SYSTEMROOT 'System32/WindowsPowerShell/v1.0/powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $controller -SetupPath $setup -ProductHead $env:K5_GUEST_PRODUCT_HEAD -SetupSha256 $env:K5_GUEST_SETUP_SHA256 -BootstrapExe $helper -MediaMTX $env:K5_MEDIAMTX_DONOR_EXE -FFmpeg $env:K5_DONOR_FFMPEG -FFprobe $env:K5_DONOR_FFPROBE -RebootOperation $env:K5_GUEST_REBOOT_OPERATION @observationArguments |
  Tee-Object -FilePath windows-guest-recording.json
if ($LASTEXITCODE -ne 0) { throw 'Guest recording diagnostic could not retire its exact resources' }
$evidence=Get-Content -LiteralPath windows-guest-recording.json -Raw | ConvertFrom-Json
if ($evidence.schema_version -ne 1 -or $evidence.diagnostic_only -ne $true -or
    $evidence.product_qualification -ne $false -or $evidence.cleanup_complete -ne $true -or
    $evidence.github_credentials_entered_guest -ne $false -or
    $evidence.product_head -ne $env:K5_GUEST_PRODUCT_HEAD -or
    $evidence.installer_sha256 -ne $env:K5_GUEST_SETUP_SHA256 -or
    $evidence.reboot_operation -cne $env:K5_GUEST_REBOOT_OPERATION) { throw 'Guest recording diagnostic scope differs' }
if ($env:K5_GUEST_BOOTSTRAP_OBSERVATION -ne 'true') {
  if($evidence.outcome -cne 'installer_guest_recording_observed' -or $evidence.actual_guest_boot -ne $true -or $null -eq $evidence.reboot_witness){throw 'Guest recording witness unavailable; inspect private failure receipt'}
  $tokens=$null; $errors=$null
  $controllerAst=[Management.Automation.Language.Parser]::ParseFile($controller,[ref]$tokens,[ref]$errors)
  $censusHelper=@($controllerAst.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Assert-GuestLogonCensus'},$true))
  if (@($errors).Count -ne 0 -or $censusHelper.Count -ne 1) { throw 'Host logon census validator unavailable' }
  . ([scriptblock]::Create($censusHelper[0].Extent.Text))
  Assert-GuestLogonCensus $evidence.reboot_witness ($env:K5_GUEST_REBOOT_OPERATION -ceq 'planned-shutdown-start')
  if ($evidence.reboot_operation_executed -ne $true) { throw 'Requested owned reboot operation was not observed' }
  if ($env:K5_GUEST_REBOOT_OPERATION -ceq 'planned-shutdown-start') {
    if ($evidence.proof_scope -cne 'planned-shutdown-start-recording' -or
        $evidence.planned_shutdown_off_observed -ne $true -or $evidence.planned_start_running_observed -ne $true -or
        $evidence.planned_shutdown_elapsed_ms -lt 0 -or $evidence.planned_shutdown_elapsed_ms -ge 40000 -or
        $evidence.planned_start_elapsed_ms -lt 0 -or $evidence.planned_start_elapsed_ms -ge 40000 -or
        $evidence.planned_native_config_custody_controls_passed -ne $true -or $evidence.planned_native_config_custody_control_count -ne 10 -or
        $evidence.planned_final_off_boundary_verified -ne $true -or $evidence.planned_boundary_dismounted_before_start -ne $true -or
        $evidence.planned_boundary_elapsed_ms -lt 0 -or $evidence.planned_boundary_elapsed_ms -ge 40000 -or
        $evidence.planned_final_off_checkpoint_sha256 -cnotmatch '^[a-f0-9]{64}$' -or
        $evidence.reboot_witness.planned_final_off_checkpoint_sha256 -cne $evidence.planned_final_off_checkpoint_sha256 -or
        $evidence.reboot_witness.security_final_off_checkpoint_retained -ne $true -or
        $evidence.reboot_witness.security_original_checkpoint_retained -ne $true -or
        $evidence.reboot_witness.security_all_post_off_shutdown_loss_policy_and_human_or_unclassified_interactive_events_refused -ne $true) { throw 'Planned shutdown/start identity or operation bounds differ' }
  } elseif ($evidence.proof_scope -cne 'hard-reset-recording') { throw 'Hard-reset proof scope differs' }
}
if ($env:K5_GUEST_BOOTSTRAP_OBSERVATION -eq 'true') {
  if ($evidence.bootstrap_observation_only -ne $true -or
      $evidence.outcome -ne 'guest_initialization_diagnostic_observed' -or
      $evidence.stage -ne 'bootstrap_observation' -or $evidence.bootstrap_observation_limit_seconds -ne 240 -or
      $evidence.actual_guest_boot -ne $false -or $evidence.recording_after_reboot_before_login -ne $false -or
      $evidence.recording_after_actual_signout -ne $false -or $evidence.retained_media_decoded -ne $false -or
      $evidence.postboot_prelogin_media_decoded -ne $false -or
      $null -eq $evidence.original_image_setup_state -or $null -eq $evidence.bootstrap_observation_live -or
      $evidence.bootstrap_observation_offline.read_only_mount -ne $true -or
      $evidence.bootstrap_observation_offline.setup_state.hives_unloaded -ne $true) {
    throw 'Initialization diagnostic is incomplete or attempted qualification'
  }
} elseif ($evidence.bootstrap_observation_only -ne $false -or
    $evidence.outcome -ne 'installer_guest_recording_observed' -or
    $evidence.actual_guest_boot -ne $true -or
    $evidence.recording_after_reboot_before_login -ne $true -or
    $evidence.recording_after_actual_signout -ne $true -or
    $evidence.retained_media_decoded -ne $true -or $evidence.postboot_prelogin_media_decoded -ne $true -or
    $evidence.reboot_witness.startup_audit_4608_verified -ne $true -or
    $evidence.reboot_witness.security_audit_checkpoint_retained -ne $true -or
    $evidence.reboot_witness.security_no_clear_reset_wrap -ne $true -or
    $evidence.reboot_witness.security_policy_coverage_verified -ne $true -or
    $evidence.reboot_witness.security_tail_stable -ne $true -or
    $evidence.reboot_witness.postboot_clip_created_after_system_inventory -ne $true) { throw 'Actual guest recording criteria remain unobserved' }


$receipt=@{
 schema_version=1; scope='planned-shutdown-start-recording'; source_head=$ProductHead;
 setup_sha256=$SetupSha256; controller_sha=$env:GITHUB_SHA; run_id=$env:GITHUB_RUN_ID; run_attempt=$env:GITHUB_RUN_ATTEMPT;
 actual_guest_boot=$true; recording_after_reboot_before_login=$true; recording_after_actual_signout=$true;
 retained_media_decoded=$true; postboot_prelogin_media_decoded=$true;
 hard_reset_qualified=$false; product_qualification=$false;
 raw_proof_sha256=(Get-FileHash -LiteralPath windows-guest-recording.json -Algorithm SHA256).Hash.ToLowerInvariant()
}
$receipt|ConvertTo-Json -Depth 6|Set-Content -LiteralPath guest-qualified-receipt.json -Encoding utf8
} finally { Pop-Location }
