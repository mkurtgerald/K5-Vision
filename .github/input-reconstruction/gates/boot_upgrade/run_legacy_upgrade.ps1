# Run unchanged historical/current migration tests against a locally reproduced baseline.
param(
 [Parameter(Mandatory=$true)][string]$HistoricalInputs,
 [Parameter(Mandatory=$true)][string]$CurrentInputs,
 [Parameter(Mandatory=$true)][string]$WorkRoot,
 [Parameter(Mandatory=$true)][string]$Python,
 [Parameter(Mandatory=$true)][string]$Caddy,
 [Parameter(Mandatory=$true)][string]$ISCC,
 [Parameter(Mandatory=$true)][string]$CandidateSetup,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$ProductHead,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$SetupSha256,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$LauncherSha256
)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows'){throw 'Disposable Windows compute required'}
$HistoricalInputs=(Resolve-Path -LiteralPath $HistoricalInputs).Path
$CurrentInputs=(Resolve-Path -LiteralPath $CurrentInputs).Path
$WorkRoot=(Resolve-Path -LiteralPath $WorkRoot).Path
$product=Join-Path $CurrentInputs 'source'
$baselineSource=Join-Path $HistoricalInputs 'source'
$baselineBuild=Join-Path $WorkRoot 'baseline-build'
$baselineHead='b21cdfb1bb5b8605c77f7dac0957cc6651bd0bd5'
if((Get-FileHash -LiteralPath $CandidateSetup -Algorithm SHA256).Hash.ToLowerInvariant() -cne $SetupSha256){throw 'Exact candidate identity differs'}
& $Python -I -B (Join-Path $PSScriptRoot 'build_legacy_baseline.py') --historical-inputs $HistoricalInputs --current-inputs $CurrentInputs --output $baselineBuild --caddy $Caddy
if($LASTEXITCODE -ne 0){throw 'Original historical baseline build failed'}
$compiler=Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
if(-not(Test-Path -LiteralPath $compiler -PathType Leaf)){throw 'Native C# compiler unavailable'}
$source=Join-Path $baselineSource 'windows/desktop/K5Vision.cs'
$identity=Join-Path $baselineBuild 'PayloadIdentity.generated.cs'
$launcher=Join-Path $baselineBuild 'payload/K5Vision.exe'
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /warn:4 /warnaserror+ /codepage:65001 /reference:System.dll /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Windows.Forms.dll /reference:System.Web.Extensions.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll ('/out:'+$launcher) $source $identity
if($LASTEXITCODE -ne 0){throw 'Native historical supervisor compilation failed'}
$baselineLauncherSha=(Get-FileHash -LiteralPath $launcher -Algorithm SHA256).Hash.ToLowerInvariant()
$installer=Join-Path $baselineBuild 'installer'
New-Item -ItemType Directory -Path $installer -ErrorAction Stop|Out-Null
$payload=Join-Path $baselineBuild 'payload'
$configuration=Join-Path $baselineSource 'windows/desktop/K5Vision.iss'
$messages=@(& $ISCC ('/DPayloadRoot='+$payload) ('/DOutputRoot='+$installer) ('/DLauncherSha='+$baselineLauncherSha) $configuration 2>&1|ForEach-Object{$_.ToString()})
$exit=$LASTEXITCODE
if($exit -ne 0 -or @($messages|Where-Object{$_ -match '^Compiler engine version: Inno Setup 6\.4\.3(?:\s|$)'}).Count -ne 1){throw 'Historical installer compile failed or engine changed'}
$baselineSetup=Join-Path $installer 'K5VisionSetup.exe'
if(-not(Test-Path -LiteralPath $baselineSetup -PathType Leaf)){throw 'Historical baseline installer unavailable'}
$baselineSetupSha=(Get-FileHash -LiteralPath $baselineSetup -Algorithm SHA256).Hash.ToLowerInvariant()
$env:K5_DESKTOP_BASELINE_HEAD_SHA=$baselineHead
$env:K5_DESKTOP_BASELINE_SETUP=$baselineSetup
$env:K5_DESKTOP_BASELINE_SETUP_SHA256=$baselineSetupSha
$env:K5_DESKTOP_BASELINE_LAUNCHER_SHA256=$baselineLauncherSha
$env:K5_DESKTOP_HEAD_SHA=$ProductHead
$env:K5_DESKTOP_SETUP=$CandidateSetup
$env:K5_DESKTOP_SETUP_SHA256=$SetupSha256
$env:K5_DESKTOP_LAUNCHER_SHA256=$LauncherSha256
$env:K5_OPERATOR_BROWSER_ACCEPTANCE='1'
$env:K5_OPERATOR_BROWSER_CHANNEL='msedge'
$report=Join-Path $WorkRoot 'desktop-upgrade-windows.xml'
Push-Location -LiteralPath $product
try {
 & $Python -I -B -m pytest tests/integration/test_windows_desktop_upgrade.py -o addopts= --no-cov -s --tb=short -o faulthandler_timeout=180 ('--junitxml='+$report)
 if($LASTEXITCODE -ne 0){throw 'Actual cross-revision migration failed'}
 $copy=[xml](Get-Content -LiteralPath legacy-native-copy-windows.xml -Raw)
 $suites=@($copy.testsuites.testsuite);$cases=@($suites.testcase)
 if($suites.Count -ne 1 -or $cases.Count -ne 1 -or $suites[0].tests -cne '1' -or $suites[0].errors -cne '0' -or $suites[0].failures -cne '0' -or $suites[0].skipped -cne '0' -or $cases[0].name -cne 'test_native_migration_copy_windows_actual_security_and_io' -or $null -ne $cases[0].failure -or $null -ne $cases[0].error -or $null -ne $cases[0].skipped){throw 'Actual native copy must pass without skips'}
 & $Python -I -B scripts/verify_windows_legacy_migration_receipt.py --junit $report --baseline-head $baselineHead --head-sha $ProductHead --installer-sha256 $SetupSha256 --baseline-installer-sha256 $baselineSetupSha > (Join-Path $WorkRoot 'legacy-migration-receipt.json')
 if($LASTEXITCODE -ne 0){throw 'Native legacy receipt refused'}
 Copy-Item -LiteralPath legacy-native-copy-windows.xml -Destination (Join-Path $WorkRoot 'legacy-native-copy-windows.xml') -ErrorAction Stop
} finally {Pop-Location}
@{schema_version=1; source_head=$ProductHead; setup_sha256=$SetupSha256; baseline_head=$baselineHead; baseline_setup_sha256=$baselineSetupSha; baseline_launcher_sha256=$baselineLauncherSha; original_historical_source_modified=$false; local_transport_only=$true; scope='native-legacy-migration-and-manual-reversal'; product_qualification=$false; run_id=$env:GITHUB_RUN_ID; run_attempt=$env:GITHUB_RUN_ATTEMPT; controller_sha=$env:GITHUB_SHA}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $WorkRoot 'private-legacy-provenance.json') -Encoding utf8
