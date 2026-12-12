# Test-only companion of the pinned actual Hyper-V boot fixture.
# This runs after all original reboot/sign-out intervals were sealed.
function Invoke-OwnedPositiveNativeTime {
    param(
        [Parameter(Mandatory=$true)]$Session,
        [Parameter(Mandatory=$true)][guid]$OwnedVmId,
        [Parameter(Mandatory=$true)][string]$Root,
        [Parameter(Mandatory=$true)][string]$HostAddress,
        [Parameter(Mandatory=$true)][string]$GuestAddress,
        [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$Head,
        [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$SetupSha,
        [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$LauncherSha,
        [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSha,
        [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9-]{36}$')][string]$BootId,
        [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9-]{36}$')][string]$Transfer,
        [Parameter(Mandatory=$true)][string]$Python,
        [Parameter(Mandatory=$true)][string]$GuardSource,
        [Parameter(Mandatory=$true)][string]$ToolsRoot
    )
    $ErrorActionPreference='Stop'
    if($env:GITHUB_ACTIONS -cne 'true' -or $env:GITHUB_REPOSITORY -cne 'mkurtgerald/K5-Vision' -or $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'Actual owned Windows host required'}
    if((Owned-VM).Id -ne $OwnedVmId -or [string](Owned-VM).State -cne 'Running'){throw 'Positive time guest ownership refused'}
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $positive=Join-Path $Root 'positive-native-time'
    $null=Private-Directory $positive
    $profile=Join-Path $positive 'host-profile'
    $null=Private-Directory $profile
    $hostReceipt=Join-Path $positive 'host-reference.json'
    $hostWorker=Join-Path $ToolsRoot 'positive_ntp_host.py'
    $guestWorker=Join-Path $ToolsRoot 'positive_ntp_guest.py'
    $manifest=Get-Content -LiteralPath (Join-Path $ToolsRoot 'positive-ntp-tools.json') -Raw|ConvertFrom-Json
    foreach($name in @('positive_ntp_host.py','positive_ntp_guest.py')){
        $entry=$manifest.files.$name;$path=Join-Path $ToolsRoot $name
        if($null -eq $entry -or ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or (Get-Item -LiteralPath $path).Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.sha256){throw 'Pinned positive time component differs'}
    }

    # Fixed private evidence survives disposal of the owned temporary VM tree.
    # Nothing from these files is printed or merged into a public receipt.
    function Save-PositiveTimePrivate {
        param(
            [ValidateSet('positive-ntp-host-start-private.log','positive-ntp-host-stdout-private.log','positive-ntp-host-stderr-private.log','positive-ntp-host-reference-private.json','positive-ntp-host-restoration-private.json','positive-ntp-guest-result-private.json','positive-ntp-failure-private.json')][string]$Name,
            [byte[]]$Bytes
        )
        $stream=$null
        try {
            if($null -eq $Bytes -or $Bytes.Length -gt 65536){return}
            $location=Get-Location
            if($location.Provider.Name -cne 'FileSystem'){return}
            $directory=[IO.Path]::GetFullPath($location.Path)
            $temporary=[IO.Path]::GetFullPath($Root).TrimEnd([char[]]@('\','/'))+[IO.Path]::DirectorySeparatorChar
            if(($directory+[IO.Path]::DirectorySeparatorChar).StartsWith($temporary,[StringComparison]::OrdinalIgnoreCase)){return}
            $parent=$directory
            while($null -ne $parent -and $parent.Length -gt 0){
                $info=Get-Item -LiteralPath $parent -Force -ErrorAction Stop
                if(-not $info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return}
                $parent=[IO.Path]::GetDirectoryName($parent)
            }
            $destination=Join-Path $directory $Name
            $stream=[IO.FileStream]::new($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
            $stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true);$stream.Dispose();$stream=$null
            $info=Get-Item -LiteralPath $destination -Force -ErrorAction Stop
            if($info.Length -ne $Bytes.Length -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return}
            $sha=[Security.Cryptography.SHA256]::Create()
            try {$expected=[BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
            if((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected){return}
        } catch {
            # Diagnostic I/O never replaces the existing acceptance failure.
        } finally {if($null -ne $stream){$stream.Dispose()}}
    }
    function Save-PositiveTimePrivateSource([string]$Name,[string]$Path) {
        try {
            if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){return}
            $info=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if($info.Length -gt 65536 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return}
            Save-PositiveTimePrivate $Name ([IO.File]::ReadAllBytes($Path))
        } catch {}
    }
    $firewall='K5PositiveNtp-'+$Transfer
    $process=$null;$job=$null;$guest=$null;$hostProof=$null;$ruleCreated=$false
    $processExited=$false;$firewallRemoved=$false;$failed=$false
    $diagnosticPhase='host_start';$diagnosticFailure=$null;$hostErrors=$null;$hostTail=$null;$rawReady=$null;$rawGuest=$null;$ready=$null
    try {
        if(@(Get-NetFirewallRule -Name $firewall -ErrorAction SilentlyContinue).Count -ne 0){throw 'Positive time firewall name already exists'}
        New-NetFirewallRule -Name $firewall -DisplayName $firewall -Direction Inbound -Action Allow -Protocol UDP -LocalAddress $HostAddress -RemoteAddress $GuestAddress -LocalPort 123 -Program $Python|Out-Null
        $ruleCreated=$true
        $arguments=@($hostWorker,'--host',$HostAddress,'--guest',$GuestAddress,'--guard',$GuardSource,'--profile',$profile,'--receipt',$hostReceipt)
        foreach($argument in $arguments){if($argument.Contains('"') -or $argument.Contains([char]13) -or $argument.Contains([char]10) -or $argument.EndsWith('\')){throw 'Positive time native argument refused'}}
        $info=[Diagnostics.ProcessStartInfo]::new($Python, (($arguments|ForEach-Object{'"'+$_+'"'}) -join ' '))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true
        $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        # These opt-ins authorize the existing guard on this ACTUAL hosted
        # host. No GitHub identity or runner metadata is created or replaced.
        $info.EnvironmentVariables['K5_NATIVE_TIME_ACCEPTANCE']='1'
        $info.EnvironmentVariables['K5_VM_CLOCK_ACCEPTANCE']='1'
        $process=[Diagnostics.Process]::Start($info)
        $hostErrors=$process.StandardError.ReadToEndAsync()
        $ready=$process.StandardOutput.ReadLineAsync()
        if(-not $ready.Wait(20000)){throw [TimeoutException]::new('Positive host reference readiness deadline')}
        $rawReady=$ready.GetAwaiter().GetResult()
        if($null -eq $rawReady -or $rawReady.Length -gt 256 -or ($rawReady|ConvertFrom-Json).server_ready -ne $true){throw 'Positive host reference unavailable'}
        $hostTail=$process.StandardOutput.ReadToEndAsync()
        $diagnosticPhase='guest_stage'
        $guestScript='C:\K5GuestWitness\positive_ntp_guest.py'
        $guestConfig='C:\K5GuestWitness\positive-clock-config.json'
        $guestProfile='C:\K5GuestWitness\positive-clock-profile'
        $guestReceipt='C:\K5GuestWitness\positive-clock-receipt.json'
        Invoke-Command -Session $Session -ScriptBlock {
            foreach($path in @('C:\K5GuestWitness\positive_ntp_guest.py','C:\K5GuestWitness\positive-clock-config.json','C:\K5GuestWitness\positive-clock-profile','C:\K5GuestWitness\positive-clock-receipt.json')){
                if(Test-Path -LiteralPath $path){throw 'Positive guest fixture already exists'}
            }
        } -ErrorAction Stop
        Copy-Item -LiteralPath $guestWorker -Destination $guestScript -ToSession $Session -ErrorAction Stop
        $configuration=@{
            schema_version=1;head_sha=$Head;setup_sha256=$SetupSha;launcher_sha256=$LauncherSha;
            payload_manifest_sha256=$ManifestSha;guest_boot_id=$BootId;peer=$HostAddress;
            profile=$guestProfile;receipt=$guestReceipt;nonce=$Transfer.Replace('-','')
        }|ConvertTo-Json -Compress
        $job=Invoke-Command -Session $Session -AsJob -ScriptBlock {
            param($Configuration,$ExpectedWorker)
            $ErrorActionPreference='Stop'
            $script='C:\K5GuestWitness\positive_ntp_guest.py'
            $config='C:\K5GuestWitness\positive-clock-config.json'
            $profile='C:\K5GuestWitness\positive-clock-profile'
            $receipt='C:\K5GuestWitness\positive-clock-receipt.json'
            $keyPath='SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
            $values=@();$services=@();$result=$null;$primaryFailed=$false;$sourcesRestored=$false;$servicesRestored=$false;$snapshotReady=$false
            $guestPhase='worker_admission';$guestFailureType='none';$exit=$null
            function Read-Values {
                $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($keyPath)
                try {
                    foreach($name in @('Type','NtpServer')){
                        $present=$key.GetValueNames() -contains $name
                        $value=if($present){$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}
                        $kind=if($present){[int]$key.GetValueKind($name)}else{0}
                        if($present -and ($value -isnot [string] -or $value.Length -gt 4096 -or $kind -notin @(1,2))){throw 'Original guest time source representation refused'}
                        @{name=$name;present=$present;value=$value;kind=$kind}
                    }
                } finally {$key.Dispose()}
            }
            try {
                if((Get-FileHash -LiteralPath $script -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedWorker){throw 'Positive guest worker changed'}
                $guestPhase='snapshot_sources'
                $values=@(Read-Values)
                $guestPhase='snapshot_services'
                foreach($name in @('W32Time','vmictimesync')){
                    $service=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'")
                    if($null -ne $service){
                        if($service.State -notin @('Running','Stopped') -or $service.StartMode -notin @('Auto','Manual','Disabled')){throw 'Unstable original guest time service'}
                        $serviceKey=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\'+$name)
                        try {$delayedPresent=$serviceKey.GetValueNames() -contains 'DelayedAutoStart';$delayed=if($delayedPresent){$serviceKey.GetValue('DelayedAutoStart')}else{$null};if($delayedPresent -and ($serviceKey.GetValueKind('DelayedAutoStart') -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $delayed -notin @(0,1))){throw 'Original delayed service state refused'}}finally{$serviceKey.Dispose()}
                        $services+=@{name=$name;state=$service.State;mode=$service.StartMode;delayed_present=$delayedPresent;delayed=$delayed}
                    }
                }
                if(@($services|Where-Object{$_.name -ceq 'W32Time'}).Count -ne 1){throw 'Guest Windows Time unavailable'}
                $snapshotReady=$true
                $guestPhase='stop_services'
                foreach($service in $services){
                    Stop-Service -Name $service.name -Force -ErrorAction Stop
                    (Get-Service -Name $service.name).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(10))
                    if($service.name -ceq 'vmictimesync'){Set-Service -Name $service.name -StartupType Disabled}
                }
                # The installed guest helper creates its own fresh profile
                # through production _private_directory admission.
                [IO.File]::WriteAllText($config,$Configuration,[Text.UTF8Encoding]::new($false))
                $python=Join-Path $env:ProgramFiles 'K5 Vision\runtime\python.exe'
                $guestPhase='native_worker'
                $output=& $python -I -B $script $config 2>$null
                $exit=$LASTEXITCODE
                $raw=($output -join [Environment]::NewLine)
                if($raw.Length -gt 8192){throw 'Positive guest output exceeds bound'}
                $guestPhase='parse_worker'
                $result=$raw|ConvertFrom-Json
                if($exit -ne 0 -or $result.passed -ne $true){$primaryFailed=$true}
            } catch {$primaryFailed=$true;$guestFailureType=$_.Exception.GetType().Name;if($guestFailureType -notin @('RuntimeException','MethodInvocationException','InvalidOperationException','TimeoutException','ArgumentException','RemoteException','IOException','UnauthorizedAccessException','Win32Exception')){$guestFailureType='other'}}
            finally {
                if($snapshotReady){
                try {
                    Stop-Service -Name W32Time -Force -ErrorAction Stop
                    (Get-Service W32Time).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(10))
                    $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($keyPath,$true)
                    try {foreach($value in $values){if($value.present){$key.SetValue($value.name,$value.value,[Microsoft.Win32.RegistryValueKind]$value.kind)}else{$key.DeleteValue($value.name,$false)}}}finally{$key.Dispose()}
                    $currentValues=@(Read-Values);$sourcesRestored=$currentValues.Count -eq $values.Count
                    foreach($value in $values){$current=@($currentValues|Where-Object{$_.name -ceq $value.name});if($current.Count -ne 1 -or $current[0].present -ne $value.present -or $current[0].kind -ne $value.kind -or $current[0].value -cne $value.value){$sourcesRestored=$false}}
                } catch {$sourcesRestored=$false}
                try {
                    foreach($service in $services){
                        Stop-Service -Name $service.name -Force -ErrorAction Stop
                        (Get-Service -Name $service.name).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(10))
                        $mode=@{Auto='Automatic';Manual='Manual';Disabled='Disabled'}[$service.mode]
                        Set-Service -Name $service.name -StartupType $mode
                        $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\'+$service.name,$true)
                        try {if($service.delayed_present){$key.SetValue('DelayedAutoStart',$service.delayed,[Microsoft.Win32.RegistryValueKind]::DWord)}else{$key.DeleteValue('DelayedAutoStart',$false)}}finally{$key.Dispose()}
                        if($service.state -ceq 'Running'){Start-Service -Name $service.name;(Get-Service $service.name).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(10))}
                    }
                    $servicesRestored=$true
                    foreach($service in $services){
                        $current=Get-CimInstance Win32_Service -Filter ("Name='"+$service.name+"'")
                        if($current.State -cne $service.state -or $current.StartMode -cne $service.mode){$servicesRestored=$false}
                        $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\'+$service.name)
                        try {if(($key.GetValueNames() -contains 'DelayedAutoStart') -ne $service.delayed_present -or ($service.delayed_present -and ($key.GetValueKind('DelayedAutoStart') -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $key.GetValue('DelayedAutoStart') -ne $service.delayed))){$servicesRestored=$false}}finally{$key.Dispose()}
                    }
                } catch {$servicesRestored=$false}
                }
                foreach($path in @($profile,$config,$script,$receipt)){
                    try {if(Test-Path -LiteralPath $path){if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Positive guest cleanup alias'};Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop}}
                    catch {$servicesRestored=$false}
                }
            }
            if($null -eq $result){$result=[pscustomobject]@{passed=$false;code='guest_component_unavailable'}}
            $result|Add-Member -NotePropertyName guest_sources_restored -NotePropertyValue $sourcesRestored
            $result|Add-Member -NotePropertyName guest_services_restored -NotePropertyValue $servicesRestored
            if($primaryFailed -or -not $sourcesRestored -or -not $servicesRestored){$result.passed=$false}
            if($primaryFailed){
                $result|Add-Member -NotePropertyName wrapper_phase -NotePropertyValue $guestPhase
                $result|Add-Member -NotePropertyName wrapper_failure_type -NotePropertyValue $guestFailureType
                $result|Add-Member -NotePropertyName wrapper_native_exit -NotePropertyValue $exit
            }
            $result|ConvertTo-Json -Depth 6 -Compress
        } -ArgumentList $configuration,$manifest.files.'positive_ntp_guest.py'.sha256 -ErrorAction Stop
        $diagnosticPhase='guest_wait'
        if($null -eq (Wait-Job -Job $job -Timeout 125)){throw [TimeoutException]::new('Positive guest native time deadline')}
        $rawGuest=(Receive-Job -Job $job -ErrorAction Stop) -join [Environment]::NewLine
        if($rawGuest.Length -gt 16384){throw 'Positive guest proof exceeds bound'}
        Save-PositiveTimePrivate 'positive-ntp-guest-result-private.json' ([Text.Encoding]::UTF8.GetBytes($rawGuest))
        $diagnosticPhase='guest_parse'
        $guest=$rawGuest|ConvertFrom-Json
    } catch {
        $failed=$true
        $kind=$_.Exception.GetType().Name
        if($kind -notin @('RuntimeException','MethodInvocationException','InvalidOperationException','TimeoutException','ArgumentException','RemoteException','IOException','UnauthorizedAccessException','Win32Exception')){$kind='other'}
        $diagnosticFailure=@{schema_version=1;phase=$diagnosticPhase;failure_type=$kind;hresult_low16=([long]$_.Exception.HResult -band 65535)}
    }
    finally {
        if($null -ne $job){Stop-Job -Job $job -ErrorAction SilentlyContinue;Remove-Job -Job $job -Force -ErrorAction SilentlyContinue}
        if($null -ne $process){
            try {
                if(-not $process.HasExited){$process.StandardInput.Write('x');$process.StandardInput.Flush();$process.StandardInput.Close()}
                if(-not $process.WaitForExit(35000)){$process.Kill();if(-not $process.WaitForExit(5000)){throw 'Owned positive host process remains'}}
                $processExited=$process.HasExited
                if($processExited){
                    if($null -eq $hostTail -and $null -ne $ready -and $ready.IsCompleted){$hostTail=$process.StandardOutput.ReadToEndAsync()}
                    foreach($capture in @(@{name='positive-ntp-host-stdout-private.log';task=$hostTail},@{name='positive-ntp-host-stderr-private.log';task=$hostErrors})){
                        if($null -ne $capture.task -and $capture.task.IsCompleted){
                            $value=$capture.task.GetAwaiter().GetResult()
                            if($value.Length -le 65536){Save-PositiveTimePrivate $capture.name ([Text.Encoding]::UTF8.GetBytes($value))}
                        }
                    }
                }
            } catch {$failed=$true}
            finally {$process.Dispose()}
        }
        if($ruleCreated){
            try {Remove-NetFirewallRule -Name $firewall -ErrorAction Stop;$firewallRemoved=@(Get-NetFirewallRule -Name $firewall -ErrorAction SilentlyContinue).Count -eq 0}
            catch {$failed=$true}
        }
        try {
            if((Get-Item -LiteralPath $hostReceipt).Length -gt 16384){throw 'Positive host receipt exceeds bound'}
            $hostProof=Get-Content -LiteralPath $hostReceipt -Raw|ConvertFrom-Json
        } catch {
            $failed=$true
            # If the owned foreground process was killed, its independently
            # armed original guard restores on pipe EOF. Retain that proof
            # before the caller retires the owned VM directory.
            $restorePath=Join-Path $profile 'host-time-restoration.json'
            $restoreWatch=[Diagnostics.Stopwatch]::StartNew()
            do{
                if(Test-Path -LiteralPath $restorePath -PathType Leaf){break}
                Start-Sleep -Milliseconds 200
            }while($restoreWatch.Elapsed.TotalSeconds -lt 35)
            if(Test-Path -LiteralPath $restorePath -PathType Leaf){
                $restoreInfo=Get-Item -LiteralPath $restorePath
                if($restoreInfo.Length -le 16384 -and ($restoreInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0){
                    $restoration=Get-Content -LiteralPath $restorePath -Raw|ConvertFrom-Json
                    $hostProof=[pscustomobject]@{restoration=$restoration;server=[pscustomobject]@{
                        server_failed=$true;socket_closed=$false;thread_joined=$false;
                        native_client_source_port=123;native_exchanges=0;host_address=$HostAddress;
                        guest_address=$GuestAddress;separate_kernel_peer=$true;
                        host_derived_synthetic_reference=$true;authenticated=$false;independent_absolute_accuracy=$false
                    }}
                }
            }
        }
    }
    if($null -ne $rawReady -and $rawReady.Length -le 65536){Save-PositiveTimePrivate 'positive-ntp-host-start-private.log' ([Text.Encoding]::UTF8.GetBytes($rawReady))}
    Save-PositiveTimePrivateSource 'positive-ntp-host-reference-private.json' $hostReceipt
    Save-PositiveTimePrivateSource 'positive-ntp-host-restoration-private.json' (Join-Path $profile 'host-time-restoration.json')
    if($null -ne $diagnosticFailure){Save-PositiveTimePrivate 'positive-ntp-failure-private.json' ([Text.Encoding]::UTF8.GetBytes(($diagnosticFailure|ConvertTo-Json -Compress)))}
    if((Owned-VM).Id -ne $OwnedVmId -or [string](Owned-VM).State -cne 'Running'){throw 'Positive time guest changed'}
    $result=[ordered]@{
        schema_version=1;scope='owned_hyperv_backend_os_ntp_acceptance';head_sha=$Head;setup_sha256=$SetupSha;
        launcher_sha256=$LauncherSha;payload_manifest_sha256=$ManifestSha;guest_boot_id=$BootId;
        owned_vm_id=$OwnedVmId.ToString();nonce=$Transfer.Replace('-','');host_derived_synthetic_reference=$true;
        absolute_accuracy_certified=$false;ui_elevation_exercised=$false;authenticated=$false;
        passed=$false;upstream_unavailable=$false;resync_timeout=$false;duration_seconds=[Math]::Round($watch.Elapsed.TotalSeconds,3);
        guest_sources_restored=$false;guest_services_restored=$false;host_time_sources_restored=$false;
        host_time_services_restored=$false;host_utc_restored=$false;owned_socket_closed=$false;
        owned_server_thread_joined=$false;owned_host_process_exited=$processExited;owned_firewall_removed=$firewallRemoved
    }
    if($null -ne $guest){
        foreach($key in @('actual_native_configure_completed','actual_native_resync_completed','private_source_verified','last_successful_sync_fresh','reference_measured','resync_attempts','peer','first_resync_requested_utc','completed_utc','last_successful_sync_utc','offset_seconds','uncertainty_seconds','leap_indicator','stratum','guest_sources_restored','guest_services_restored')){
            if($guest.PSObject.Properties.Name -contains $key){$result[$key]=$guest.$key}
        }
    }
    if($null -ne $hostProof){
        $result.host_time_sources_restored=$hostProof.restoration.time_configuration_restored -eq $true
        $result.host_time_services_restored=$hostProof.restoration.services_restored -eq $true
        $result.host_utc_restored=$hostProof.restoration.clock_restored -eq $true
        $result.owned_socket_closed=$hostProof.server.socket_closed -eq $true
        $result.owned_server_thread_joined=$hostProof.server.thread_joined -eq $true
        $result['native_client_source_port']=$hostProof.server.native_client_source_port
        $result['native_exchanges']=$hostProof.server.native_exchanges
        $result['reference_host_address']=$hostProof.server.host_address
        $result['native_guest_address']=$hostProof.server.guest_address
        $result['separate_kernel_peer']=$hostProof.server.separate_kernel_peer -eq $true
        if($hostProof.server.host_address -cne $HostAddress -or $hostProof.server.guest_address -cne $GuestAddress -or $hostProof.server.host_derived_synthetic_reference -ne $true -or $hostProof.server.authenticated -ne $false -or $hostProof.server.independent_absolute_accuracy -ne $false){$failed=$true}
    }
    $guestBound=$null -ne $guest
    if($guestBound){
        foreach($key in @('head_sha','setup_sha256','launcher_sha256','payload_manifest_sha256','nonce')){
            if($guest.PSObject.Properties.Name -notcontains $key -or $guest.$key -cne $result[$key]){$guestBound=$false}
        }
        if($guest.PSObject.Properties.Name -notcontains 'boot_id' -or $guest.boot_id -cne $BootId -or $guest.scope -cne 'native-accepted-local-reference' -or $guest.scope_backend_os -ne $true -or $guest.ui_elevation_exercised -ne $false -or $guest.absolute_accuracy_certified -ne $false){$guestBound=$false}
    }
    $result.passed=($guestBound -and -not $failed -and $null -ne $guest -and $guest.passed -eq $true -and $null -ne $hostProof -and $hostProof.server.server_failed -eq $false -and $result.owned_host_process_exited -and $result.owned_firewall_removed)
    [IO.File]::WriteAllText((Join-Path $positive 'positive-native-time.json'),($result|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
    return $result
}
