param([Parameter(Mandatory=$true)][string]$Python,[Parameter(Mandatory=$true)][string]$Work,[Parameter(Mandatory=$true)][string]$Frozen,[Parameter(Mandatory=$true)][string]$Guard,[Parameter(Mandatory=$true)][string]$Driver)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSEdition -cne 'Desktop' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or $env:GITHUB_REPOSITORY -cne 'mkurtgerald/K5-Vision'){throw 'Genuine hosted native PS5 required'}
$source=[IO.File]::ReadAllText((Join-Path $Frozen 'Invoke-OwnedPositiveNativeTime.ps1'))
$start="        `$arguments=@(`$hostWorker,"
$end="        `$guestScript='C:\K5GuestWitness\positive_ntp_guest.py'"
if($source.Split(@($start),[StringSplitOptions]::None).Count -ne 2 -or $source.Split(@($end),[StringSplitOptions]::None).Count -ne 2){throw 'Exact frozen start boundary differs'}
$block=$source.Substring($source.IndexOf($start),$source.IndexOf($end)-$source.IndexOf($start))
# Only stderr observation differs. Process argv, stdin writer, readiness and
# all host/guard source bytes stay exact for the unmodified comparison.
if($block.Split(@('$process.BeginErrorReadLine()'),[StringSplitOptions]::None).Count -ne 2){throw 'Exact stderr observation boundary differs'}
$block=$block.Replace('$process.BeginErrorReadLine()','$stderrTask=$process.StandardError.ReadToEndAsync()')
$HostAddress='172.29.253.1';$GuestAddress='172.29.253.2';$GuardSource=$Guard
$summary=[ordered]@{schema_version=1;scope='owned_windows_ps5_sntp_host_component_diagnostic';diagnostic_only=$true;guest_executed=$false;native_resynchronize_executed=$false;separate_kernel_peer_verified=$false;beta_qualified=$false;absolute_accuracy_certified=$false;windows_powershell_major=5;console_input_codepage=[Console]::InputEncoding.CodePage;console_input_preamble_hex=([BitConverter]::ToString([Console]::InputEncoding.GetPreamble()).Replace('-','').ToLowerInvariant());network_cleaned=$false}
function Probe-Pipe {
    $process=$null;$future=$null
    try{
        $info=[Diagnostics.ProcessStartInfo]::new($Python,('"'+$Driver+'" pipe-reader'))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true
        $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $process=[Diagnostics.Process]::Start($info)
        $future=$process.StandardOutput.ReadLineAsync()
        $before=$future.Wait(2000)
        $writeFailed=$false
        try{$process.StandardInput.Write('x');$process.StandardInput.Flush();$process.StandardInput.Close()}catch{$writeFailed=$true}
        if(-not $process.WaitForExit(10000)){throw 'Owned pipe diagnostic deadline'}
        if(-not $future.Wait(1000)){throw 'Owned pipe diagnostic output unavailable'}
        $raw=$future.GetAwaiter().GetResult()
        if($null -eq $raw -or $raw.Length -gt 256){throw 'Pipe result exceeds bound'}
        $value=$raw|ConvertFrom-Json
        if($value.read_hex -cnotmatch '^[a-f0-9]{0,2}$'){throw 'Finite pipe result differs'}
        return @{read_before_stop_write=$before;read_hex=$value.read_hex;owned_write_failed=$writeFailed;process_exited=$process.HasExited}
    }finally{if($null -ne $process){if(-not $process.HasExited){$process.Kill();$null=$process.WaitForExit(5000)};$process.Dispose()}}
}
function Probe-Host([string]$Name,[string]$HostSource) {
    $runRoot=Join-Path $Work $Name;$null=New-Item -ItemType Directory -Path $runRoot
    $profile=Join-Path $runRoot 'profile';$null=New-Item -ItemType Directory -Path $profile
    $hostReceipt=Join-Path $runRoot 'host-reference.json';$hostWorker=$HostSource
    $process=$null;$stderrTask=$null;$ready=$false;$failure='none';$result=$null
    try{
        . ([scriptblock]::Create($block))
        $ready=$true
        Start-Sleep -Seconds 2
        $ownedSocket=@(Get-NetUDPEndpoint -LocalAddress $HostAddress -LocalPort 123 -ErrorAction SilentlyContinue|Where-Object{$_.OwningProcess -eq $process.Id}).Count -eq 1
        $result=@{name=$Name;server_ready=$true;owned_socket_present_before_stop=$ownedSocket;process_live_before_stop=(-not $process.HasExited)}
    }catch{$failure=$_.Exception.GetType().Name;$result=@{name=$Name;server_ready=$ready;owned_socket_present_before_stop=$false;process_live_before_stop=$false}}
    finally{
        $result['owned_process_exited']=$false
        if($null -ne $process){
            try{
                if(-not $process.HasExited){$process.StandardInput.Write('x');$process.StandardInput.Flush();$process.StandardInput.Close()}
                if(-not $process.WaitForExit(35000)){$process.Kill();$null=$process.WaitForExit(5000)}
                $result['owned_process_exited']=$process.HasExited
                $result['exit_code']=if($process.HasExited){$process.ExitCode}else{$null}
                $tail=$process.StandardOutput.ReadToEnd()
                if($tail.Length -le 16384){[IO.File]::WriteAllText((Join-Path $runRoot 'host-stdout-private.log'),$tail,[Text.UTF8Encoding]::new($false))}
                if($null -ne $stderrTask -and $stderrTask.Wait(1000)){
                    $errorText=$stderrTask.GetAwaiter().GetResult()
                    if($errorText.Length -le 65536){[IO.File]::WriteAllText((Join-Path $runRoot 'host-stderr-private.log'),$errorText,[Text.UTF8Encoding]::new($false))}
                }
            }catch{$failure=$_.Exception.GetType().Name}
            finally{$process.Dispose()}
        }
        $restorationPath=Join-Path $profile 'host-time-restoration.json'
        $restoreWatch=[Diagnostics.Stopwatch]::StartNew()
        while(-not(Test-Path -LiteralPath $restorationPath -PathType Leaf) -and $restoreWatch.Elapsed.TotalSeconds -lt 35){Start-Sleep -Milliseconds 200}
        $result['clock_restored']=$false;$result['services_restored']=$false;$result['configuration_restored']=$false
        if(Test-Path -LiteralPath $restorationPath -PathType Leaf){
            if((Get-Item -LiteralPath $restorationPath).Length -le 16384){
                $restore=Get-Content -LiteralPath $restorationPath -Raw|ConvertFrom-Json
                $result.clock_restored=$restore.clock_restored -eq $true
                $result.services_restored=$restore.services_restored -eq $true
                $result.configuration_restored=$restore.time_configuration_restored -eq $true
            }
        }
        $startVariable=Get-Variable -Name rawReady -Scope Local -ErrorAction SilentlyContinue
        if($null -ne $startVariable -and $startVariable.Value -is [string] -and $startVariable.Value.Length -le 16384){[IO.File]::WriteAllText((Join-Path $runRoot 'host-start-line-private.log'),$startVariable.Value,[Text.UTF8Encoding]::new($false))}
        $result['host_receipt_present']=Test-Path -LiteralPath $hostReceipt -PathType Leaf
        if($result.host_receipt_present -and (Get-Item -LiteralPath $hostReceipt).Length -le 16384){
            $proof=Get-Content -LiteralPath $hostReceipt -Raw|ConvertFrom-Json
            $result['socket_closed']=$proof.server.socket_closed -eq $true
            $result['thread_joined']=$proof.server.thread_joined -eq $true
            $result['native_exchanges']=$proof.server.native_exchanges
        }
        $result['failure_type']=$failure
        [IO.File]::WriteAllText((Join-Path $runRoot 'component-result.json'),($result|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    }
    return $result
}
$switch=$null;$interface=$null;$addressCreated=$false
try{
    $summary['pipe_probe']=Probe-Pipe
    if(@(Get-NetIPAddress -AddressFamily IPv4|Where-Object{$_.IPAddress -like '172.29.253.*'}).Count -ne 0){throw 'Diagnostic address is already assigned'}
    $name='K5NtpHost-'+$env:GITHUB_RUN_ID+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
    if(@(Get-VMSwitch -Name $name -ErrorAction SilentlyContinue).Count -ne 0){throw 'Owned switch name already exists'}
    $switch=New-VMSwitch -Name $name -SwitchType Internal
    $adapters=@(Get-NetAdapter|Where-Object{$_.Name -ceq ('vEthernet ('+$name+')')})
    if($adapters.Count -ne 1){throw 'Owned diagnostic adapter unavailable'}
    $interface=$adapters[0].ifIndex
    $null=New-NetIPAddress -InterfaceIndex $interface -IPAddress $HostAddress -PrefixLength 30 -AddressFamily IPv4
    $addressCreated=$true
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do{$ip=Get-NetIPAddress -InterfaceIndex $interface -IPAddress $HostAddress;if($ip.AddressState.ToString() -ceq 'Preferred'){break};Start-Sleep -Milliseconds 100}while($watch.Elapsed.TotalSeconds -lt 10)
    if($ip.AddressState.ToString() -cne 'Preferred'){throw 'Owned diagnostic address not preferred'}
    $summary['frozen_host']=Probe-Host 'frozen' (Join-Path $Frozen 'positive_ntp_host.py')
    if($summary.frozen_host.clock_restored -ne $true -or $summary.frozen_host.services_restored -ne $true -or $summary.frozen_host.configuration_restored -ne $true -or $summary.frozen_host.owned_process_exited -ne $true){throw 'Original host restoration incomplete; candidate refused'}
    $summary['strict_bom_candidate']=Probe-Host 'candidate' (Join-Path $Work 'positive_ntp_host_candidate.py')
}catch{$summary['failure_type']=$_.Exception.GetType().Name}
finally{
    try{
        if($null -ne $switch){
            $current=Get-VMSwitch -Id $switch.Id
            if($current.Name -cne $switch.Name -or $current.SwitchType.ToString() -cne 'Internal'){throw 'Owned switch custody changed'}
            if($addressCreated){Get-NetIPAddress -InterfaceIndex $interface -IPAddress $HostAddress|Remove-NetIPAddress -Confirm:$false}
            Remove-VMSwitch -VMSwitch $current -Force -Confirm:$false
            if($null -ne(Get-VMSwitch -Id $switch.Id -ErrorAction SilentlyContinue)){throw 'Owned switch remains'}
        }
        $summary.network_cleaned=$true
    }catch{$summary['cleanup_failure_type']=$_.Exception.GetType().Name}
    [IO.File]::WriteAllText((Join-Path $Work 'host-component-summary.json'),($summary|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
}
