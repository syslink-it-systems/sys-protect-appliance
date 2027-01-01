# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)
#
# Installs and removes sys-protect-agent.msi on Windows itself: configured.msi with the settings written in, as a double click
# does, and plain.msi with them on the command line. No server answers at the address, so the settings stay in the
# registry for the check. Then installs it over old.msi, abr-agent 1.5.0, whose data it has to take over, and beside a
# folder of that name that a user made, which it has to leave alone.
param([Parameter(Mandatory)][string]$Folder)
$ErrorActionPreference = "Stop"

function Invoke-Installer([string]$Arguments, [string]$Log) {
    $process = Start-Process msiexec -ArgumentList "$Arguments /qn /l*v `"$Log`"" -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        Get-Content $Log -Tail 40 | Write-Host
        throw "msiexec $Arguments ended with $($process.ExitCode)"
    }
}

foreach ($case in @(@("configured.msi", ""), @("plain.msi", "SERVER=https://127.0.0.1:9 TOKEN=abrt_test THUMBPRINT=AABBCC"))) {
    $name, $settings = $case
    $msi = (Resolve-Path (Join-Path $Folder $name)).Path
    $log = Join-Path $env:RUNNER_TEMP "$name.log"
    Invoke-Installer "/i `"$msi`" $settings" $log

    $service = Get-Service SysProtectAgent
    if ($service.Status -ne "Running") { throw "${name}: the service is $($service.Status)" }
    $written = Get-ItemProperty HKLM:\SOFTWARE\SYS-PROTECT\Agent
    if ($written.Server -ne "https://127.0.0.1:9" -or $written.Token -ne "abrt_test" -or $written.Thumbprint -ne "AABBCC") {
        throw "${name}: the settings are not in the registry: $written"
    }

    Invoke-Installer "/x `"$msi`"" $log
    if (Get-Service SysProtectAgent -ErrorAction SilentlyContinue) { throw "${name}: the service is still there" }
    Write-Host "${name}: installed, running with its settings, and removed"
}

$plain = (Resolve-Path (Join-Path $Folder "plain.msi")).Path
$old = (Resolve-Path (Join-Path $Folder "old.msi")).Path
$oldData = "$env:ProgramData\AltaStor\Agent"
$newData = "$env:ProgramData\SYS-PROTECT\Agent"

# What stands for the identity: the agent reads the file, but nothing in it that it could use.
function Assert-TakenOver([bool]$Expected, [string]$Case) {
    $service = Get-Service SysProtectAgent
    if ($service.Status -ne "Running") { throw "${Case}: the service is $($service.Status)" }
    foreach ($attempt in 1..20) {
        if (Test-Path "$newData\agent.log") { break }
        Start-Sleep -Milliseconds 500
    }
    $found = (Test-Path "$newData\state.json") -and (Get-Content "$newData\state.json" -Raw).Trim() -eq '{"mark":"old"}'
    if ($found -ne $Expected) { throw "${Case}: state.json taken over: $found, expected: $Expected" }
}

Remove-Item $newData -Recurse -Force
Invoke-Installer "/i `"$old`" SERVER=https://127.0.0.1:9 TOKEN=abrt_test THUMBPRINT=AABBCC" "$env:RUNNER_TEMP\old.log"
if ((Get-Service AltaStorAgent).Status -ne "Running") { throw "upgrade: the old agent does not run" }
Set-Content "$oldData\state.json" '{"mark":"old"}'
Invoke-Installer "/i `"$plain`"" "$env:RUNNER_TEMP\upgrade.log"
Assert-TakenOver $true "upgrade"
if (Get-Service AltaStorAgent -ErrorAction SilentlyContinue) { throw "upgrade: the old service is still there" }
foreach ($left in $oldData, "$env:ProgramFiles\AltaStor\Agent", "HKLM:\SOFTWARE\AltaStor\Agent") {
    if (Test-Path $left) { throw "upgrade: $left is still there" }
}
$programs = @(Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\* |
    Where-Object { $_.PSObject.Properties["DisplayName"] -and $_.DisplayName -eq "SYS-PROTECT Backup Agent" })
if ($programs.Count -ne 1) { throw "upgrade: $($programs.Count) agents are installed" }
Invoke-Installer "/x `"$plain`"" "$env:RUNNER_TEMP\upgrade.log"
Write-Host "upgrade: the old agent is replaced and its data taken over"

Remove-Item $newData -Recurse -Force
New-Item $oldData -ItemType Directory -Force | Out-Null
Set-Content "$oldData\state.json" '{"mark":"old"}'
icacls $oldData /setowner "*S-1-5-32-545" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls ended with $LASTEXITCODE" }
Invoke-Installer "/i `"$plain`"" "$env:RUNNER_TEMP\foreign.log"
Assert-TakenOver $false "a user's folder"
Invoke-Installer "/x `"$plain`"" "$env:RUNNER_TEMP\foreign.log"
Write-Host "a user's folder of the old name is left alone"

# A folder of the new name that a user made before the installation: put aside, with the identity left in it
Remove-Item "$env:ProgramData\SYS-PROTECT" -Recurse -Force
New-Item $newData -ItemType Directory -Force | Out-Null
Set-Content "$newData\state.json" '{"mark":"old"}'
icacls "$env:ProgramData\SYS-PROTECT" /setowner "*S-1-5-32-545" /T | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls ended with $LASTEXITCODE" }
Invoke-Installer "/i `"$plain`" SERVER=https://127.0.0.1:9 TOKEN=abrt_test" "$env:RUNNER_TEMP\planted.log"
Assert-TakenOver $false "a planted folder"
if (-not (Test-Path "$env:ProgramData\SYS-PROTECT.untrusted-*\Agent\state.json")) { throw "the planted folder is gone" }
$users = "BUILTIN\Users", "Everyone", "NT AUTHORITY\Authenticated Users"
$readers = (Get-Acl HKLM:\SOFTWARE\SYS-PROTECT\Agent).Access.IdentityReference.Value
if ($readers | Where-Object { $_ -in $users }) { throw "users can read the token: $readers" }
$writers = (Get-Acl "$env:ProgramData\SYS-PROTECT").Access | Where-Object { $_.IdentityReference.Value -in $users } |
    Where-Object { $_.FileSystemRights.ToString() -match "Write|Create|Append|Modify|Full" }
if ($writers) { throw "users can write to the vendor folder" }
$command = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\SysProtectAgent).ImagePath
if (-not $command.StartsWith('"')) { throw "the service's path is not in quotes: $command" }
Invoke-Installer "/x `"$plain`"" "$env:RUNNER_TEMP\planted.log"
Write-Host "a planted folder is put aside, and the token is not readable for users"
