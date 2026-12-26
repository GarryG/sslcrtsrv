<#
.SYNOPSIS
    Register a daily Task Scheduler job that runs scs-client (usually retrieve).

.DESCRIPTION
    Creates or replaces the task \sslcrtsrv\<Name>, running scs-client.exe as
    SYSTEM once a day at -Time plus a random delay of up to -RandomDelayMinutes.
    retrieve leaves files untouched (exit 10) while the installed certificate
    is current, so a daily run only acts when a new certificate is available.

    Example (elevated PowerShell):
        .\register-task.ps1 -Name iis-www -Arguments 'retrieve www.example.com --pfx C:\certs\www.pfx --exec "powershell -NoProfile -File C:\certs\bind-iis.ps1"'

.PARAMETER Name
    Task name below the \sslcrtsrv\ folder, e.g. one per certificate.

.PARAMETER Arguments
    Command line for scs-client.exe.

.PARAMETER Time
    Daily start time (HH:mm). Default 03:30.

.PARAMETER RandomDelayMinutes
    Random delay added to the start time. Default 60.

.PARAMETER Exe
    Path of scs-client.exe. Default: scs-client\scs-client.exe next to this script.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string]$Arguments,
    [string]$Time = '03:30',
    [int]$RandomDelayMinutes = 60,
    [string]$Exe = (Join-Path $PSScriptRoot 'scs-client\scs-client.exe')
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Exe)) { throw "scs-client.exe not found: $Exe" }

$action = New-ScheduledTaskAction -Execute $Exe -Argument $Arguments -WorkingDirectory (Split-Path $Exe)
$trigger = New-ScheduledTaskTrigger -Daily -At $Time -RandomDelay (New-TimeSpan -Minutes $RandomDelayMinutes)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)

Register-ScheduledTask -TaskPath '\sslcrtsrv\' -TaskName $Name -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "Registered task \sslcrtsrv\$Name (daily at $Time, as SYSTEM):"
Write-Host "  $Exe $Arguments"
Write-Host "Run it now with: Start-ScheduledTask -TaskPath '\sslcrtsrv\' -TaskName '$Name'"
