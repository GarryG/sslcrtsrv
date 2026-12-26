<#
.SYNOPSIS
    Remove the sslcrtsrv client from Windows.

.DESCRIPTION
    Removes the scheduled tasks below \sslcrtsrv\, the PATH entry and the
    install directory. The configuration and client keys in
    %ProgramData%\sslcrtsrv are kept unless -RemoveData is given.

.PARAMETER InstallDir
    Default: $env:ProgramFiles\sslcrtsrv

.PARAMETER RemoveData
    Also delete %ProgramData%\sslcrtsrv (client configuration and keys).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'sslcrtsrv'),
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'

Get-ScheduledTask -TaskPath '\sslcrtsrv\' -ErrorAction SilentlyContinue |
    ForEach-Object {
        Unregister-ScheduledTask -TaskPath $_.TaskPath -TaskName $_.TaskName -Confirm:$false
        Write-Host "Removed task \sslcrtsrv\$($_.TaskName)"
    }

$target = Join-Path $InstallDir 'scs-client'
# Through the registry: [Environment]::SetEnvironmentVariable would store
# PATH as REG_SZ with %SystemRoot% etc. already expanded.
$envKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
try {
    $entries = [string]$envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames') -split ';'
    if ($entries -contains $target) {
        $envKey.SetValue('Path', (@($entries | Where-Object { $_ -ne $target }) -join ';'), 'ExpandString')
        # Removing a variable that does not exist only announces the change to running programs.
        [Environment]::SetEnvironmentVariable('SSLCRTSRV_PATH_CHANGED', $null, 'Machine')
        Write-Host "Removed $target from the machine PATH."
    }
} finally {
    $envKey.Close()
}

if (Test-Path $InstallDir) {
    # Fine even when this script runs from $InstallDir: PowerShell has already read it.
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Removed $InstallDir"
}

$dataDir = Join-Path $env:ProgramData 'sslcrtsrv'
if ($RemoveData -and (Test-Path $dataDir)) {
    Remove-Item -Recurse -Force $dataDir
    Write-Host "Removed $dataDir"
} elseif (Test-Path $dataDir) {
    Write-Host "Kept $dataDir (configuration and keys); use -RemoveData to delete it."
}
