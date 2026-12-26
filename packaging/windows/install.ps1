<#
.SYNOPSIS
    Install the sslcrtsrv client (scs-client.exe) on Windows.

.DESCRIPTION
    Copies the client to the install directory (default: Program Files\sslcrtsrv),
    creates %ProgramData%\sslcrtsrv (configuration and client keys) with access
    limited to SYSTEM and Administrators, and optionally adds the install
    directory to the machine PATH. Run again to update an existing installation;
    the configuration is kept.

    Run from an elevated PowerShell in the unpacked zip's sslcrtsrv-client folder:
        powershell -ExecutionPolicy Bypass -File .\install.ps1 -AddToPath

.PARAMETER InstallDir
    Target directory. Default: $env:ProgramFiles\sslcrtsrv

.PARAMETER AddToPath
    Add the install directory to the machine PATH.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'sslcrtsrv'),
    [switch]$AddToPath
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}

$source = Join-Path $PSScriptRoot 'scs-client'
if (-not (Test-Path (Join-Path $source 'scs-client.exe'))) {
    throw "scs-client.exe not found in $source - run install.ps1 from the unpacked zip."
}

# Restrict a directory to SYSTEM and Administrators (well-known SIDs, so this
# works on every Windows language); new files inside inherit this.
function Set-RestrictedAcl([string]$Path) {
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
    & icacls.exe $Path /remove:g '*S-1-1-0' '*S-1-5-32-545' '*S-1-5-11' '*S-1-3-0' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}

Write-Host "Installing scs-client to $InstallDir"
$target = Join-Path $InstallDir 'scs-client'
if (Test-Path $target) {
    Remove-Item -Recurse -Force $target   # replaced completely: no stale files from an older version
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Recurse -Force $source $target
foreach ($name in 'register-task.ps1', 'uninstall.ps1', 'README-Windows.txt', 'LICENSE', 'VERSION') {
    $file = Join-Path $PSScriptRoot $name
    if (Test-Path $file) { Copy-Item -Force $file $InstallDir }
}

$dataDir = Join-Path $env:ProgramData 'sslcrtsrv'
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
Set-RestrictedAcl $dataDir
Write-Host "Configuration directory: $dataDir (SYSTEM and Administrators only)"

if ($AddToPath) {
    # Through the registry: [Environment]::SetEnvironmentVariable would store
    # PATH as REG_SZ with %SystemRoot% etc. already expanded.
    $envKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
    try {
        $machinePath = [string]$envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        if (($machinePath -split ';') -notcontains $target) {
            $newPath = (@($machinePath.TrimEnd(';'), $target) | Where-Object { $_ }) -join ';'
            $envKey.SetValue('Path', $newPath, 'ExpandString')
            # Removing a variable that does not exist only announces the change to running programs.
            [Environment]::SetEnvironmentVariable('SSLCRTSRV_PATH_CHANGED', $null, 'Machine')
            Write-Host "Added $target to the machine PATH (new shells only)."
        }
    } finally {
        $envKey.Close()
    }
}

$exe = Join-Path $target 'scs-client.exe'
& $exe --version
Write-Host ''
Write-Host 'Next steps (elevated shell):'
Write-Host "  & '$exe' init --server-host <server> --registration-secret <secret>"
Write-Host "  & '$exe' register"
Write-Host "  & '$InstallDir\register-task.ps1' -Name web -Arguments 'retrieve www.example.com --pfx C:\certs\www.pfx --exec ...'"
