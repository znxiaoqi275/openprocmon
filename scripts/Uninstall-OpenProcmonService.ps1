<#
.SYNOPSIS
    Stops and removes the OpenProcMonCapture Windows service.
#>
[CmdletBinding()]
param(
    [switch]$PurgeCaptures
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'OpenProcMonCapture'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    $pwsh = (Get-Process -Id $PID).Path
    $argList = @(
        '-NoProfile'
        '-ExecutionPolicy', 'Bypass'
        '-File', "`"$PSCommandPath`""
    )
    if ($PurgeCaptures) {
        $argList += '-PurgeCaptures'
    }
    Write-Host "Requesting Administrator approval (UAC) to uninstall $ServiceName ..."
    $proc = Start-Process -FilePath $pwsh -Verb RunAs -ArgumentList $argList -Wait -PassThru
    exit $proc.ExitCode
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Write-Host "Stopping $ServiceName ..."
        Stop-Service -Name $ServiceName -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    Write-Host "Deleting $ServiceName ..."
    & sc.exe delete $ServiceName | Out-Null
    Write-Host "OK: $ServiceName removed." -ForegroundColor Green
} else {
    Write-Host "$ServiceName is not installed."
}

if ($PurgeCaptures) {
    $dir = Join-Path $env:ProgramData 'OpenProcMon\captures'
    if (Test-Path -LiteralPath $dir) {
        Remove-Item -LiteralPath $dir -Recurse -Force
        Write-Host "Removed $dir"
    }
}
