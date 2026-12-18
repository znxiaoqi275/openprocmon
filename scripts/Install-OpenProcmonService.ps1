<#
.SYNOPSIS
    Installs and starts the OpenProcMonCapture restricted Windows service.
.DESCRIPTION
    Run from an ordinary PowerShell 7 prompt. Requests a single UAC elevation,
    copies the built procmon-cli.exe into the install directory, and registers
    the OpenProcMonCapture service bound strictly to the invoking user's SID.
    After installation, MCP live capture works across reboots without UAC.
#>
[CmdletBinding()]
param(
    [string]$SourceExe = (Join-Path $PSScriptRoot '..\target\release\procmon-cli.exe'),
    [string]$InstallDir = 'C:\tools\openprocmon',
    [string]$AllowedSid = ''
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'OpenProcMonCapture'

# Capture the invoking user's SID BEFORE UAC elevation (in case UAC uses a different admin account).
if ([string]::IsNullOrWhiteSpace($AllowedSid)) {
    $AllowedSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    $pwsh = (Get-Process -Id $PID).Path
    $argList = @(
        '-NoProfile'
        '-ExecutionPolicy', 'Bypass'
        '-File', "`"$PSCommandPath`""
        '-SourceExe', "`"$SourceExe`""
        '-InstallDir', "`"$InstallDir`""
        '-AllowedSid', "`"$AllowedSid`""
    )
    Write-Host "Requesting one-time Administrator approval (UAC) to install $ServiceName for SID $AllowedSid ..."
    $proc = Start-Process -FilePath $pwsh -Verb RunAs -ArgumentList $argList -Wait -PassThru
    exit $proc.ExitCode
}

$resolvedSource = (Resolve-Path -LiteralPath $SourceExe).Path
$targetExe = Join-Path $InstallDir 'procmon-cli.exe'

# Stop & remove any existing service first so procmon-cli.exe is not locked.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Write-Host "Stopping existing $ServiceName service..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    Write-Host "Removing existing $ServiceName registration..."
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Milliseconds 500
}

if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

if ($resolvedSource -ne $targetExe) {
    Write-Host "Deploying $resolvedSource -> $targetExe"
    Copy-Item -LiteralPath $resolvedSource -Destination $targetExe -Force
}

$binPath = "`"$targetExe`" service --allowed-sid $AllowedSid"
Write-Host "Creating Windows service $ServiceName ..."
& sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= "OpenProcMon Restricted Capture Service"
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe create failed with exit code $LASTEXITCODE"
}

& sc.exe description $ServiceName "Restricted local capture service for OpenProcMon MCP (bound to SID $AllowedSid; idle when not capturing)." | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/"" | Out-Null

Write-Host "Starting $ServiceName ..."
Start-Service -Name $ServiceName
$svc = Get-Service -Name $ServiceName
$svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(15))

Write-Host ""
Write-Host "OK: $ServiceName is Running (StartupType=Automatic)." -ForegroundColor Green
Write-Host "Authorized SID : $AllowedSid"
Write-Host "Service Binary : $targetExe"
Write-Host "Pipe Endpoint  : \\.\pipe\openprocmon-capture-v1"
