# Run from an ordinary PowerShell 7 prompt. Only Microsoft's GUI requests elevation.
[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Stop'
$exe = 'C:\tools\sysinternals\Procmon64.exe'
if (Get-Process -Name Procmon, Procmon64, Procmon64a -ErrorAction SilentlyContinue) {
    Write-Host 'Procmon is already open. Use the existing window and check its capture state.'
    return
}

$sig = Get-AuthenticodeSignature -LiteralPath $exe
if ($sig.Status -ne 'Valid' -or
    $sig.SignerCertificate.GetNameInfo('SimpleName', $false) -ne 'Microsoft Corporation') {
    throw "Expected a valid Microsoft Corporation signature on $exe."
}

if ($PSCmdlet.ShouldProcess($exe, 'Open an elevated Procmon window with logging paused (/NoConnect)')) {
    Start-Process -FilePath $exe -Verb RunAs -ArgumentList '/NoConnect' -WorkingDirectory (Split-Path $exe)
}
