<#
.SYNOPSIS
Firma Authenticode un artefacto del agente en Windows (requiere Windows).
Sin certificado falla explícitamente salvo -AllowUnsigned.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ArtifactPath,
    [string]$PfxPath = $env:WINDOWS_CERTIFICATE_PFX_PATH,
    [string]$PfxPassword = $env:WINDOWS_CERTIFICATE_PASSWORD,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$AllowUnsigned
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $ArtifactPath)) {
    throw "Artefacto no encontrado: $ArtifactPath"
}
if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') {
    throw 'La firma Authenticode requiere Windows'
}
if ([string]::IsNullOrWhiteSpace($PfxPath) -or [string]::IsNullOrWhiteSpace($env:WINDOWS_CERTIFICATE_PFX_BASE64)) {
    if (-not [string]::IsNullOrWhiteSpace($env:WINDOWS_CERTIFICATE_PFX_BASE64)) {
        $tmpPfx = Join-Path ([System.IO.Path]::GetTempPath()) ("sentinel-sign-{0}.pfx" -f [Guid]::NewGuid())
        [System.IO.File]::WriteAllBytes($tmpPfx, [Convert]::FromBase64String($env:WINDOWS_CERTIFICATE_PFX_BASE64))
        $PfxPath = $tmpPfx
    }
}
if ([string]::IsNullOrWhiteSpace($PfxPath) -or -not (Test-Path -LiteralPath $PfxPath)) {
    if ($AllowUnsigned) {
        Write-Output "AVISO: $ArtifactPath queda SIN FIRMA (sin certificado Authenticode configurado)"
        exit 0
    }
    throw 'No hay certificado configurado (WINDOWS_CERTIFICATE_PFX_BASE64/PFX_PATH). Usa -AllowUnsigned para artefactos sin firma.'
}

$secure = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
$cert = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation Cert:\CurrentUser\My -Password $secure
try {
    $signature = Set-AuthenticodeSignature -FilePath $ArtifactPath -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampUrl
    if ($signature.Status -ne 'Valid') {
        throw "Firma Authenticode inválida para $ArtifactPath`: $($signature.Status) $($signature.StatusMessage)"
    }
    Write-Output "FIRMADO: $ArtifactPath ($($cert.Subject))"
} finally {
    if ($env:WINDOWS_CERTIFICATE_PFX_BASE64 -and (Test-Path -LiteralPath $PfxPath)) {
        Remove-Item -LiteralPath $PfxPath -Force -ErrorAction SilentlyContinue
    }
}
