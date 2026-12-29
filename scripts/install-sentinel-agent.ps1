<#
.SYNOPSIS
Instalador del agente Sentinel Ledger para Windows como tarea programada SYSTEM.
Uso (PowerShell como Administrador):
  .\install-sentinel-agent.ps1 -ServerUrl https://sentinel.example -Token agt_... [-Live]
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = '',
    [string]$Token = '',
    [switch]$Live,
    [ValidateRange(5, 86400)][int]$IntervalSeconds = 30,
    [string]$ServerIp = '',
    [string]$EnvFile = '',
    [string]$InstallDir = '',
    [string]$AgentFile = '',
    [string]$ExpectedSha256 = '',
    [switch]$RequireSignature,
    [ValidateSet('minimal', 'standard', 'forensics')]
    [string]$ToolsProfile = 'forensics',
    [switch]$SkipTools,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    throw 'Ejecuta este instalador como Administrador'
}
if ($Uninstall) {
    try { Unregister-ScheduledTask -TaskName 'SentinelAgent' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    Get-NetFirewallRule -DisplayName 'Sentinel-Isolate-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Write-Output 'Tarea SentinelAgent eliminada. Configuración conservada.'
    exit 0
}
if ([string]::IsNullOrWhiteSpace($ServerUrl) -or [string]::IsNullOrWhiteSpace($Token)) {
    throw '-ServerUrl y -Token son obligatorios'
}
if ($ServerUrl -notmatch '^https?://') {
    throw '-ServerUrl debe empezar por http:// o https://'
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $env:ProgramData 'SentinelAgent'
}
if ([string]::IsNullOrWhiteSpace($EnvFile)) {
    $EnvFile = Join-Path $InstallDir 'agent.env'
}
$agentPath = Join-Path $InstallDir 'sentinel-agent.ps1'
$taskName = 'SentinelAgent'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($AgentFile)) {
    $AgentFile = Join-Path $scriptDir 'sentinel-agent.ps1'
}
if (-not (Test-Path -LiteralPath $AgentFile)) {
    throw "No se encontró $AgentFile"
}

if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $AgentFile).Hash.ToLowerInvariant()
    $expected = $ExpectedSha256.Trim().ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "Checksum SHA-256 no coincide para $AgentFile (esperado $expected, actual $actual)"
    }
    Write-Output "SHA256_OK $actual $AgentFile"
}
$sig = Get-AuthenticodeSignature -FilePath $AgentFile
if ($sig.Status -eq 'Valid') {
    Write-Output "FIRMA_OK $($sig.SignerCertificate.Subject)"
} elseif ($RequireSignature) {
    throw "Se requiere firma Authenticode válida para $AgentFile (estado: $($sig.Status))"
} else {
    Write-Warning "El agente se instalará sin firma Authenticode válida (estado: $($sig.Status))"
}

if (-not $SkipTools) {
    $toolsScript = Join-Path $scriptDir 'install-agent-tools.ps1'
    if (Test-Path -LiteralPath $toolsScript) {
        & $toolsScript -Profile $ToolsProfile
    } else {
        Write-Warning "No se encontró $toolsScript; instala manualmente las dependencias del agente"
    }
} else {
    Write-Output 'Instalación automática de herramientas omitida (-SkipTools)'
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -LiteralPath $AgentFile -Destination $agentPath -Force

$envLines = @(
    "SENTINEL_URL=$($ServerUrl.TrimEnd('/'))",
    "AGENT_TOKEN=$Token",
    "SENTINEL_AGENT_INTERVAL=$IntervalSeconds",
    "SENTINEL_AGENT_LIVE=$(if ($Live) { '1' } else { '0' })",
    "SENTINEL_AGENT_STATE_DIR=$InstallDir"
)
if (-not [string]::IsNullOrWhiteSpace($ServerIp)) {
    $envLines += "SENTINEL_SERVER_IP=$ServerIp"
}
Set-Content -LiteralPath $EnvFile -Value $envLines -Encoding ASCII
$null = icacls $EnvFile /inheritance:r /grant:r '*S-1-5-18:(R)' '*S-1-5-32-544:(R)' 2>&1

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$agentPath`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Output "Agente instalado en $agentPath (tarea programada SYSTEM '$taskName'). Modo: $(if ($Live) { 'LIVE' } else { 'simulación' })"
Write-Output "Configuración: $EnvFile (ACL SYSTEM/Administradores, sin herencia)"
