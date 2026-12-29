<#
.SYNOPSIS
Instalación automática de dependencias/verificación de herramientas del agente Sentinel Ledger en Windows.

.DESCRIPTION
Windows incluye de serie PowerShell, Windows Firewall, Defender y las APIs de
disco/eventos que usa el agente. Este script verifica los módulos requeridos,
intenta habilitar/actualizar componentes disponibles y, si existen winget/choco,
instala herramientas opcionales de forense/Sysinternals de forma best-effort.
No simula instalaciones: si algo no está disponible, queda registrado como
ausente en el manifiesto.

.PARAMETER Profile
minimal | standard | forensics

.PARAMETER DryRun
Muestra el plan sin modificar el sistema.

.PARAMETER ManifestPath
Ruta del manifiesto de herramientas.
#>
[CmdletBinding()]
param(
    [ValidateSet('minimal', 'standard', 'forensics')]
    [string]$Profile = 'forensics',
    [switch]$DryRun,
    [string]$ManifestPath = ''
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $base = if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) { $env:ProgramData } else { $env:TEMP }
    $ManifestPath = Join-Path $base 'SentinelAgent\tools-installed.txt'
}

function Write-ToolLog {
    param([string]$Message)
    Write-Output "[sentinel-tools] $Message"
}

function Test-CmdletAvailable {
    param([string]$Name)
    return [bool](Get-Command -Name $Name -ErrorAction SilentlyContinue)
}

if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') {
    throw 'install-agent-tools.ps1 debe ejecutarse en Windows'
}

Write-ToolLog "Perfil: $Profile; dry-run: $DryRun"

$requiredCmdlets = @(
    'Invoke-RestMethod',
    'ConvertTo-Json',
    'Get-CimInstance',
    'Get-NetIPAddress',
    'Get-NetFirewallProfile',
    'New-NetFirewallRule',
    'Get-NetTCPConnection',
    'Get-Disk',
    'Get-Volume',
    'Get-WinEvent',
    'Get-ScheduledTask',
    'Get-LocalUser'
)
$optionalCmdlets = @(
    'Get-MpComputerStatus',
    'Update-MpSignature',
    'Set-NetFirewallProfile',
    'Get-Service',
    'Stop-Process'
)

$missingRequiredModules = New-Object System.Collections.ArrayList
$missingOptional = New-Object System.Collections.ArrayList
$missingRequired = New-Object System.Collections.ArrayList

if ($Profile -eq 'minimal') {
    $requiredCmdlets = @('Invoke-RestMethod', 'ConvertTo-Json', 'Get-CimInstance')
    $optionalCmdlets = @()
}

foreach ($cmdlet in $requiredCmdlets) {
    if (-not (Test-CmdletAvailable $cmdlet)) {
        [void]$missingRequired.Add($cmdlet)
        [void]$missingRequiredModules.Add($cmdlet)
    }
}
foreach ($cmdlet in $optionalCmdlets) {
    if (-not (Test-CmdletAvailable $cmdlet)) {
        [void]$missingOptional.Add($cmdlet)
    }
}

# Intentar habilitar Defender en Windows Server si falta el cmdlet.
if ($Profile -ne 'minimal' -and -not (Test-CmdletAvailable 'Get-MpComputerStatus')) {
    if (Test-CmdletAvailable 'Install-WindowsFeature') {
        Write-ToolLog 'Get-MpComputerStatus ausente; intentando habilitar Windows-Defender (best-effort)'
        if (-not $DryRun) {
            try {
                Install-WindowsFeature -Name 'Windows-Defender' -ErrorAction Stop | Out-Null
            } catch {
                Write-Warning "No se pudo habilitar Windows-Defender: $($_.Exception.Message)"
            }
        }
    } else {
        Write-Warning 'Get-MpComputerStatus ausente y Install-WindowsFeature no está disponible en este Windows'
    }
}

# Actualizar firmas de Defender best-effort (no bloquea si no hay red).
if ($Profile -ne 'minimal' -and (Test-CmdletAvailable 'Update-MpSignature')) {
    if ($DryRun) {
        Write-ToolLog 'DRY-RUN: ejecutaría Update-MpSignature'
    } else {
        try {
            Update-MpSignature -ErrorAction Stop
            Write-ToolLog 'Firmas de Microsoft Defender actualizadas'
        } catch {
            Write-Warning "No se pudieron actualizar firmas de Defender: $($_.Exception.Message)"
        }
    }
}

# Herramientas opcionales de forense/Sysinternals vía winget o choco (best-effort).
$optionalPackages = @()
if ($Profile -eq 'forensics') {
    $optionalPackages += @(
        @{ Id = 'Microsoft.Sysinternals.Suite'; Choco = 'sysinternals' }
    )
}
foreach ($pkg in $optionalPackages) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    $choco = Get-Command choco -ErrorAction SilentlyContinue
    if ($winget) {
        if ($DryRun) {
            Write-ToolLog "DRY-RUN: winget install --id $($pkg.Id) --silent --accept-package-agreements --accept-source-agreements"
        } else {
            try {
                & winget install --id $pkg.Id --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
                if ($LASTEXITCODE -ne 0) {
                    Write-Warning "winget devolvió código $LASTEXITCODE para $($pkg.Id); se continúa"
                }
            } catch {
                Write-Warning "winget no pudo instalar $($pkg.Id): $($_.Exception.Message)"
            }
        }
    } elseif ($choco) {
        if ($DryRun) {
            Write-ToolLog "DRY-RUN: choco install $($pkg.Choco) -y"
        } else {
            try {
                & choco install $pkg.Choco -y --no-progress
                if ($LASTEXITCODE -ne 0) {
                    Write-Warning "choco devolvió código $LASTEXITCODE para $($pkg.Choco); se continúa"
                }
            } catch {
                Write-Warning "choco no pudo instalar $($pkg.Choco): $($_.Exception.Message)"
            }
        }
    } else {
        Write-ToolLog "Sin winget/choco; $($pkg.Id) no se instala (opcional)"
    }
}

# Inventario de comandos/binarios relevantes.
$toolsToCheck = @(
    'powershell.exe', 'pwsh', 'curl.exe', 'Get-WinEvent', 'Get-NetTCPConnection',
    'New-NetFirewallRule', 'Get-NetFirewallProfile', 'Get-MpComputerStatus',
    'Update-MpSignature', 'Get-Disk', 'Get-Volume', 'Get-ScheduledTask',
    'Get-LocalUser', 'Get-CimInstance', 'wbadmin', 'vssadmin', 'diskpart',
    'procdump', 'winpmem', 'sysinternals'
)
$manifestLines = New-Object System.Collections.ArrayList
[void]$manifestLines.Add("profile=$Profile")
$presentCount = 0
$missingCount = 0
foreach ($tool in $toolsToCheck) {
    $cmd = Get-Command -Name $tool -ErrorAction SilentlyContinue
    if ($cmd) {
        $presentCount++
        $location = $cmd.Source
        if ([string]::IsNullOrWhiteSpace($location)) { $location = $cmd.Name }
        [void]$manifestLines.Add("$tool=$location")
        Write-ToolLog "OK $tool -> $location"
    } else {
        $missingCount++
        [void]$manifestLines.Add("$tool=MISSING")
    }
}

if ($missingRequired.Count -gt 0) {
    Write-Warning "Componentes requeridos ausentes: $($missingRequired -join ', ')"
    if (-not $DryRun) {
        # Windows PowerShell 5.1 / Server moderno debe tener estos cmdlets; fallar
        # explícitamente evita instalar un agente que no podrá ejecutar su contrato.
        throw "Faltan componentes requeridos de Windows: $($missingRequired -join ', ')"
    }
}

if ($DryRun) {
    Write-ToolLog 'DRY-RUN completado; no se modificó el sistema'
    exit 0
}

$parent = Split-Path -Parent $ManifestPath
if (-not [string]::IsNullOrWhiteSpace($parent)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}
Set-Content -LiteralPath $ManifestPath -Value $manifestLines -Encoding UTF8
Write-ToolLog "Manifiesto escrito en $ManifestPath"
Write-ToolLog "TOOLS_INSTALL_OK profile=$Profile present=$presentCount missing=$missingCount required_missing=$($missingRequired.Count)"
