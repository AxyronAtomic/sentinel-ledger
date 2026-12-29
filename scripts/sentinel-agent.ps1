<#
.SYNOPSIS
Sentinel Ledger Agent for Windows (PowerShell 5.1+).

.DESCRIPTION
Lightweight HTTP agent implementing the Sentinel Ledger agent contract:
check-in (metrics, controls, hardening), command polling and ACK, simulated by
default unless SENTINEL_AGENT_LIVE=1 is set.

Environment variables:
  SENTINEL_URL               Backend base URL (default http://127.0.0.1:3000)
  AGENT_TOKEN                Asset agent token (agt_...)
  SENTINEL_AGENT_INTERVAL    Seconds between check-ins (default 30)
  SENTINEL_AGENT_LIVE=1      Execute real host actions (firewall, isolation, kill)
  SENTINEL_AGENT_STATE_DIR   State/log directory (default ProgramData\SentinelAgent)
  SENTINEL_AGENT_ENV_FILE    Optional KEY=VALUE env file
  SENTINEL_SERVER_IP         Sentinel server IP preserved while isolating

.EXAMPLE
  $env:AGENT_TOKEN='agt_...'; $env:SENTINEL_URL='https://sentinel.example'; .\sentinel-agent.ps1 -Once
#>
[CmdletBinding()]
param(
    [switch]$Once,
    [switch]$Version,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
$script:AgentVersion = '1.3.0'

if ($Version) {
    Write-Output "sentinel-agent $($script:AgentVersion)"
    exit 0
}
if ($Help) {
    Get-Help $PSCommandPath -Detailed
    exit 0
}

$envFile = $env:SENTINEL_AGENT_ENV_FILE
if ([string]::IsNullOrWhiteSpace($envFile)) {
    $envFile = Join-Path $env:ProgramData 'SentinelAgent\agent.env'
}
if ([string]::IsNullOrWhiteSpace($env:AGENT_TOKEN) -and (Test-Path -LiteralPath $envFile)) {
    foreach ($line in Get-Content -LiteralPath $envFile) {
        if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2].Trim(), 'Process')
        }
    }
}

$SentinelUrl = if (-not [string]::IsNullOrWhiteSpace($env:SENTINEL_URL)) { $env:SENTINEL_URL.TrimEnd('/') } else { 'http://127.0.0.1:3000' }
$AgentToken = $env:AGENT_TOKEN
if ([string]::IsNullOrWhiteSpace($AgentToken)) {
    [Console]::Error.WriteLine('AGENT_TOKEN es obligatorio (token agt_... del activo)')
    exit 2
}
$Interval = 30
if ($env:SENTINEL_AGENT_INTERVAL -and ($env:SENTINEL_AGENT_INTERVAL -as [int]) -ge 5) {
    $Interval = [int]$env:SENTINEL_AGENT_INTERVAL
}
$Live = ($env:SENTINEL_AGENT_LIVE -eq '1')
$StateDir = if (-not [string]::IsNullOrWhiteSpace($env:SENTINEL_AGENT_STATE_DIR)) {
    $env:SENTINEL_AGENT_STATE_DIR
} else {
    Join-Path $env:ProgramData 'SentinelAgent'
}
$ServerIp = $env:SENTINEL_SERVER_IP
$IsolatePrefix = 'Sentinel-Isolate'
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
$LogFile = Join-Path $StateDir 'agent.log'

function Write-AgentLog {
    param([string]$Message)
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $line = "$stamp $Message"
    try { Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 } catch { }
    Write-Host $line
}

Write-AgentLog ("agente {0} en modo {1}" -f $script:AgentVersion, $(if ($Live) { 'LIVE (acciones reales)' } else { 'simulación (SENTINEL_AGENT_LIVE=0)' }))

function Invoke-AgentApi {
    param(
        [ValidateSet('GET', 'POST', 'PUT', 'DELETE')]
        [string]$Method,
        [string]$Path,
        [object]$Body
    )
    $headers = @{ Authorization = "Bearer $AgentToken" }
    $uri = "$SentinelUrl$Path"
    if ($null -ne $Body) {
        $json = $Body | ConvertTo-Json -Depth 14 -Compress
        return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -ContentType 'application/json' -Body $json -TimeoutSec 30
    }
    return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -TimeoutSec 30
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-SafeData {
    param([scriptblock]$Action, [int]$MaxItems = 200)
    try {
        $result = & $Action
        if ($null -eq $result) { return @() }
        return @($result | Select-Object -First $MaxItems)
    } catch {
        return @("error: $($_.Exception.Message)")
    }
}

function Get-AgentState {
    $osInfo = Get-CimInstance Win32_OperatingSystem
    $os = ("{0} {1}" -f $osInfo.Caption, $osInfo.Version)
    if ($os.Length -gt 120) { $os = $os.Substring(0, 120) }

    $cpu = 0.0
    try {
        $cpuSamples = @(Get-CimInstance Win32_Processor | ForEach-Object { $_.LoadPercentage } | Where-Object { $null -ne $_ })
        if ($cpuSamples.Count -gt 0) {
            $cpu = [Math]::Round((($cpuSamples | Measure-Object -Average).Average), 2)
        }
    } catch { $cpu = 0.0 }

    $memory = 0.0
    try {
        $total = [double]$osInfo.TotalVisibleMemorySize
        $free = [double]$osInfo.FreePhysicalMemory
        if ($total -gt 0) { $memory = [Math]::Round((1.0 - ($free / $total)) * 100.0, 2) }
    } catch { $memory = 0.0 }

    $disk = 0.0
    try {
        $systemDrive = $env:SystemDrive
        if ([string]::IsNullOrWhiteSpace($systemDrive)) { $systemDrive = 'C:' }
        $diskInfo = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $systemDrive)
        if ($diskInfo -and $diskInfo.Size -gt 0) {
            $disk = [Math]::Round(($diskInfo.Size - $diskInfo.FreeSpace) / $diskInfo.Size * 100.0, 2)
        }
    } catch { $disk = 0.0 }

    $ip = ''
    try {
        $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
            $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*'
        } | Sort-Object InterfaceMetric)
        if ($addresses.Count -gt 0) { $ip = $addresses[0].IPAddress }
    } catch {
        try {
            $ip = [System.Net.Dns]::GetHostAddresses($env:COMPUTERNAME) |
                Where-Object { $_.AddressFamily -eq 'InterNetwork' -and -not $_.IPAddressToString.StartsWith('127.') } |
                Select-Object -First 1 -ExpandProperty IPAddressToString
        } catch { $ip = '' }
    }
    if ([string]::IsNullOrWhiteSpace($ip)) { $ip = '127.0.0.1' }

    $controls = New-Object System.Collections.ArrayList
    $hardening = New-Object System.Collections.ArrayList

    $firewallStatus = 'disabled'
    $firewallName = 'windows-firewall'
    $firewallVersion = ''
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        $disabledProfiles = @($profiles | Where-Object { -not $_.Enabled })
        if ($profiles.Count -gt 0 -and $disabledProfiles.Count -eq 0) {
            $firewallStatus = 'enabled'
        }
        $firewallVersion = 'Windows Defender Firewall'
    } catch {
        $firewallStatus = 'unknown'
    }
    [void]$controls.Add([ordered]@{
        control_type = 'firewall'; name = $firewallName; status = $firewallStatus;
        version = $firewallVersion; detail = 'detectado por agente sentinel'
    })
    [void]$hardening.Add([ordered]@{
        check_name = 'firewall_enabled';
        status = $(if ($firewallStatus -eq 'enabled') { 'passed' } else { 'failed' });
        severity = 'alta';
        detail = "Firewall $firewallName`: $firewallStatus";
        recommendation = 'Activar Windows Defender Firewall en todos los perfiles'
    })

    $avStatus = 'disabled'
    $avName = 'none'
    $avVersion = ''
    try {
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
            $mp = Get-MpComputerStatus
            $avName = 'microsoft-defender'
            $avVersion = [string]$mp.AMProductVersion
            if ($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled) {
                $avStatus = 'active'
            } elseif ($mp.AntivirusEnabled) {
                $avStatus = 'ok'
            }
        }
    } catch { }
    if ($avStatus -eq 'disabled') {
        $avServices = @('WinDefend', 'SophosSafestore64', 'ekrn', 'McShield', 'SepMasterService', 'Sense')
        foreach ($svcName in $avServices) {
            $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -eq 'Running') {
                $avName = $svcName
                $avStatus = 'active'
                break
            }
        }
    }
    [void]$controls.Add([ordered]@{
        control_type = 'antivirus'; name = $avName; status = $avStatus;
        version = $avVersion; detail = 'detectado por agente sentinel'
    })
    [void]$hardening.Add([ordered]@{
        check_name = 'antivirus_active';
        status = $(if ($avStatus -in @('active', 'ok')) { 'passed' } else { 'failed' });
        severity = 'alta';
        detail = "Antivirus $avName`: $avStatus";
        recommendation = 'Instalar y activar antivirus/EDR en el host'
    })

    $edrActive = $false
    $edrName = 'edr-agent'
    foreach ($svcName in @('CSFalconService', 'SentinelAgent', 'osqueryd', 'WazuhSvc', 'CbDefense')) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') {
            $edrActive = $true
            $edrName = $svcName
            break
        }
    }
    [void]$controls.Add([ordered]@{
        control_type = 'edr'; name = $edrName;
        status = $(if ($edrActive) { 'active' } else { 'disabled' });
        detail = $(if ($edrActive) { 'EDR detectado por servicio' } else { 'sin EDR detectado' })
    })
    [void]$hardening.Add([ordered]@{
        check_name = 'edr_active';
        status = $(if ($edrActive) { 'passed' } else { 'failed' });
        severity = 'media';
        detail = $(if ($edrActive) { 'EDR: activo' } else { 'EDR: no detectado' });
        recommendation = 'Desplegar agente EDR compatible'
    })

    return [ordered]@{
        ip = $ip
        os = $os
        metrics = [ordered]@{
            cpu_percent = [double]$cpu
            memory_percent = [double]$memory
            disk_percent = [double]$disk
        }
        controls = @($controls)
        hardening = @($hardening)
    }
}

function Invoke-AgentIsolate {
    if (-not $Live) { return [ordered]@{ simulated = $true; isolated = $true } }
    if (-not (Test-IsAdministrator)) { return [ordered]@{ error = 'se requieren permisos de administrador' } }
    $stateFile = Join-Path $StateDir 'firewall-before.json'
    if (-not (Test-Path -LiteralPath $stateFile)) {
        $before = @(Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
        ($before | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $stateFile -Encoding UTF8
    }
    Get-NetFirewallRule -DisplayName "${IsolatePrefix}-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
    $null = New-NetFirewallRule -DisplayName "${IsolatePrefix}-Allow-Loopback-Out" -Direction Outbound -Action Allow -RemoteAddress @('127.0.0.1', '::1') -Profile Any
    $null = New-NetFirewallRule -DisplayName "${IsolatePrefix}-Allow-Loopback-In" -Direction Inbound -Action Allow -RemoteAddress @('127.0.0.1', '::1') -Profile Any
    if (-not [string]::IsNullOrWhiteSpace($ServerIp)) {
        $null = New-NetFirewallRule -DisplayName "${IsolatePrefix}-Allow-Server-Out" -Direction Outbound -Action Allow -RemoteAddress $ServerIp -Profile Any
        $null = New-NetFirewallRule -DisplayName "${IsolatePrefix}-Allow-Server-In" -Direction Inbound -Action Allow -RemoteAddress $ServerIp -Profile Any
    }
    $null = New-NetFirewallRule -DisplayName "${IsolatePrefix}-Allow-Dhcp-Out" -Direction Outbound -Action Allow -Protocol UDP -RemotePort 67,68 -Profile Any
    return [ordered]@{ applied = $true; isolated = $true; tool = 'windows-firewall' }
}

function Invoke-AgentRestore {
    if (-not $Live) { return [ordered]@{ simulated = $true; isolated = $false } }
    if (-not (Test-IsAdministrator)) { return [ordered]@{ error = 'se requieren permisos de administrador' } }
    $stateFile = Join-Path $StateDir 'firewall-before.json'
    Get-NetFirewallRule -DisplayName "${IsolatePrefix}-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $stateFile) {
        $before = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        foreach ($profile in @($before)) {
            try {
                Set-NetFirewallProfile -Name $profile.Name -Enabled ([bool]$profile.Enabled) `
                    -DefaultInboundAction $profile.DefaultInboundAction `
                    -DefaultOutboundAction $profile.DefaultOutboundAction
            } catch { }
        }
        Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
    } else {
        Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow -DefaultInboundAction Block
    }
    return [ordered]@{ applied = $true; isolated = $false; tool = 'windows-firewall' }
}

function Invoke-AgentEnableFirewall {
    if (-not $Live) { return [ordered]@{ simulated = $true; status = 'enabled' } }
    if (-not (Test-IsAdministrator)) { return [ordered]@{ error = 'se requieren permisos de administrador' } }
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
    return [ordered]@{ applied = $true; status = 'enabled'; tool = 'windows-firewall' }
}

function Invoke-AgentUpdateAntivirus {
    if (-not $Live) { return [ordered]@{ simulated = $true; status = 'active' } }
    if (Get-Command Update-MpSignature -ErrorAction SilentlyContinue) {
        Update-MpSignature -ErrorAction Stop
        return [ordered]@{ applied = $true; status = 'active'; tool = 'microsoft-defender' }
    }
    return [ordered]@{ error = 'Microsoft Defender no disponible para actualizar firmas' }
}

function Invoke-AgentScanVulnerabilities {
    $hotfixes = 0
    try { $hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue).Count } catch { $hotfixes = 0 }
    $upgradable = $null
    $note = 'Get-WindowsUpdate no disponible; revisar Windows Update'
    if (Get-Command Get-WindowsUpdate -ErrorAction SilentlyContinue) {
        try {
            $upgradable = @(Get-WindowsUpdate -ErrorAction SilentlyContinue).Count
            $note = 'Get-WindowsUpdate'
        } catch { }
    }
    return [ordered]@{
        hotfixes_installed = $hotfixes
        upgradable_packages = $upgradable
        live = $Live
        note = $note
    }
}

function Invoke-AgentForensics {
    if (-not $Live) {
        # Simulación: solo devuelve metadatos, no ejecuta recolección intrusiva.
    }
    $collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $artifacts = New-Object System.Collections.ArrayList

    $meta = [ordered]@{
        hostname = $env:COMPUTERNAME
        platform = [System.Environment]::OSVersion.VersionString
        user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
    [void]$artifacts.Add([ordered]@{ type = 'host_metadata'; collected_at = $collectedAt; data = @($meta | ConvertTo-Json -Compress) })
    [void]$artifacts.Add([ordered]@{
        type = 'process_list'; collected_at = $collectedAt;
        data = @(Get-SafeData { Get-CimInstance Win32_Process | Select-Object Name, ProcessId, ParentProcessId, ExecutablePath, CommandLine | ConvertTo-Json -Depth 3 } 300)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'network_connections'; collected_at = $collectedAt;
        data = @(Get-SafeData {
            $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess
            $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess
            @{ tcp = @($tcp); udp = @($udp) } | ConvertTo-Json -Depth 4
        } 100)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'logged_users'; collected_at = $collectedAt;
        data = @(Get-SafeData { (cmd.exe /c "quser 2>nul") })
    })
    [void]$artifacts.Add([ordered]@{
        type = 'services'; collected_at = $collectedAt;
        data = @(Get-SafeData { Get-Service | Select-Object Name, DisplayName, Status, StartType | ConvertTo-Json -Depth 2 } 400)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'scheduled_tasks'; collected_at = $collectedAt;
        data = @(Get-SafeData { Get-ScheduledTask -ErrorAction SilentlyContinue | Select-Object TaskName, TaskPath, State | ConvertTo-Json -Depth 2 } 400)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'auth_events'; collected_at = $collectedAt;
        data = @(Get-SafeData {
            Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4672, 4688; StartTime = (Get-Date).AddHours(-1) } -MaxEvents 200 -ErrorAction Stop |
                Select-Object TimeCreated, Id, ProviderName, Message | ConvertTo-Json -Depth 2
        } 200)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'local_users'; collected_at = $collectedAt;
        data = @(Get-SafeData { Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, LastLogon, Description | ConvertTo-Json -Depth 2 } 100)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'autoruns_registry'; collected_at = $collectedAt;
        data = @(Get-SafeData {
            $paths = @(
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
            )
            foreach ($p in $paths) {
                if (Test-Path $p) {
                    $item = Get-ItemProperty $p
                    $item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } |
                        ForEach-Object { "$p :: $($_.Name) = $($_.Value)" }
                }
            }
        } 200)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'defender_status'; collected_at = $collectedAt;
        data = @(Get-SafeData {
            if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
                Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AMProductVersion, AntivirusSignatureVersion, AntivirusSignatureLastUpdated | ConvertTo-Json -Depth 2
            } else { 'Microsoft Defender cmdlets no disponibles' }
        } 10)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'disk_volumes'; collected_at = $collectedAt;
        data = @(Get-SafeData { Get-Volume -ErrorAction SilentlyContinue | Select-Object DriveLetter, FileSystemLabel, FileSystem, Size, SizeRemaining | ConvertTo-Json -Depth 2 } 50)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'disk_layout'; collected_at = $collectedAt;
        data = @(Get-SafeData { Get-Disk -ErrorAction SilentlyContinue | Select-Object Number, FriendlyName, PartitionStyle, Size, OperationalStatus | ConvertTo-Json -Depth 2 } 50)
    })
    [void]$artifacts.Add([ordered]@{
        type = 'memory_overview'; collected_at = $collectedAt;
        data = @(Get-SafeData { Get-CimInstance Win32_OperatingSystem | Select-Object TotalVisibleMemorySize, FreePhysicalMemory, TotalVirtualMemorySize, FreeVirtualMemory | ConvertTo-Json -Depth 2; Get-CimInstance Win32_PageFileUsage | Select-Object Name, AllocatedBaseSize, CurrentUsage | ConvertTo-Json -Depth 2 } 20)
    })
    $toolNames = @('powershell.exe', 'pwsh', 'curl.exe', 'Get-WinEvent', 'Get-NetTCPConnection',
        'New-NetFirewallRule', 'Get-MpComputerStatus', 'Update-MpSignature', 'Get-Disk', 'Get-Volume',
        'Get-ScheduledTask', 'Get-LocalUser', 'wbadmin', 'vssadmin', 'diskpart', 'procdump', 'winpmem', 'sysinternals')
    $toolInventory = foreach ($toolName in $toolNames) {
        $found = Get-Command -Name $toolName -ErrorAction SilentlyContinue
        if ($found) {
            $location = if ($found.Source) { $found.Source } else { $found.Name }
            "$toolName=$location"
        } else {
            "$toolName=MISSING"
        }
    }
    [void]$artifacts.Add([ordered]@{
        type = 'tool_inventory'; collected_at = $collectedAt;
        data = @($toolInventory)
    })

    return [ordered]@{
        metadata = [ordered]@{
            hostname = $env:COMPUTERNAME
            collected_at = $collectedAt
            artifact_count = $artifacts.Count
        }
        artifacts = @($artifacts)
    }
}

function Invoke-AgentKillProcess {
    param([object]$CommandArgs)
    $target = ''
    if ($null -ne $CommandArgs) {
        if ($CommandArgs.pid) { $target = [string]$CommandArgs.pid }
        elseif ($CommandArgs.name) { $target = [string]$CommandArgs.name }
    }
    if ([string]::IsNullOrWhiteSpace($target)) {
        return [ordered]@{ error = 'args.pid o args.name requerido' }
    }
    if (-not $Live) { return [ordered]@{ simulated = $true; target = $target } }
    if ($target -match '^\d+$') {
        Stop-Process -Id ([int]$target) -Force -ErrorAction Stop
    } else {
        $name = $target -replace '\.exe$', ''
        Get-Process -Name $name -ErrorAction Stop | Stop-Process -Force
    }
    return [ordered]@{ applied = $true; target = $target }
}

function Invoke-AgentCommand {
    param([object]$Command)
    $commandId = [string]$Command.id
    $commandType = [string]$Command.command_type
    $commandArgs = $Command.args
    $status = 'completed'
    $output = [ordered]@{}
    try {
        switch ($commandType) {
            'isolate_network' { $output = Invoke-AgentIsolate }
            'restore_network' { $output = Invoke-AgentRestore }
            'enable_firewall' { $output = Invoke-AgentEnableFirewall }
            'update_antivirus' { $output = Invoke-AgentUpdateAntivirus }
            'scan_vulnerabilities' { $output = Invoke-AgentScanVulnerabilities }
            'collect_forensics' { $output = Invoke-AgentForensics }
            'kill_process' { $output = Invoke-AgentKillProcess -CommandArgs $commandArgs }
            'run_hardening' {
                $state = Get-AgentState
                $output = [ordered]@{ controls = $state.controls; hardening = $state.hardening }
            }
            default {
                $output = [ordered]@{ error = 'comando no soportado por el agente' }
                $status = 'failed'
            }
        }
        if ($output.Contains('error')) { $status = 'failed' }
        if ($status -eq 'completed' -and $commandType -in @('enable_firewall', 'update_antivirus')) {
            $state = Get-AgentState
            $output['controls'] = $state.controls
            $output['hardening'] = $state.hardening
        }
    } catch {
        $status = 'failed'
        $output = [ordered]@{ error = [string]$_.Exception.Message }
    }
    Write-AgentLog "comando $commandType ($commandId) -> $status"
    $ack = [ordered]@{ status = $status; result = $output }
    $null = Invoke-AgentApi -Method POST -Path "/api/agents/commands/$commandId/ack" -Body $ack
}

function Invoke-AgentCheckin {
    $state = Get-AgentState
    $payload = [ordered]@{
        ip = $state.ip
        os = $state.os
        metrics = $state.metrics
        controls = $state.controls
        hardening = $state.hardening
    }
    $response = Invoke-AgentApi -Method POST -Path '/api/agents/checkin' -Body $payload
    $isolated = if ($response.isolated) { 'true' } else { 'false' }
    Write-AgentLog "check-in ok (isolated=$isolated)"
    foreach ($command in @($response.commands)) {
        if ($null -eq $command) { continue }
        Invoke-AgentCommand -Command $command
    }
}

if ($Once) {
    Invoke-AgentCheckin
    exit 0
}
while ($true) {
    try {
        Invoke-AgentCheckin
    } catch {
        Write-AgentLog "check-in falló; reintentando en ${Interval}s: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $Interval
}
