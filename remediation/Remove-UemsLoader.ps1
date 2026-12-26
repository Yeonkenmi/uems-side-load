#Requires -Version 5.1
<#
.SYNOPSIS
    Containment / remediation for the UEMS-themed staged loader
    (trojan.ulise/dllhijack -> rogue ManageEngine Endpoint Central RMM).

.DESCRIPTION
    Removes the KNOWN host artifacts of this intrusion:
      - persistence (Run key "KritaUpdater", task "\Microsoft\Krita")
      - the attacker-controlled ManageEngine / Endpoint Central (UEMS) agent
      - the fake "ManageEngineCA" root CA from the certificate stores
      - the fodhelper/ms-settings UAC-bypass registry hijack
      - dropped files (krita.dat, UEMSAgent.msi/.mst, DMRootCA*.crt, logs, the
        GUP.exe + libcurl.dll side-load pair)
      - (optional) host + firewall blocks for the C2 infrastructure

    !!! THIS DOES NOT GUARANTEE A CLEAN HOST. The attacker had admin-level RMM
    control. Treat an impacted machine as fully compromised: REIMAGE it, and
    rotate every credential used or stored on it. This script is for
    containment, EDR-assisted cleanup, and lab use.

.PARAMETER DryRun
    Show what WOULD be done without changing anything. Run this first.

.PARAMETER Block
    Also add hosts-file + outbound firewall blocks for the known C2.

.PARAMETER LogPath
    Where to write the action log.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Remove-UemsLoader.ps1 -DryRun
    powershell -ExecutionPolicy Bypass -File .\Remove-UemsLoader.ps1 -Block
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Block,
    [string]$LogPath = "$env:ProgramData\uems_removal_$(Get-Date -Format yyyyMMdd_HHmmss).log"
)

$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Known IOCs (from static analysis of libcurl_1266.dll / stage-2)
# ---------------------------------------------------------------------------
$IOC = [ordered]@{
    RunKeyPath   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    RunKeyName   = 'KritaUpdater'
    TaskPath     = '\Microsoft\'
    TaskName     = 'Krita'
    CertSubjects = @('ManageEngineCA', 'ManageEngineCA-DS-CA')  # O=Zoho Corporation, self-signed 2026-12-06
    DroppedNames = @(
        'krita.dat','UEMSAgent.msi','UEMSAgent.mst','DMRootCA.crt',
        'DMRootCA-Server.crt','steps.log','Agentinstalllog.txt',
        'DCAgentServerInfo.json','libcurl.dll','GUP.exe'
    )
    AgentMatch   = @('ManageEngine','Endpoint Central','Desktop Central','UEMS','DCAgent')
    ProcNames    = @('GUP')                                     # signed side-load host
    C2Ip         = @('43.224.224.26')
    C2Domains    = @('ccc.kkkog.com','kkkkwb.com','www.kkkkwb.com')
    SearchDirs   = @($env:APPDATA,$env:LOCALAPPDATA,$env:TEMP,$env:ProgramData,
                     $env:USERPROFILE,"$env:SystemRoot\Temp")
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Write-Log {
    param([string]$Msg,[string]$Level='INFO')
    $line = "{0} [{1}] {2}" -f (Get-Date -Format 'HH:mm:ss'),$Level,$Msg
    switch ($Level) {
        'OK'   { Write-Host $line -ForegroundColor Green }
        'WARN' { Write-Host $line -ForegroundColor Yellow }
        'ERR'  { Write-Host $line -ForegroundColor Red }
        'ACT'  { Write-Host $line -ForegroundColor Cyan }
        default{ Write-Host $line }
    }
    try { Add-Content -Path $LogPath -Value $line -ErrorAction SilentlyContinue } catch {}
}

function Invoke-Action {
    param([string]$What,[scriptblock]$Do)
    if ($DryRun) { Write-Log "DRY-RUN would: $What" 'ACT'; return }
    Write-Log "DOING: $What" 'ACT'
    try { & $Do; Write-Log "done: $What" 'OK' }
    catch { Write-Log "failed: $What -> $($_.Exception.Message)" 'ERR' }
}

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Log 'Must run elevated (Administrator). Re-launch in an elevated PowerShell.' 'ERR'
        exit 1
    }
}

# ---------------------------------------------------------------------------
Assert-Admin
Write-Log "=== UEMS loader remediation  (DryRun=$DryRun  Block=$Block) ===" 'WARN'
Write-Log "Log: $LogPath"

# 1) Kill the side-load host process ---------------------------------------
foreach ($n in $IOC.ProcNames) {
    Get-Process -Name $n -ErrorAction SilentlyContinue | ForEach-Object {
        $proc = $_
        Invoke-Action "kill process $($proc.ProcessName) (PID $($proc.Id))" {
            Stop-Process -Id $proc.Id -Force
        }
    }
}
# rundll32 instances that have the malicious DLL loaded (best-effort)
Get-Process -Name rundll32 -ErrorAction SilentlyContinue | ForEach-Object {
    $p = $_
    $hit = $false
    try { $hit = $p.Modules | Where-Object { $_.ModuleName -match 'libcurl' } } catch {}
    if ($hit) {
        Invoke-Action "kill rundll32 (PID $($p.Id)) hosting libcurl*.dll" { Stop-Process -Id $p.Id -Force }
    }
}

# 2) Persistence ------------------------------------------------------------
if (Get-ItemProperty -Path $IOC.RunKeyPath -Name $IOC.RunKeyName -ErrorAction SilentlyContinue) {
    Invoke-Action "remove Run value $($IOC.RunKeyName)" {
        Remove-ItemProperty -Path $IOC.RunKeyPath -Name $IOC.RunKeyName -Force
    }
} else { Write-Log "Run value $($IOC.RunKeyName) not present" 'OK' }

$task = Get-ScheduledTask -TaskPath $IOC.TaskPath -TaskName $IOC.TaskName -ErrorAction SilentlyContinue
if ($task) {
    Invoke-Action "delete scheduled task $($IOC.TaskPath)$($IOC.TaskName)" {
        Unregister-ScheduledTask -TaskPath $IOC.TaskPath -TaskName $IOC.TaskName -Confirm:$false
    }
} else { Write-Log "scheduled task $($IOC.TaskPath)$($IOC.TaskName) not present" 'OK' }

# 3) Rogue ManageEngine / UEMS agent ---------------------------------------
#    stop + disable services, then run their silent uninstall strings.
$svcs = Get-Service -ErrorAction SilentlyContinue | Where-Object {
    $s=$_; $IOC.AgentMatch | Where-Object { $s.DisplayName -match $_ -or $s.Name -match $_ }
}
foreach ($s in $svcs) {
    Write-Log "found agent service: $($s.Name) / '$($s.DisplayName)' ($($s.Status))" 'WARN'
    Invoke-Action "stop+disable service $($s.Name)" {
        Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
        Set-Service  -Name $s.Name -StartupType Disabled -ErrorAction SilentlyContinue
    }
}

$uninstRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$apps = Get-ItemProperty $uninstRoots -ErrorAction SilentlyContinue | Where-Object {
    $a=$_; $a.DisplayName -and ($IOC.AgentMatch | Where-Object { $a.DisplayName -match $_ })
}
foreach ($a in $apps) {
    Write-Log "found installed program: '$($a.DisplayName)'  (uninstall: $($a.UninstallString))" 'WARN'
    if ($a.PSChildName -match '^\{[0-9A-Fa-f-]+\}$') {
        Invoke-Action "msiexec /x $($a.PSChildName) silent" {
            Start-Process msiexec.exe -ArgumentList "/x $($a.PSChildName) /qn /norestart" -Wait
        }
    } elseif ($a.UninstallString) {
        Invoke-Action "run uninstall string for '$($a.DisplayName)'" {
            cmd.exe /c $a.UninstallString
        }
    }
}
if (-not $svcs -and -not $apps) { Write-Log 'no ManageEngine/UEMS agent found installed' 'OK' }

# 4) Fake root CA ------------------------------------------------------------
$storePaths = @(
    'Cert:\LocalMachine\Root','Cert:\LocalMachine\CA','Cert:\LocalMachine\AuthRoot',
    'Cert:\CurrentUser\Root','Cert:\CurrentUser\CA'
)
foreach ($sp in $storePaths) {
    Get-ChildItem -Path $sp -ErrorAction SilentlyContinue | Where-Object {
        $c=$_; ($IOC.CertSubjects | Where-Object { $c.Subject -match $_ }) -and ($c.Subject -match 'Zoho')
    } | ForEach-Object {
        $cert=$_
        Write-Log "rogue CA in ${sp}: $($cert.Subject)  THUMB=$($cert.Thumbprint)" 'WARN'
        Invoke-Action "remove cert $($cert.Thumbprint) from $sp" {
            Remove-Item -Path (Join-Path $sp $cert.Thumbprint) -Force
        }
    }
}

# 5) UAC-bypass registry hijack (fodhelper / ms-settings) -------------------
$hijack = 'HKCU:\Software\Classes\ms-settings\shell\open\command'
if (Test-Path $hijack) {
    Write-Log "found ms-settings shell hijack (fodhelper UAC bypass)" 'WARN'
    Invoke-Action "remove $hijack tree" {
        Remove-Item -Path 'HKCU:\Software\Classes\ms-settings\shell' -Recurse -Force
    }
} else { Write-Log 'ms-settings hijack not present' 'OK' }

# 6) Dropped files ----------------------------------------------------------
$found = @()
foreach ($d in ($IOC.SearchDirs | Select-Object -Unique | Where-Object { $_ -and (Test-Path $_) })) {
    foreach ($name in $IOC.DroppedNames) {
        Get-ChildItem -Path $d -Filter $name -Recurse -Force -ErrorAction SilentlyContinue |
            ForEach-Object { $found += $_.FullName }
    }
}
$found = $found | Select-Object -Unique
foreach ($f in $found) {
    Invoke-Action "delete dropped file $f" { Remove-Item -LiteralPath $f -Force }
}
if (-not $found) { Write-Log 'no dropped files matched in searched dirs' 'OK' }

# 7) Optional network containment ------------------------------------------
if ($Block) {
    $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
    foreach ($dom in $IOC.C2Domains) {
        if (-not (Select-String -Path $hosts -Pattern ([regex]::Escape($dom)) -Quiet -ErrorAction SilentlyContinue)) {
            Invoke-Action "sinkhole $dom in hosts file" {
                Add-Content -Path $hosts -Value "0.0.0.0 $dom   # UEMS-loader C2 block"
            }
        }
    }
    foreach ($ip in $IOC.C2Ip) {
        if (-not (Get-NetFirewallRule -DisplayName "Block UEMS C2 $ip" -ErrorAction SilentlyContinue)) {
            Invoke-Action "firewall block outbound to $ip" {
                New-NetFirewallRule -DisplayName "Block UEMS C2 $ip" -Direction Outbound `
                    -RemoteAddress $ip -Action Block -Profile Any | Out-Null
            }
        }
    }
}

# ---------------------------------------------------------------------------
Write-Log "=== remediation pass complete ===" 'WARN'
Write-Log "NEXT: this machine was under full RMM control. REIMAGE it and rotate" 'WARN'
Write-Log "      ALL credentials (local, domain, browser-saved, tokens). Hunt for" 'WARN'
Write-Log "      anything the operator may have deployed via the RMM channel." 'WARN'
if ($DryRun) { Write-Log "DRY-RUN only -- nothing was changed. Re-run without -DryRun to apply." 'WARN' }
