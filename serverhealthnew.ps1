<#
.SYNOPSIS
  Windows Server Migration Pre-Check (2016 -> 2022) for AD DS / DNS / DHCP / File Shares
.DESCRIPTION
  Produces CSV + TXT outputs containing health checks and key configuration snapshots.
.NOTES
  Run elevated. Best run on the source 2016 server (and optionally again on the 2022 target after role install).
#>

[CmdletBinding()]
param(
    [string]$OutputDir = "C:\MigrationHealth",
    [switch]$RunDcDiag,
    [switch]$RunReplicationDetail
)

# -----------------------------
# Helpers
# -----------------------------
function New-OutputDir {
    param([string]$Path)
    if (-not (Test-Path $Path)) { New-Item -Path $Path -ItemType Directory -Force | Out-Null }
}

$global:Results = New-Object System.Collections.Generic.List[object]
$global:LogLines = New-Object System.Collections.Generic.List[string]

function Add-Result {
    param(
        [string]$Category,
        [string]$Check,
        [string]$Status,
        [string]$Details = ""
    )
    $obj = [pscustomobject]@{
        Timestamp = (Get-Date).ToString("s")
        Server    = $env:COMPUTERNAME
        Category  = $Category
        Check     = $Check
        Status    = $Status
        Details   = $Details
    }
    $global:Results.Add($obj) | Out-Null
    $global:LogLines.Add(("{0} [{1}] {2} - {3} :: {4}" -f $obj.Timestamp,$Category,$Check,$Status,$Details)) | Out-Null
}

function Try-Run {
    param(
        [string]$Category,
        [string]$Check,
        [scriptblock]$Script,
        [string]$SuccessMessage = "OK"
    )
    try {
        $out = & $Script
        Add-Result -Category $Category -Check $Check -Status "PASS" -Details ($SuccessMessage + ($(if($out){ " | " + ($out | Out-String).Trim() } else { "" })))
    }
    catch {
        Add-Result -Category $Category -Check $Check -Status "FAIL" -Details ($_.Exception.Message)
    }
}

function Get-EventSummary {
    param(
        [string]$LogName,
        [int]$Hours = 24,
        [int[]]$Levels = @(2,3) # 2=Error, 3=Warning
    )
    $since = (Get-Date).AddHours(-$Hours)
    Get-WinEvent -FilterHashtable @{LogName=$LogName; StartTime=$since} -ErrorAction Stop |
        Where-Object { $Levels -contains $_.Level } |
        Select-Object -First 50 TimeCreated, Id, LevelDisplayName, ProviderName, Message
}

# -----------------------------
# Start
# -----------------------------
New-OutputDir -Path $OutputDir
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$CsvPath = Join-Path $OutputDir "MigrationHealth-$($env:COMPUTERNAME)-$stamp.csv"
$TxtPath = Join-Path $OutputDir "MigrationHealth-$($env:COMPUTERNAME)-$stamp.txt"

Add-Result "General" "Script start" "INFO" "OutputDir=$OutputDir"

# -----------------------------
# General OS / Network
# -----------------------------
Try-Run "General" "OS Version" { (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber) } "Collected"
Try-Run "General" "Uptime" {
    $os = Get-CimInstance Win32_OperatingSystem
    $lastBoot = [Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime)
    [pscustomobject]@{ LastBoot=$lastBoot; UptimeDays=([int]((Get-Date)-$lastBoot).TotalDays) }
} "Collected"

Try-Run "General" "Disk free space" {
    Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
        Select-Object DeviceID, VolumeName,
            @{n="SizeGB";e={[math]::Round($_.Size/1GB,2)}},
            @{n="FreeGB";e={[math]::Round($_.FreeSpace/1GB,2)}},
            @{n="FreePct";e={[math]::Round(($_.FreeSpace/$_.Size)*100,2)}}
} "Collected"

Try-Run "General" "NIC/IP config" {
    Get-NetIPConfiguration |
        Select-Object InterfaceAlias, IPv4Address, IPv4DefaultGateway, DNSServer, NetProfile
} "Collected"

Try-Run "General" "Pending reboot indicators" {
    $keys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
    )
    $pending = $false
    foreach($k in $keys){ if(Test-Path $k){ $pending = $true } }
    $pfro = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name "PendingFileRenameOperations" -ErrorAction SilentlyContinue)
    if($pfro){ $pending = $true }
    [pscustomobject]@{ PendingReboot = $pending }
} "Collected"

Try-Run "General" "Critical services status" {
    $svcNames = @("LanmanServer","LanmanWorkstation","Netlogon","W32Time","Dnscache")
    Get-Service -Name $svcNames -ErrorAction Stop | Select-Object Name, Status, StartType
} "Collected"

# Event Logs (last 24h warnings/errors)
Try-Run "General" "System event log (24h warn/error sample)" { Get-EventSummary -LogName "System" -Hours 24 } "Collected"
Try-Run "General" "Application event log (24h warn/error sample)" { Get-EventSummary -LogName "Application" -Hours 24 } "Collected"

# -----------------------------
# Role / Feature inventory
# -----------------------------
Try-Run "Roles" "Installed roles/features" {
    Get-WindowsFeature | Where-Object {$_.Installed -eq $true} |
        Select-Object Name, DisplayName, InstallState
} "Collected"

# -----------------------------
# AD DS / DC Health (if DC)
# -----------------------------
$IsDc = $false
try {
    $cs = Get-CimInstance Win32_ComputerSystem
    # DomainRole: 4=BDC, 5=PDC
    if ($cs.DomainRole -in 4,5) { $IsDc = $true }
} catch {}

Add-Result "AD" "Is Domain Controller" "INFO" "IsDc=$IsDc"

if ($IsDc) {

    Try-Run "AD" "AD DS related services" {
        $svcNames = @("NTDS","Netlogon","KDC","DFSR","W32Time","DNS")
        Get-Service -Name $svcNames -ErrorAction Stop | Select-Object Name, Status, StartType
    } "Collected"

    Try-Run "AD" "SYSVOL/NETLOGON shares" {
        Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -in @("SYSVOL","NETLOGON") } |
            Select-Object Name, Path, Description
    } "Collected"

    Try-Run "AD" "FSMO role holders" {
        Import-Module ActiveDirectory -ErrorAction Stop
        [pscustomobject]@{
            SchemaMaster   = (Get-ADForest).SchemaMaster
            DomainNaming   = (Get-ADForest).DomainNamingMaster
            RIDMaster      = (Get-ADDomain).RIDMaster
            PDCEmulator    = (Get-ADDomain).PDCEmulator
            Infrastructure = (Get-ADDomain).InfrastructureMaster
        }
    } "Collected"

    Try-Run "AD" "Time service status" {
        w32tm /query /status
    } "Collected"

    Try-Run "AD" "Replication summary" {
        repadmin /replsummary
    } "Collected"

    if ($RunReplicationDetail) {
        Try-Run "AD" "Replication showrepl" {
            repadmin /showrepl * /csv
        } "Collected"
    }

    if ($RunDcDiag) {
        Try-Run "AD" "DCDIAG (summary)" {
            dcdiag /c /q
        } "Completed (no output means good)"
    } else {
        Add-Result "AD" "DCDIAG skipped" "INFO" "Use -RunDcDiag to run dcdiag /c /q"
    }

    # AD event logs: Directory Service, DFS Replication
    Try-Run "AD" "Directory Service event log (24h warn/error sample)" {
        Get-EventSummary -LogName "Directory Service" -Hours 24
    } "Collected"

    Try-Run "AD" "DFS Replication event log (24h warn/error sample)" {
        Get-EventSummary -LogName "DFS Replication" -Hours 24
    } "Collected"
}

# -----------------------------
# DNS Health
# -----------------------------
Try-Run "DNS" "DNS service status" {
    Get-Service -Name "DNS" -ErrorAction Stop | Select-Object Name, Status, StartType
} "Collected"

Try-Run "DNS" "DNS server settings (forwarders, recursion)" {
    if (Get-Command Get-DnsServerSetting -ErrorAction SilentlyContinue) {
        Get-DnsServerSetting -All -ErrorAction Stop | Select-Object ComputerName, IsRecursiveQueryEnabled, Forwarders, EnableDnsSec
    } else {
        "DnsServer module not available on this host."
    }
} "Collected"

Try-Run "DNS" "DNS zones (name/type/replication)" {
    if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
        Get-DnsServerZone -ErrorAction Stop |
            Select-Object ZoneName, ZoneType, IsDsIntegrated, IsReverseLookupZone, DynamicUpdate, ReplicationScope
    } else {
        "DnsServer module not available on this host."
    }
} "Collected"

Try-Run "DNS" "Basic name resolution tests" {
    $tests = @()
    $domain = $env:USERDNSDOMAIN
    if ([string]::IsNullOrWhiteSpace($domain)) { $domain = (Get-CimInstance Win32_ComputerSystem).Domain }
    $tests += [pscustomobject]@{ Test="Resolve domain"; Target=$domain; Result=(Resolve-DnsName $domain -ErrorAction Stop | Select-Object -First 1 Name, Type, IPAddress | Out-String).Trim() }
    $tests += [pscustomobject]@{ Test="Resolve _ldap SRV"; Target="_ldap._tcp.dc._msdcs.$domain"; Result=(Resolve-DnsName "_ldap._tcp.dc._msdcs.$domain" -Type SRV -ErrorAction Stop | Select-Object -First 2 Name, NameTarget, Port | Out-String).Trim() }
    $tests
} "Collected"

# DNS event log
Try-Run "DNS" "DNS Server event log (24h warn/error sample)" {
    Get-EventSummary -LogName "DNS Server" -Hours 24
} "Collected"

# -----------------------------
# DHCP Health (if DHCP tools available)
# -----------------------------
Try-Run "DHCP" "DHCP service status" {
    Get-Service -Name "DHCPServer" -ErrorAction Stop | Select-Object Name, Status, StartType
} "Collected"

Try-Run "DHCP" "DHCP Server settings / authorization" {
    if (Get-Command Get-DhcpServerInDC -ErrorAction SilentlyContinue) {
        Get-DhcpServerInDC -ErrorAction Stop | Select-Object DnsName, IPAddress
    } else {
        "DhcpServer module not available on this host."
    }
} "Collected"

Try-Run "DHCP" "DHCP scopes" {
    if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) {
        Get-DhcpServerv4Scope -ErrorAction Stop |
            Select-Object ScopeId, Name, State, StartRange, EndRange, SubnetMask, LeaseDuration
    } else {
        "DhcpServer module not available on this host."
    }
} "Collected"

Try-Run "DHCP" "DHCP scope statistics" {
    if (Get-Command Get-DhcpServerv4ScopeStatistics -ErrorAction SilentlyContinue) {
        Get-DhcpServerv4ScopeStatistics -ErrorAction Stop |
            Select-Object ScopeId, Free, InUse, PercentageInUse
    } else {
        "DhcpServer module not available on this host."
    }
} "Collected"

Try-Run "DHCP" "DHCP failover (if configured)" {
    if (Get-Command Get-DhcpServerv4Failover -ErrorAction SilentlyContinue) {
        $fo = Get-DhcpServerv4Failover -ErrorAction Stop
        if ($fo) { $fo | Select-Object Name, PartnerServer, Mode, State, ScopeId } else { "No failover relationships found." }
    } else {
        "DhcpServer module not available on this host."
    }
} "Collected"

# -----------------------------
# File Server / Shares
# -----------------------------
Try-Run "File" "SMB server configuration" {
    Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, EncryptData, RequireSecuritySignature, EnableSecuritySignature
} "Collected"

Try-Run "File" "SMB shares (excluding admin)" {
    Get-SmbShare -ErrorAction Stop |
        Where-Object { $_.Name -notmatch '^\w\$$' -and $_.Name -notin @("ADMIN$","C$","IPC$") } |
        Select-Object Name, Path, Description, FolderEnumerationMode, EncryptData, ContinuouslyAvailable
} "Collected"

Try-Run "File" "Share permissions snapshot" {
    $shares = Get-SmbShare -ErrorAction Stop |
        Where-Object { $_.Name -notmatch '^\w\$$' -and $_.Name -notin @("ADMIN$","C$","IPC$") }
    $out = foreach ($s in $shares) {
        Get-SmbShareAccess -Name $s.Name -ErrorAction Stop |
            Select-Object @{n="ShareName";e={$s.Name}}, AccountName, AccessControlType, AccessRight
    }
    $out
} "Collected"

Try-Run "File" "Open SMB sessions (top 25)" {
    Get-SmbSession -ErrorAction Stop | Select-Object -First 25 ClientComputerName, ClientUserName, NumOpens, Dialect, SessionId
} "Collected"

Try-Run "File" "Open SMB files (top 25)" {
    Get-SmbOpenFile -ErrorAction Stop | Select-Object -First 25 ClientComputerName, ClientUserName, Path, FileId
} "Collected"

# -----------------------------
# Finalize output
# -----------------------------
Add-Result "General" "Script end" "INFO" "Writing outputs..."

# Write CSV (flatten details a bit)
$global:Results | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $CsvPath

# Write TXT log
$global:LogLines | Out-File -Encoding UTF8 -FilePath $TxtPath

# Also dump a "raw" details appendix into TXT for a few verbose checks
Add-Content -Path $TxtPath -Encoding UTF8 -Value "`r`n==== RAW APPENDIX (selected verbose outputs) ===="

# Provide pointers at end
Add-Content -Path $TxtPath -Encoding UTF8 -Value ("`r`nCSV: {0}`r`nTXT: {1}" -f $CsvPath, $TxtPath)

Write-Host "Done."
Write-Host "CSV: $CsvPath"
Write-Host "TXT: $TxtPath"
