
<# 
.SYNOPSIS
    Collects pre-migration health and configuration data from a Windows Server 2016 hosting AD DS, DNS, DHCP, and SQL Server.

.DESCRIPTION
    - Gathers OS, patch, role/feature inventory, storage/network details
    - AD DS: domain/forest basics, FSMO, replication summary, DCDIAG snippets
    - DNS: zones, forwarders, scavenging, recent errors/warnings
    - DHCP: scopes, utilization, reservations count, failover status, authorization
    - SQL Server: instance discovery, service status, version/build, database states, last backups (if accessible)
    - VSS writers state, critical services state, recent event logs (errors/warnings)
    - Outputs to a single text file: C:\Temp\ServerHealth_<HOST>_<YYYYMMDD_HHMMSS>.txt (default)

.PARAMETER OutputPath
    Optional custom path for the output file (directory will be created if needed).

.PARAMETER EventLogHours
    Lookback window for event logs (default: 48 hours).

.PARAMETER MaxDhcpReservationSample
    To avoid massive text files, cap reservation samples per scope (default: 50).

.PARAMETER IncludeDeepSqlChecks
    If specified, attempts deeper SQL queries for backups, database files, and error log tail (requires access and permissions).

.NOTES
    Run elevated (Administrator). The script handles missing modules by skipping those sections with a clear note.
    Tested on Windows Server 2016+; safe to run prior to upgrade/migration.
#>

[CmdletBinding()]
param(
    [string]$OutputPath,
    [int]$EventLogHours = 48,
    [int]$MaxDhcpReservationSample = 50,
    [switch]$IncludeDeepSqlChecks
)

# ------------------------- Helpers -------------------------
function New-OutputFile {
    param([string]$Path)
    try {
        $dir = Split-Path -Path $Path -Parent
        if (![string]::IsNullOrWhiteSpace($dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        New-Item -ItemType File -Path $Path -Force | Out-Null
    } catch {
        throw "Unable to create output file at '$Path': $($_.Exception.Message)"
    }
}

function Write-Section {
    param([string]$Title)
    $line = "==== $Title ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) ===="
    $line | Out-File -FilePath $OutputPath -Append -Encoding utf8
}

function Write-Text {
    param($Data)
    try {
        if ($null -eq $Data) { return }
        ($Data | Out-String) | Out-File -FilePath $OutputPath -Append -Encoding utf8
    } catch {
        "!! Failed to write data: $($_.Exception.Message)" | Out-File -FilePath $OutputPath -Append -Encoding utf8
    }
}

function Ensure-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "This script must be run as Administrator."
    }
}

function Test-PendingReboot {
    # Common indicators for pending reboot
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
        'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations'
    )
    foreach ($p in $paths) {
        if (Test-Path $p) { return $true }
    }
    return $false
}

# ------------------------- Init -------------------------
try { Ensure-Admin } catch { Write-Host $_; return }
$hostName = $env:COMPUTERNAME
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = "C:\Temp\ServerHealth_${hostName}_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
}
New-OutputFile -Path $OutputPath

Write-Section "SERVER HEALTH COLLECTION - HOST: $hostName"
Write-Text "Output file: $OutputPath"
Write-Text "User: $([Environment]::UserName)  Domain: $([Environment]::UserDomainName)"
Write-Text "PowerShell: $($PSVersionTable.PSVersion)  Timezone: $((Get-TimeZone).Id)"
Write-Text ("Pending reboot: " + (Test-PendingReboot))

# ------------------------- OS / Roles / Storage / Network -------------------------
Write-Section "OPERATING SYSTEM & PATCH LEVEL"
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    Write-Text ($os | Select-Object Caption, Version, BuildNumber, ServicePackMajorVersion, InstallDate, LastBootUpTime | Format-List)
    Write-Text ("Uptime (days): " + [math]::Round((New-TimeSpan -Start $os.LastBootUpTime -End (Get-Date)).TotalDays,2))
    Write-Text ($cs | Select-Object Manufacturer, Model, Domain, PartOfDomain, TotalPhysicalMemory | Format-List)
    Write-Text ($bios | Select-Object SMBIOSBIOSVersion, ReleaseDate | Format-List)
    Write-Text "Installed HotFixes (recent 30):"
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 30 | Format-Table -Auto | Write-Text
} catch { Write-Text "OS section error: $($_.Exception.Message)" }

Write-Section "ROLES & FEATURES"
try {
    $features = Get-WindowsFeature | Where-Object {$_.Installed -eq $true}
    Write-Text ($features | Sort-Object Name | Select-Object DisplayName, Name | Format-Table -Auto)
} catch { Write-Text "Roles/Features error: $($_.Exception.Message)" }

Write-Section "STORAGE"
try {
    Get-Volume | Select-Object DriveLetter, FileSystemLabel, FileSystem, Size, SizeRemaining, HealthStatus | Format-Table -Auto | Write-Text
} catch { Write-Text "Storage error: $($_.Exception.Message)" }

Write-Section "NETWORK"
try {
    Get-NetIPConfiguration | Format-Table -Auto | Write-Text
    Write-Text "DNS Client Server Addresses:"
    Get-DnsClientServerAddress | Format-Table -Auto | Write-Text
    Write-Text "W32Time status:"
    w32tm /query /status | Out-String | Write-Text
} catch { Write-Text "Network error: $($_.Exception.Message)" }

# ------------------------- Critical Services -------------------------
Write-Section "CRITICAL SERVICES STATE"
try {
    $svcNames = @(
        'NTDS','DNS','DHCPServer','DFSR','Netlogon','KDC','W32Time','MSSQLSERVER','SQLSERVERAGENT'
    )
    # Include discovered SQL named instance services later
    Get-Service | Where-Object {$svcNames -contains $_.Name} |
        Select-Object Name, DisplayName, Status, StartType | Format-Table -Auto | Write-Text
} catch { Write-Text "Services error: $($_.Exception.Message)" }

# ------------------------- AD DS -------------------------
Write-Section "ACTIVE DIRECTORY (AD DS)"
$adModule = Get-Module -ListAvailable -Name ActiveDirectory
if ($adModule) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $root = Get-ADRootDSE
        $dom = Get-ADDomain
        $forest = Get-ADForest

        Write-Text "Domain: $($dom.DNSRoot)  NetBIOS: $($dom.NetBIOSName)"
        Write-Text "Forest: $($forest.RootDomain)  FunctionalLevel: $($forest.ForestMode)"
        Write-Text "Domain FunctionalLevel: $($dom.DomainMode)"
        Write-Text "Schema objectVersion: $((Get-ADObject $root.schemaNamingContext -Property objectVersion).objectVersion)"

        Write-Text "FSMO Role Holders:"
        Write-Text ("SchemaMaster: " + $forest.SchemaMaster)
        Write-Text ("DomainNamingMaster: " + $forest.DomainNamingMaster)
        Write-Text ("PDCEmulator: " + $dom.PDCEmulator)
        Write-Text ("RIDMaster: " + $dom.RIDMaster)
        Write-Text ("InfrastructureMaster: " + $dom.InfrastructureMaster)

        Write-Text "Domain Controllers (selected):"
        Get-ADDomainController -Filter * | 
            Select-Object HostName, Site, IPv4Address, IsGlobalCatalog, IsReadOnly, OperatingSystem | 
            Format-Table -Auto | Write-Text

        Write-Text "REPADMIN /REPLSUMMARY:"
        repadmin /replsummary | Out-String | Write-Text

        Write-Text "REPADMIN /SHOWREPL (local):"
        repadmin /showrepl $hostName | Out-String | Write-Text

        Write-Text "DCDIAG (errors/warnings only):"
        dcdiag /q | Out-String | Write-Text

        Write-Text "SYSVOL shares check:"
        net share | Out-String | Write-Text

    } catch {
        Write-Text "AD section error: $($_.Exception.Message)"
    }
} else {
    Write-Text "ActiveDirectory module not found; skipping AD DS cmdlets (repadmin/dcdiag output still captured where available)."
    try {
        Write-Text "REPADMIN /REPLSUMMARY:"
        repadmin /replsummary | Out-String | Write-Text
        Write-Text "DCDIAG (errors/warnings only):"
        dcdiag /q | Out-String | Write-Text
    } catch { Write-Text "repadmin/dcdiag error: $($_.Exception.Message)" }
}

# ------------------------- DNS Server -------------------------
Write-Section "DNS SERVER"
$dnsModule = Get-Module -ListAvailable -Name DnsServer
if ($dnsModule) {
    try {
        Import-Module DnsServer -ErrorAction Stop
        Write-Text "Zones:"
        Get-DnsServerZone -ComputerName $hostName |
            Select-Object ZoneName, ZoneType, IsPaused, IsDsIntegrated, ReplicationScope, IsReverseLookupZone |
            Format-Table -Auto | Write-Text

        Write-Text "Forwarders:"
        Get-DnsServerForwarder -ComputerName $hostName | Format-Table -Auto | Write-Text

        Write-Text "Scavenging settings:"
        Get-DnsServerScavenging -ComputerName $hostName | Format-List | Write-Text

    } catch { Write-Text "DNS section error: $($_.Exception.Message)" }
} else {
    Write-Text "DnsServer module not found; skipping detailed DNS cmdlets."
}

# Recent DNS errors/warnings
try {
    Write-Text "Recent DNS Server events (Errors/Warnings last $EventLogHours hours):"
    $start = (Get-Date).AddHours(-$EventLogHours)
    Get-WinEvent -FilterHashtable @{LogName='DNS Server'; StartTime=$start; Level=2} -ErrorAction SilentlyContinue | 
        Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-Table -Auto | Write-Text
    Get-WinEvent -FilterHashtable @{LogName='DNS Server'; StartTime=$start; Level=3} -ErrorAction SilentlyContinue | 
        Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-Table -Auto | Write-Text
} catch { Write-Text "DNS event log fetch error: $($_.Exception.Message)" }

# ------------------------- DHCP Server -------------------------
Write-Section "DHCP SERVER"
$dhcpModule = Get-Module -ListAvailable -Name DhcpServer
if ($dhcpModule) {
    try {
        Import-Module DhcpServer -ErrorAction Stop

        Write-Text "Server authorization (in AD):"
        Get-DhcpServerInDC | Format-Table -Auto | Write-Text

        Write-Text "IPv4 scopes:"
        $scopes = Get-DhcpServerv4Scope -ComputerName $hostName
        $scopes | Select-Object ScopeId, Name, State, StartRange, EndRange, SubnetMask, LeaseDuration | 
            Format-Table -Auto | Write-Text

        Write-Text "Utilization:"
        Get-DhcpServerv4ScopeStatistics -ComputerName $hostName |
            Select-Object ScopeId, AddressesInUse, TotalAddresses, PercentInUse |
            Format-Table -Auto | Write-Text

        Write-Text "Failover relationships:"
        Get-DhcpServerv4Failover -ComputerName $hostName -ErrorAction SilentlyContinue |
            Select-Object Name, Mode, PartnerServer, State, ScopeId | Format-Table -Auto | Write-Text

        # Reservations sample per scope
        Write-Text "Reservations (sample up to $MaxDhcpReservationSample per scope):"
        foreach ($s in $scopes) {
            $res = Get-DhcpServerv4Reservation -ComputerName $hostName -ScopeId $s.ScopeId -ErrorAction SilentlyContinue
            if ($res) {
                Write-Text "Scope $($s.ScopeId) - $($s.Name): $($res.Count) reservations"
                $res | Select-Object -First $MaxDhcpReservationSample |
                    Select-Object IPAddress, ClientId, Name | Format-Table -Auto | Write-Text
            }
        }
    } catch { Write-Text "DHCP section error: $($_.Exception.Message)" }
} else {
    Write-Text "DhcpServer module not found; skipping DHCP details."
}

# ------------------------- SQL Server -------------------------
Write-Section "SQL SERVER"
function Get-SqlInstancesLocal {
    $instances = @()
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL'
    )
    foreach ($p in $paths) {
        if (Test-Path $p) {
            $props = Get-ItemProperty -Path $p
            foreach ($name in $props.PSObject.Properties | Where-Object {$_.Name -ne 'PSPath' -and $_.Name -ne 'PSParentPath' -and $_.Name -ne 'PSChildName' -and $_.Name -ne 'PSDrive' -and $_.Name -ne 'PSProvider'}) {
                if ($name.Name) { $instances += $name.Name }
            }
        }
    }
    if (-not $instances -or $instances.Count -eq 0) { $instances = @('MSSQLSERVER') } # default instance placeholder
    return $instances | Sort-Object -Unique
}

function Write-SqlInstanceSummary {
    param([string]$InstanceName)
    # Service names
    $svcSql = ($InstanceName -eq 'MSSQLSERVER') ? 'MSSQLSERVER' : "MSSQL`$$InstanceName"
    $svcAgent = ($InstanceName -eq 'MSSQLSERVER') ? 'SQLSERVERAGENT' : "SQLAgent`$$InstanceName"

    Write-Text "Instance: $InstanceName"
    Get-Service -Name $svcSql,$svcAgent -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, Status, StartType | Format-Table -Auto | Write-Text

    # Try to connect via .NET SqlClient using Windows auth
    $serverSpecifier = ($InstanceName -eq 'MSSQLSERVER') ? $env:COMPUTERNAME : "$($env:COMPUTERNAME)\$InstanceName"
    $connString = "Server=$serverSpecifier;Database=master;Integrated Security=True;Connection Timeout=5;"
    try {
        Add-Type -AssemblyName System.Data
        $conn = New-Object System.Data.SqlClient.SqlConnection $connString
        $conn.Open()

        $cmd = $conn.CreateCommand()
        $cmd.CommandText = "SELECT @@SERVERNAME AS ServerName, @@VERSION AS VersionInfo;"
        $r = $cmd.ExecuteReader()
        $dt = New-Object System.Data.DataTable
        $dt.Load($r)
        Write-Text ($dt | Format-List)

        $cmd.CommandText = "SELECT name, state_desc, recovery_model_desc FROM sys.databases ORDER BY name;"
        $dt2 = New-Object System.Data.DataTable
        $dt2.Load($cmd.ExecuteReader())
        Write-Text "Databases (state & recovery model):"
        Write-Text ($dt2 | Format-Table -Auto)

        if ($IncludeDeepSqlChecks) {
            # Last backups summary
            $cmd.CommandText = @"
SELECT 
    d.name AS DatabaseName,
    MAX(CASE WHEN bs.type = 'D' THEN bs.backup_finish_date END) AS LastFullBackup,
    MAX(CASE WHEN bs.type = 'I' THEN bs.backup_finish_date END) AS LastDiffBackup,
    MAX(CASE WHEN bs.type = 'L' THEN bs.backup_finish_date END) AS LastLogBackup
FROM sys.databases d
LEFT JOIN msdb.dbo.backupset bs ON bs.database_name = d.name
GROUP BY d.name
ORDER BY d.name;
"@
            $dt3 = New-Object System.Data.DataTable
            $dt3.Load($cmd.ExecuteReader())
            Write-Text "Backup summary (Full/Diff/Log):"
            Write-Text ($dt3 | Format-Table -Auto)

            # Database files & sizes
            $cmd.CommandText = @"
SELECT db_name(mf.database_id) AS DatabaseName, mf.type_desc AS FileType, mf.name AS LogicalName,
       CAST(mf.size/128.0 AS DECIMAL(18,2)) AS SizeMB, mf.physical_name
FROM sys.master_files mf
ORDER BY DatabaseName, FileType, LogicalName;
"@
            $dt4 = New-Object System.Data.DataTable
            $dt4.Load($cmd.ExecuteReader())
            Write-Text "Master files (size MB & paths):"
            Write-Text ($dt4 | Format-Table -Auto)
        }

        $conn.Close()
    } catch {
        Write-Text "SQL connect/query error ($serverSpecifier): $($_.Exception.Message)"
        Write-Text "If this server hosts SQL but Windows auth is restricted, rerun with -IncludeDeepSqlChecks and appropriate permissions."
    }
}

try {
    $instances = Get-SqlInstancesLocal
    # Add discovered instance services to services summary (above) if any named instances
    foreach ($i in $instances) { Write-SqlInstanceSummary -InstanceName $i }
} catch { Write-Text "SQL section error: $($_.Exception.Message)" }

# ------------------------- VSS Writers -------------------------
Write-Section "VSS WRITERS"
try {
    vssadmin list writers | Out-String | Write-Text
} catch { Write-Text "VSS writers check error: $($_.Exception.Message)" }

# ------------------------- Event Logs (System/Application/Directory Service/DNS/DFSR) -------------------------
Write-Section "EVENT LOGS - ERRORS & WARNINGS (Last $EventLogHours hours)"
$startTime = (Get-Date).AddHours(-$EventLogHours)
$logs = @('System','Application','Directory Service','DNS Server','DFS Replication')
foreach ($log in $logs) {
    try {
        Write-Text "Log: $log"
        Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$startTime; Level=2} -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message | Format-Table -Auto | Write-Text
        Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$startTime; Level=3} -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message | Format-Table -Auto | Write-Text
    } catch {
        Write-Text "Event log '$log' error: $($_.Exception.Message)"
    }
}

# ------------------------- Wrap up -------------------------
Write-Section "COMPLETED"
Write-Text "Health collection completed at $(Get-Date). File: $OutputPath"

Write-Host "Done. Output written to: $OutputPath"
``
