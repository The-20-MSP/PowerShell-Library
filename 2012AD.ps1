<#
.SYNOPSIS
    Health check for a Windows Server 2012 server hosting AD, DNS, DHCP, GPO, and DFS/DFSR.

.DESCRIPTION
    Collects health information and writes:
      - CSV report
      - TXT summary
    Designed for Windows Server 2012 / PowerShell 3.0+.

.NOTES
    Run as Administrator on the target server.
    Best results when run directly on the DC / infrastructure server.

.PARAMETER OutputPath
    Folder where reports will be written.

.PARAMETER EventHours
    Number of hours to look back for error/critical events.

.EXAMPLE
    .\Invoke-InfraHealthCheck.ps1

.EXAMPLE
    .\Invoke-InfraHealthCheck.ps1 -OutputPath C:\HealthCheck -EventHours 24
#>

[CmdletBinding()]
param(
    [string]$OutputPath = "C:\HealthCheck",
    [int]$EventHours = 24
)

# -----------------------------
# Initialization
# -----------------------------
$ErrorActionPreference = 'SilentlyContinue'
$Now = Get-Date
$ReportStamp = $Now.ToString("yyyyMMdd_HHmmss")
$ServerName = $env:COMPUTERNAME
$ReportFolder = Join-Path $OutputPath "$ServerName`_$ReportStamp"
$CsvPath = Join-Path $ReportFolder "HealthReport.csv"
$TxtPath = Join-Path $ReportFolder "HealthSummary.txt"

if (!(Test-Path $ReportFolder)) {
    New-Item -ItemType Directory -Path $ReportFolder -Force | Out-Null
}

$Results = @()

function Add-Result {
    param(
        [string]$Category,
        [string]$Check,
        [string]$Status,
        [string]$Details,
        [string]$Severity = "Info"
    )

    $obj = New-Object PSObject -Property @{
        TimeStamp = (Get-Date)
        Server    = $ServerName
        Category  = $Category
        Check     = $Check
        Status    = $Status
        Severity  = $Severity
        Details   = $Details
    }

    $script:Results += $obj

    switch ($Status) {
        "PASS" { Write-Host "[PASS] $Category - $Check : $Details" -ForegroundColor Green }
        "WARN" { Write-Host "[WARN] $Category - $Check : $Details" -ForegroundColor Yellow }
        "FAIL" { Write-Host "[FAIL] $Category - $Check : $Details" -ForegroundColor Red }
        default { Write-Host "[INFO] $Category - $Check : $Details" -ForegroundColor Cyan }
    }
}

function Test-PendingReboot {
    $reboot = $false
    $paths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
    )

    foreach ($path in $paths) {
        if (Test-Path $path) { $reboot = $true }
    }

    $sessMgr = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"
    $pendFileRename = (Get-ItemProperty -Path $sessMgr -Name PendingFileRenameOperations).PendingFileRenameOperations
    if ($pendFileRename) { $reboot = $true }

    return $reboot
}

function Test-CommandExists {
    param([string]$Name)
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

# -----------------------------
# System / OS Checks
# -----------------------------
Write-Host "`n=== SYSTEM CHECKS ===`n" -ForegroundColor White

$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem

if ($os) {
    $lastBoot = [Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime)
    $uptime = (Get-Date) - $lastBoot
    Add-Result -Category "System" -Check "Operating System" -Status "INFO" -Details "$($os.Caption) ($($os.Version))"
    Add-Result -Category "System" -Check "Last Boot" -Status "INFO" -Details "$lastBoot"
    if ($uptime.TotalDays -gt 45) {
        Add-Result -Category "System" -Check "Uptime" -Status "WARN" -Severity "Medium" -Details ("{0:N1} days" -f $uptime.TotalDays)
    } else {
        Add-Result -Category "System" -Check "Uptime" -Status "PASS" -Details ("{0:N1} days" -f $uptime.TotalDays)
    }
} else {
    Add-Result -Category "System" -Check "Operating System" -Status "FAIL" -Severity "High" -Details "Unable to query OS information"
}

if ($cs) {
    Add-Result -Category "System" -Check "Domain Membership" -Status "INFO" -Details "PartOfDomain=$($cs.PartOfDomain), Domain=$($cs.Domain)"
}

# CPU / RAM snapshot
try {
    $memGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
    $freeMemGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
    $usedPct = [math]::Round((($memGB - $freeMemGB) / $memGB) * 100, 1)
    if ($usedPct -ge 90) {
        Add-Result -Category "System" -Check "Memory Usage" -Status "WARN" -Severity "Medium" -Details "$usedPct% used ($freeMemGB GB free of $memGB GB)"
    } else {
        Add-Result -Category "System" -Check "Memory Usage" -Status "PASS" -Details "$usedPct% used ($freeMemGB GB free of $memGB GB)"
    }
} catch {
    Add-Result -Category "System" -Check "Memory Usage" -Status "WARN" -Details "Unable to determine memory usage"
}

# Disk space
$disks = Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3"
foreach ($disk in $disks) {
    $sizeGB = [math]::Round($disk.Size / 1GB, 2)
    $freeGB = [math]::Round($disk.FreeSpace / 1GB, 2)
    $freePct = if ($disk.Size -gt 0) { [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1) } else { 0 }

    if ($freePct -lt 10) {
        Add-Result -Category "System" -Check "Disk Space $($disk.DeviceID)" -Status "FAIL" -Severity "High" -Details "$freeGB GB free of $sizeGB GB ($freePct%)"
    } elseif ($freePct -lt 15) {
        Add-Result -Category "System" -Check "Disk Space $($disk.DeviceID)" -Status "WARN" -Severity "Medium" -Details "$freeGB GB free of $sizeGB GB ($freePct%)"
    } else {
        Add-Result -Category "System" -Check "Disk Space $($disk.DeviceID)" -Status "PASS" -Details "$freeGB GB free of $sizeGB GB ($freePct%)"
    }
}

# Pending reboot
if (Test-PendingReboot) {
    Add-Result -Category "System" -Check "Pending Reboot" -Status "WARN" -Severity "Medium" -Details "Server appears to require reboot"
} else {
    Add-Result -Category "System" -Check "Pending Reboot" -Status "PASS" -Details "No pending reboot indicators found"
}

# Time service
try {
    $w32tm = w32tm /query /status 2>&1
    if ($LASTEXITCODE -eq 0) {
        Add-Result -Category "System" -Check "Time Service" -Status "PASS" -Details (($w32tm | Select-Object -First 3) -join " | ")
    } else {
        Add-Result -Category "System" -Check "Time Service" -Status "WARN" -Details "w32tm returned non-zero exit code"
    }
} catch {
    Add-Result -Category "System" -Check "Time Service" -Status "WARN" -Details "Unable to query time service"
}

# Required services
$serviceNames = @(
    "NTDS",        # AD DS
    "DNS",         # DNS Server
    "DHCPServer",  # DHCP Server
    "DFSR",        # DFS Replication
    "Netlogon",
    "KDC",
    "W32Time",
    "ADWS"
)

foreach ($svcName in $serviceNames) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -eq 'Running') {
            Add-Result -Category "System" -Check "Service $svcName" -Status "PASS" -Details "Running"
        } else {
            Add-Result -Category "System" -Check "Service $svcName" -Status "FAIL" -Severity "High" -Details "Status = $($svc.Status)"
        }
    } else {
        Add-Result -Category "System" -Check "Service $svcName" -Status "INFO" -Details "Service not present on this server"
    }
}

# -----------------------------
# Recent Event Logs
# -----------------------------
Write-Host "`n=== EVENT LOG CHECKS ===`n" -ForegroundColor White

$startTime = (Get-Date).AddHours(-$EventHours)
$logCandidates = @(
    "System",
    "Application",
    "Directory Service",
    "DNS Server",
    "DFS Replication",
    "Microsoft-Windows-GroupPolicy/Operational",
    "Microsoft-Windows-DHCP Server Events/Admin"
)

foreach ($logName in $logCandidates) {
    $logExists = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
    if ($logExists) {
        try {
            $events = Get-WinEvent -FilterHashtable @{LogName=$logName; Level=1,2; StartTime=$startTime} -ErrorAction SilentlyContinue
            $count = @($events).Count
            if ($count -gt 0) {
                Add-Result -Category "Events" -Check $logName -Status "WARN" -Severity "Medium" -Details "$count critical/error events in last $EventHours hours"
            } else {
                Add-Result -Category "Events" -Check $logName -Status "PASS" -Details "No critical/error events in last $EventHours hours"
            }
        } catch {
            Add-Result -Category "Events" -Check $logName -Status "WARN" -Details "Unable to query log"
        }
    } else {
        Add-Result -Category "Events" -Check $logName -Status "INFO" -Details "Log not present"
    }
}

# -----------------------------
# Active Directory Checks
# -----------------------------
Write-Host "`n=== ACTIVE DIRECTORY CHECKS ===`n" -ForegroundColor White

if (Test-CommandExists "Get-ADDomain") {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue

    try {
        $domain = Get-ADDomain
        $forest = Get-ADForest
        $dc = Get-ADDomainController -Identity $ServerName

        Add-Result -Category "AD" -Check "Domain" -Status "INFO" -Details $domain.DNSRoot
        Add-Result -Category "AD" -Check "Forest" -Status "INFO" -Details $forest.Name
        Add-Result -Category "AD" -Check "Domain Controller" -Status "PASS" -Details "$($dc.HostName) / Site=$($dc.Site)"
    } catch {
        Add-Result -Category "AD" -Check "Domain Query" -Status "FAIL" -Severity "High" -Details "Unable to query AD domain information"
    }

    # SYSVOL / NETLOGON shares
    try {
        $shares = net share
        if (($shares -match "SYSVOL") -and ($shares -match "NETLOGON")) {
            Add-Result -Category "AD" -Check "SYSVOL and NETLOGON Shares" -Status "PASS" -Details "Both shares are present"
        } else {
            Add-Result -Category "AD" -Check "SYSVOL and NETLOGON Shares" -Status "FAIL" -Severity "High" -Details "SYSVOL and/or NETLOGON share missing"
        }
    } catch {
        Add-Result -Category "AD" -Check "SYSVOL and NETLOGON Shares" -Status "WARN" -Details "Unable to verify shares"
    }

    # DCDIAG
    if (Test-CommandExists "dcdiag.exe") {
        try {
            $dcdiagOutput = & dcdiag /q 2>&1
            if ([string]::IsNullOrWhiteSpace(($dcdiagOutput | Out-String))) {
                Add-Result -Category "AD" -Check "DCDIAG" -Status "PASS" -Details "No errors reported by dcdiag /q"
            } else {
                $firstLines = ($dcdiagOutput | Select-Object -First 10) -join " | "
                Add-Result -Category "AD" -Check "DCDIAG" -Status "WARN" -Severity "High" -Details $firstLines
            }
        } catch {
            Add-Result -Category "AD" -Check "DCDIAG" -Status "WARN" -Details "Unable to run dcdiag"
        }
    } else {
        Add-Result -Category "AD" -Check "DCDIAG" -Status "INFO" -Details "dcdiag.exe not found"
    }

    # Replication
    if (Test-CommandExists "repadmin.exe") {
        try {
            $replSummary = & repadmin /replsummary 2>&1
            $replText = ($replSummary | Out-String)
            if ($replText -match "fails|failure|error") {
                Add-Result -Category "AD" -Check "Replication Summary" -Status "WARN" -Severity "High" -Details (($replSummary | Select-Object -First 12) -join " | ")
            } else {
                Add-Result -Category "AD" -Check "Replication Summary" -Status "PASS" -Details "No obvious replication failures reported"
            }
        } catch {
            Add-Result -Category "AD" -Check "Replication Summary" -Status "WARN" -Details "Unable to run repadmin"
        }
    } else {
        Add-Result -Category "AD" -Check "Replication Summary" -Status "INFO" -Details "repadmin.exe not found"
    }

    # AD replication failures via module
    if (Test-CommandExists "Get-ADReplicationFailure") {
        try {
            $replFailures = Get-ADReplicationFailure -Target $ServerName -Scope Server
            if ($replFailures -and $replFailures.Count -gt 0) {
                Add-Result -Category "AD" -Check "Replication Failures" -Status "FAIL" -Severity "High" -Details "$($replFailures.Count) replication failure object(s) found"
            } else {
                Add-Result -Category "AD" -Check "Replication Failures" -Status "PASS" -Details "No replication failure objects found"
            }
        } catch {
            Add-Result -Category "AD" -Check "Replication Failures" -Status "WARN" -Details "Unable to query replication failures"
        }
    }

    # FSMO roles
    try {
        $roles = @()
        if ($forest.SchemaMaster -match $ServerName) { $roles += "SchemaMaster" }
        if ($forest.DomainNamingMaster -match $ServerName) { $roles += "DomainNamingMaster" }
        if ($domain.PDCEmulator -match $ServerName) { $roles += "PDCEmulator" }
        if ($domain.RIDMaster -match $ServerName) { $roles += "RIDMaster" }
        if ($domain.InfrastructureMaster -match $ServerName) { $roles += "InfrastructureMaster" }

        if ($roles.Count -gt 0) {
            Add-Result -Category "AD" -Check "FSMO Roles" -Status "INFO" -Details ($roles -join ", ")
        } else {
            Add-Result -Category "AD" -Check "FSMO Roles" -Status "INFO" -Details "Server does not hold FSMO roles"
        }
    } catch {
        Add-Result -Category "AD" -Check "FSMO Roles" -Status "WARN" -Details "Unable to determine FSMO roles"
    }

} else {
    Add-Result -Category "AD" -Check "AD Module" -Status "FAIL" -Severity "High" -Details "ActiveDirectory module not available"
}

# -----------------------------
# DNS Checks
# -----------------------------
Write-Host "`n=== DNS CHECKS ===`n" -ForegroundColor White

if (Test-CommandExists "Get-DnsServerZone") {
    try {
        Import-Module DnsServer -ErrorAction SilentlyContinue

        $zones = Get-DnsServerZone
        if ($zones) {
            Add-Result -Category "DNS" -Check "Zone Count" -Status "INFO" -Details "$($zones.Count) zone(s) found"

            $adZones = $zones | Where-Object {$_.IsDsIntegrated -eq $true}
            Add-Result -Category "DNS" -Check "AD-Integrated Zones" -Status "INFO" -Details "$($adZones.Count) AD-integrated zone(s)"
        } else {
            Add-Result -Category "DNS" -Check "Zone Enumeration" -Status "WARN" -Details "No zones returned"
        }

        $forwarders = Get-DnsServerForwarder
        if ($forwarders) {
            Add-Result -Category "DNS" -Check "Forwarders" -Status "PASS" -Details (($forwarders.IPAddress.IPAddressToString) -join ", ")
        } else {
            Add-Result -Category "DNS" -Check "Forwarders" -Status "WARN" -Details "No DNS forwarders configured"
        }

        if ($domain) {
            try {
                $fqdn = "$ServerName.$($domain.DNSRoot)"
                $selfLookup = Resolve-DnsName -Name $fqdn -Server 127.0.0.1 -ErrorAction Stop
                Add-Result -Category "DNS" -Check "Self Name Resolution" -Status "PASS" -Details "$fqdn resolved successfully"
            } catch {
                Add-Result -Category "DNS" -Check "Self Name Resolution" -Status "FAIL" -Severity "High" -Details "Unable to resolve server FQDN against local DNS"
            }

            try {
                $srvRecord = "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)"
                $srvLookup = Resolve-DnsName -Name $srvRecord -Type SRV -Server 127.0.0.1 -ErrorAction Stop
                Add-Result -Category "DNS" -Check "AD SRV Records" -Status "PASS" -Details "$srvRecord resolved successfully"
            } catch {
                Add-Result -Category "DNS" -Check "AD SRV Records" -Status "FAIL" -Severity "High" -Details "Unable to resolve AD SRV record locally"
            }
        }

    } catch {
        Add-Result -Category "DNS" -Check "DNS Health" -Status "WARN" -Details "Unable to fully query DNS server role"
    }
} else {
    Add-Result -Category "DNS" -Check "DNS Module" -Status "INFO" -Details "DnsServer module/cmdlets not available"
}

# -----------------------------
# DHCP Checks
# -----------------------------
Write-Host "`n=== DHCP CHECKS ===`n" -ForegroundColor White

if (Test-CommandExists "Get-DhcpServerInDC") {
    try {
        Import-Module DhcpServer -ErrorAction SilentlyContinue

        $authServers = Get-DhcpServerInDC
        if ($authServers) {
            $thisAuthorized = $authServers | Where-Object { $_.DnsName -match $ServerName -or $_.IPAddress -eq (Get-WmiObject Win32_NetworkAdapterConfiguration | Where-Object {$_.IPEnabled}).IPAddress[0] }
            if ($thisAuthorized) {
                Add-Result -Category "DHCP" -Check "DHCP Authorization" -Status "PASS" -Details "Server appears authorized in AD"
            } else {
                Add-Result -Category "DHCP" -Check "DHCP Authorization" -Status "WARN" -Severity "High" -Details "This server not clearly found in authorized DHCP server list"
            }
        }

        $scopes = Get-DhcpServerv4Scope
        if ($scopes) {
            Add-Result -Category "DHCP" -Check "Scope Count" -Status "INFO" -Details "$($scopes.Count) IPv4 scope(s) found"

            foreach ($scope in $scopes) {
                $stats = Get-DhcpServerv4ScopeStatistics -ScopeId $scope.ScopeId
                if ($stats) {
                    $pct = 0
                    if ($stats.Free -ne $null -and ($stats.InUse + $stats.Free) -gt 0) {
                        $pct = [math]::Round(($stats.InUse / ($stats.InUse + $stats.Free)) * 100, 1)
                    }

                    if ($pct -ge 90) {
                        Add-Result -Category "DHCP" -Check "Scope $($scope.ScopeId)" -Status "FAIL" -Severity "High" -Details "$pct% used ($($stats.InUse) in use / $($stats.Free) free)"
                    } elseif ($pct -ge 80) {
                        Add-Result -Category "DHCP" -Check "Scope $($scope.ScopeId)" -Status "WARN" -Severity "Medium" -Details "$pct% used ($($stats.InUse) in use / $($stats.Free) free)"
                    } else {
                        Add-Result -Category "DHCP" -Check "Scope $($scope.ScopeId)" -Status "PASS" -Details "$pct% used ($($stats.InUse) in use / $($stats.Free) free)"
                    }
                }
            }
        } else {
            Add-Result -Category "DHCP" -Check "Scope Enumeration" -Status "INFO" -Details "No IPv4 scopes found"
        }

        if (Test-CommandExists "Get-DhcpServerv4Failover") {
            $failover = Get-DhcpServerv4Failover
            if ($failover) {
                Add-Result -Category "DHCP" -Check "Failover Relationships" -Status "INFO" -Details "$($failover.Count) failover relationship(s) found"
            } else {
                Add-Result -Category "DHCP" -Check "Failover Relationships" -Status "INFO" -Details "No DHCP failover relationships found"
            }
        }

    } catch {
        Add-Result -Category "DHCP" -Check "DHCP Health" -Status "WARN" -Details "Unable to fully query DHCP server role"
    }
} else {
    Add-Result -Category "DHCP" -Check "DHCP Module" -Status "INFO" -Details "DhcpServer module/cmdlets not available"
}

# -----------------------------
# GPO Checks
# -----------------------------
Write-Host "`n=== GPO CHECKS ===`n" -ForegroundColor White

if (Test-CommandExists "Get-GPO") {
    try {
        Import-Module GroupPolicy -ErrorAction SilentlyContinue

        $gpos = Get-GPO -All
        if ($gpos) {
            Add-Result -Category "GPO" -Check "GPO Count" -Status "INFO" -Details "$($gpos.Count) GPO(s) found"

            $defaultDomainPolicy = $gpos | Where-Object { $_.DisplayName -eq "Default Domain Policy" }
            $defaultDCPolicy = $gpos | Where-Object { $_.DisplayName -eq "Default Domain Controllers Policy" }

            if ($defaultDomainPolicy) {
                Add-Result -Category "GPO" -Check "Default Domain Policy" -Status "PASS" -Details "Present"
            } else {
                Add-Result -Category "GPO" -Check "Default Domain Policy" -Status "FAIL" -Severity "High" -Details "Missing"
            }

            if ($defaultDCPolicy) {
                Add-Result -Category "GPO" -Check "Default Domain Controllers Policy" -Status "PASS" -Details "Present"
            } else {
                Add-Result -Category "GPO" -Check "Default Domain Controllers Policy" -Status "FAIL" -Severity "High" -Details "Missing"
            }

            $disabledGpos = $gpos | Where-Object { $_.GpoStatus -ne "AllSettingsEnabled" }
            if ($disabledGpos.Count -gt 0) {
                Add-Result -Category "GPO" -Check "Partially/Disabled GPOs" -Status "WARN" -Details "$($disabledGpos.Count) GPO(s) have settings disabled or partial status"
            } else {
                Add-Result -Category "GPO" -Check "Partially/Disabled GPOs" -Status "PASS" -Details "No partially/disabled GPOs found"
            }
        } else {
            Add-Result -Category "GPO" -Check "GPO Enumeration" -Status "WARN" -Details "No GPOs returned"
        }

        if ($domain) {
            $centralStore = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\PolicyDefinitions"
            if (Test-Path $centralStore) {
                Add-Result -Category "GPO" -Check "ADMX Central Store" -Status "PASS" -Details "Central store found at $centralStore"
            } else {
                Add-Result -Category "GPO" -Check "ADMX Central Store" -Status "WARN" -Details "Central store not found"
            }
        }

        # GPO folder count in SYSVOL
        if ($domain) {
            $policyPath = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies"
            if (Test-Path $policyPath) {
                $guidFolders = Get-ChildItem $policyPath -Directory | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]+\}$' }
                Add-Result -Category "GPO" -Check "SYSVOL Policy Folders" -Status "INFO" -Details "$($guidFolders.Count) GUID policy folder(s) in SYSVOL"
            } else {
                Add-Result -Category "GPO" -Check "SYSVOL Policy Folders" -Status "WARN" -Details "Unable to access SYSVOL policy folder path"
            }
        }

    } catch {
        Add-Result -Category "GPO" -Check "GPO Health" -Status "WARN" -Details "Unable to fully query Group Policy"
    }
} else {
    Add-Result -Category "GPO" -Check "GroupPolicy Module" -Status "INFO" -Details "GroupPolicy module/cmdlets not available"
}

# -----------------------------
# DFS / DFSR Checks
# -----------------------------
Write-Host "`n=== DFS / DFSR CHECKS ===`n" -ForegroundColor White

# DFSR Service
$dfsrSvc = Get-Service DFSR -ErrorAction SilentlyContinue
if ($dfsrSvc) {
    if ($dfsrSvc.Status -eq "Running") {
        Add-Result -Category "DFS" -Check "DFSR Service" -Status "PASS" -Details "Running"
    } else {
        Add-Result -Category "DFS" -Check "DFSR Service" -Status "FAIL" -Severity "High" -Details "Status = $($dfsrSvc.Status)"
    }
} else {
    Add-Result -Category "DFS" -Check "DFSR Service" -Status "INFO" -Details "DFSR service not installed"
}

# DFSR migration state (SYSVOL)
if (Test-CommandExists "dfsrmig.exe") {
    try {
        $mig = dfsrmig /getglobalstate 2>&1
        Add-Result -Category "DFS" -Check "DFSR Migration State" -Status "INFO" -Details (($mig | Select-Object -First 5) -join " | ")
    } catch {
        Add-Result -Category "DFS" -Check "DFSR Migration State" -Status "WARN" -Details "Unable to query dfsrmig state"
    }
}

# DFS replicated folders via WMI
try {
    $dfsrFolders = Get-WmiObject -Namespace "root\microsoftdfs" -Class "DfsrReplicatedFolderInfo"
    if ($dfsrFolders) {
        foreach ($folder in $dfsrFolders) {
            $stateText = switch ($folder.State) {
                0 { "Uninitialized" }
                1 { "Initialized" }
                2 { "Initial Sync" }
                3 { "Auto Recovery" }
                4 { "Normal" }
                5 { "In Error" }
                default { "Unknown ($($folder.State))" }
            }

            if ($folder.State -eq 4) {
                Add-Result -Category "DFS" -Check "Replicated Folder $($folder.ReplicatedFolderName)" -Status "PASS" -Details "State=$stateText"
            } elseif ($folder.State -eq 5) {
                Add-Result -Category "DFS" -Check "Replicated Folder $($folder.ReplicatedFolderName)" -Status "FAIL" -Severity "High" -Details "State=$stateText"
            } else {
                Add-Result -Category "DFS" -Check "Replicated Folder $($folder.ReplicatedFolderName)" -Status "WARN" -Details "State=$stateText"
            }
        }
    } else {
        Add-Result -Category "DFS" -Check "Replicated Folders" -Status "INFO" -Details "No DFSR replicated folders returned"
    }
} catch {
    Add-Result -Category "DFS" -Check "Replicated Folders" -Status "WARN" -Details "Unable to query DFSR WMI data"
}

# DFS Namespace
if (Test-CommandExists "Get-DfsnRoot") {
    try {
        $roots = Get-DfsnRoot
        if ($roots) {
            Add-Result -Category "DFS" -Check "DFS Namespace Roots" -Status "INFO" -Details "$($roots.Count) namespace root(s) found"
        } else {
            Add-Result -Category "DFS" -Check "DFS Namespace Roots" -Status "INFO" -Details "No DFS namespace roots found"
        }
    } catch {
        Add-Result -Category "DFS" -Check "DFS Namespace Roots" -Status "WARN" -Details "Unable to query DFS namespace roots"
    }
} else {
    Add-Result -Category "DFS" -Check "DFS Namespace Module" -Status "INFO" -Details "DFSN cmdlets not available"
}

# -----------------------------
# Optional Network Checks
# -----------------------------
Write-Host "`n=== NETWORK CHECKS ===`n" -ForegroundColor White

try {
    $adapters = Get-WmiObject Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled -eq $true }
    foreach ($nic in $adapters) {
        $ips = ($nic.IPAddress | Where-Object { $_ -match '\.' }) -join ", "
        $dnsServers = ($nic.DNSServerSearchOrder) -join ", "
