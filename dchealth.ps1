
<# 
.SYNOPSIS
  Health check for 2012/2012 R2 DC with FSMO, DNS, File Services, DHCP. Outputs a single CSV.

.NOTES
  Run as Administrator on the target server. 
  Installs nothing; degrades gracefully if modules are missing.
#>

[CmdletBinding()]
param(
    [string]$OutputFolder = "C:\Temp",
    [string[]]$TestDnsNames = @(),            # e.g. "contoso.com","dc1.contoso.com"
    [string[]]$TestShares   = @(),            # e.g. "Data","Profiles" (share names)
    [int]$DiskFreeWarnPct   = 15,             # warning threshold
    [int]$DiskFreeCritPct   = 5               # critical threshold
)

# -------------------- helpers --------------------
function New-Result {
    param(
        [string]$Component,
        [string]$Check,
        [ValidateSet('OK','WARN','FAIL','INFO')][string]$Status,
        [ValidateSet('Low','Medium','High','Info')][string]$Severity,
        [string]$Details
    )
    [pscustomobject]@{
        Timestamp = (Get-Date).ToString("s")
        Server    = $env:COMPUTERNAME
        Component = $Component
        Check     = $Check
        Status    = $Status
        Severity  = $Severity
        Details   = $Details
    }
}

function Test-ServiceOk {
    param([string]$Name)
    try {
        $svc = Get-Service -Name $Name -ErrorAction Stop
        if ($svc.Status -eq 'Running') { return ,(New-Result $Name "Service $Name" 'OK' 'Low' "Running") }
        else { return ,(New-Result $Name "Service $Name" 'FAIL' 'High' "Status: $($svc.Status)") }
    } catch {
        return ,(New-Result $Name "Service $Name" 'WARN' 'Medium' "Service not found: $Name - $_")
    }
}

function Get-Cli {
    param([string]$Cmd)
    $exists = (Get-Command $Cmd -ErrorAction SilentlyContinue) -ne $null
    return $exists
}

function Try-ImportModule {
    param([string]$Name)
    try {
        Import-Module $Name -ErrorAction Stop
        return ,(New-Result $Name "Module $Name" 'OK' 'Low' "Loaded")
    } catch {
        return ,(New-Result $Name "Module $Name" 'WARN' 'Medium' "Not available: $Name - $_")
    }
}

# CSV setup
if (-not (Test-Path $OutputFolder)) { New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null }
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outFile = Join-Path $OutputFolder ("ServerHealth_{0}_{1}.csv" -f $env:COMPUTERNAME,$stamp)
$results = New-Object System.Collections.Generic.List[object]

# -------------------- General --------------------
try {
    $os = Get-WmiObject Win32_OperatingSystem
    $uptime = (Get-Date) - ([Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime))
    $results.Add((New-Result "System" "OS Version" 'INFO' 'Info' "$($os.Caption) Build $($os.BuildNumber)"))
    $results.Add((New-Result "System" "Uptime" 'INFO' 'Info' ("{0} days {1} hours" -f [int]$uptime.TotalDays, $uptime.Hours)))
} catch {
    $results.Add((New-Result "System" "OS/Uptime" 'WARN' 'Medium' "Unable to query OS/uptime: $_"))
}

# Pending reboot
try {
    $pending = $false
    $paths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations"
    )
    foreach ($p in $paths) {
        if (Test-Path $p) { $pending = $true; break }
    }
    $results.Add((New-Result "System" "Pending Reboot" ($pending ? 'WARN' : 'OK') ($pending ? 'Medium' : 'Low') ($pending ? 'Reboot required' : 'No')))
} catch {
    $results.Add((New-Result "System" "Pending Reboot" 'WARN' 'Low' "Check failed: $_"))
}

# Time sync (w32time)
$results.AddRange((Test-ServiceOk -Name 'W32Time'))
try {
    if (Get-Cli w32tm) {
        $skew = w32tm /monitor /nowarn /computers:$env:COMPUTERNAME 2>$null
        $line = ($skew | Select-String -Pattern "offset").Line
        $results.Add((New-Result "Time" "w32tm offset" 'INFO' 'Info' ($line -join "; ")))
    } else {
        $results.Add((New-Result "Time" "w32tm" 'WARN' 'Low' "w32tm not available"))
    }
} catch {
    $results.Add((New-Result "Time" "w32tm" 'WARN' 'Low' "Failed: $_"))
}

# -------------------- AD DS & FSMO --------------------
$results.AddRange((Test-ServiceOk -Name 'NTDS'))
$results.AddRange((Try-ImportModule -Name 'ActiveDirectory'))

# Domain info & FSMO
try {
    if (Get-Module -List ActiveDirectory) {
        $dom = Get-ADDomain
        $forest = Get-ADForest
        $fsmo = @(
            @{Role="SchemaMaster"; Holder=$forest.SchemaMaster}
            @{Role="DomainNamingMaster"; Holder=$forest.DomainNamingMaster}
            @{Role="PdcEmulator"; Holder=$dom.PDCEmulator}
            @{Role="RIDMaster"; Holder=$dom.RIDMaster}
            @{Role="InfrastructureMaster"; Holder=$dom.InfrastructureMaster}
        )
        foreach ($r in $fsmo) {
            $isLocal = ($r.Holder -match ("^$env:COMPUTERNAME\.?" -replace '\.','\.'))
            $results.Add((New-Result "AD DS" "FSMO $($r.Role)" ($isLocal?'OK':'INFO') ($isLocal?'Low':'Info') "Holder: $($r.Holder); Local: $isLocal"))
        }
        # SYSVOL/NETLOGON
        $sysvol = Test-Path "\\$($env:COMPUTERNAME)\SYSVOL"
        $netlogon = Test-Path "\\$($env:COMPUTERNAME)\NETLOGON"
        $results.Add((New-Result "AD DS" "SYSVOL share" ($sysvol?'OK':'FAIL') ($sysvol?'Low':'High') "Accessible: $sysvol"))
        $results.Add((New-Result "AD DS" "NETLOGON share" ($netlogon?'OK':'FAIL') ($netlogon?'Low':'High') "Accessible: $netlogon"))
    } else {
        $results.Add((New-Result "AD DS" "AD cmdlets" 'FAIL' 'High' "ActiveDirectory module unavailable"))
    }
} catch {
    $results.Add((New-Result "AD DS" "Domain/FSMO" 'FAIL' 'High' "Error: $_"))
}

# dcdiag core
try {
    if (Get-Cli dcdiag) {
        $dcdiagOut = dcdiag /c /v 2>&1
        $failCnt = ($dcdiagOut | Select-String -Pattern "failed|error" -SimpleMatch | Measure-Object).Count
        $dnsBlock = dcdiag /test:DNS /e /v 2>&1
        $dnsFails = ($dnsBlock | Select-String -Pattern "fail|error" -SimpleMatch | Measure-Object).Count
        $results.Add((New-Result "AD DS" "dcdiag /c" ($failCnt -gt 0 ? 'WARN':'OK') ($failCnt -gt 0 ? 'Medium':'Low') "Findings with 'failed|error': $failCnt"))
        $results.Add((New-Result "DNS"   "dcdiag /test:DNS" ($dnsFails -gt 0 ? 'WARN':'OK') ($dnsFails -gt 0 ? 'Medium':'Low') "DNS findings: $dnsFails"))
    } else {
        $results.Add((New-Result "AD DS" "dcdiag" 'WARN' 'Medium' "dcdiag not found"))
    }
} catch {
    $results.Add((New-Result "AD DS" "dcdiag" 'FAIL' 'High' "Error running dcdiag: $_"))
}

# repadmin
try {
    if (Get-Cli repadmin) {
        $rep = repadmin /replsummary 2>&1
        $errs = ($rep | Select-String -Pattern "fails:" -SimpleMatch | ForEach-Object { $_.Line }) -join " | "
        $hasErr = ($rep | Select-String -Pattern "fails:\s*[1-9]") -ne $null
        $results.Add((New-Result "AD DS" "repadmin /replsummary" ($hasErr?'WARN':'OK') ($hasErr?'Medium':'Low') ($errs.Length -gt 0 ? $errs : "No failures")))
    } else {
        $results.Add((New-Result "AD DS" "repadmin" 'WARN' 'Medium' "repadmin not found"))
    }
} catch {
    $results.Add((New-Result "AD DS" "repadmin" 'FAIL' 'High' "Error: $_"))
}

# -------------------- DNS --------------------
$results.AddRange((Test-ServiceOk -Name 'DNS'))
$results.AddRange((Try-ImportModule -Name 'DnsServer'))

try {
    if (Get-Module -List DnsServer) {
        try {
            $fwd = Get-DnsServerForwarder -ErrorAction Stop
            $details = if ($fwd.IPAddress) { "Forwarders: " + ($fwd.IPAddress -join ", ") } else { "No forwarders set" }
            $results.Add((New-Result "DNS" "Forwarders" 'INFO' 'Info' $details))
        } catch {
            $results.Add((New-Result "DNS" "Forwarders" 'WARN' 'Low' "Cannot query forwarders: $_"))
        }

        # Event Log sampling (last 2 days, Levels Error)
        try {
            $dnsErrs = Get-WinEvent -LogName "DNS Server" -ErrorAction Stop -MaxEvents 200 `
                        | Where-Object { $_.LevelDisplayName -eq 'Error' -and $_.TimeCreated -gt (Get-Date).AddDays(-2) }
            $count = ($dnsErrs | Measure-Object).Count
            $results.Add((New-Result "DNS" "Event Errors (48h)" ($count -gt 0 ? 'WARN' : 'OK') ($count -gt 0 ? 'Medium':'Low') "Errors: $count"))
        } catch {
            $results.Add((New-Result "DNS" "Event Errors (48h)" 'WARN' 'Low' "Unable to query: $_"))
        }

        # Resolution tests
        $namesToTest = @()
        try { 
            $ad = Get-ADDomain -ErrorAction Stop
            $namesToTest += $ad.DNSRoot
            $namesToTest += ("_ldap._tcp.dc._msdcs.{0}" -f $ad.Forest)
        } catch {}
        if ($TestDnsNames) { $namesToTest += $TestDnsNames }
        $namesToTest = $namesToTest | Where-Object { $_ } | Select-Object -Unique

        foreach ($n in $namesToTest) {
            try {
                $res = Resolve-DnsName -Name $n -ErrorAction Stop
                $results.Add((New-Result "DNS" "Resolve $n" 'OK' 'Low' ("Records: " + (($res | Select-Object -ExpandProperty NameHost -ErrorAction SilentlyContinue) + ($res | Select-Object -ExpandProperty IPAddress -ErrorAction SilentlyContinue) | Where-Object {$_} | Select-Object -Unique) -join ",")))
            } catch {
                $results.Add((New-Result "DNS" "Resolve $n" 'FAIL' 'High' "Resolution failed: $_"))
            }
        }
    } else {
        $results.Add((New-Result "DNS" "DNS cmdlets" 'WARN' 'Medium' "DnsServer module unavailable"))
    }
} catch {
    $results.Add((New-Result "DNS" "General" 'WARN' 'Medium' "Error: $_"))
}

# -------------------- File Services --------------------
$results.AddRange((Test-ServiceOk -Name 'LanmanServer'))

# Enumerate shares
try {
    $smbMod = Try-ImportModule -Name 'SmbShare'
    $results.AddRange($smbMod)
    if (Get-Module -List SmbShare) {
        $shares = Get-SmbShare | Where-Object { $_.Name -notin @('ADMIN$','C$','IPC$') }
        foreach ($sh in $shares) {
            $results.Add((New-Result "File Services" "Share $($sh.Name)" 'INFO' 'Info' ("Path: {0}; ContinuouslyAvailable: {1}; EncryptData: {2}" -f $sh.Path, $sh.ContinuouslyAvailable, $sh.EncryptData)))
            # Path exists
            $exists = Test-Path $sh.Path
            $results.Add((New-Result "File Services" "SharePath $($sh.Name)" ($exists?'OK':'FAIL') ($exists?'Low':'High') "Exists: $exists"))
        }
        foreach ($custom in $TestShares) {
            if (-not ($shares.Name -contains $custom)) {
                $results.Add((New-Result "File Services" "Custom Share $custom" 'WARN' 'Low' "Not found among SMB shares"))
            }
        }
    } else {
        $results.Add((New-Result "File Services" "SMB cmdlets" 'WARN' 'Medium' "SmbShare module unavailable"))
    }
} catch {
    $results.Add((New-Result "File Services" "Shares" 'WARN' 'Medium' "Error enumerating shares: $_"))
}

# Disk space
try {
    $vols = Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3"
    foreach ($v in $vols) {
        if ($v.Size -gt 0) {
            $freePct = [math]::Round(($v.FreeSpace / $v.Size) * 100, 1)
            $sev  = 'Low'
            $stat = 'OK'
            if ($freePct -le $DiskFreeCritPct) { $sev='High'; $stat='FAIL' }
            elseif ($freePct -le $DiskFreeWarnPct) { $sev='Medium'; $stat='WARN' }
            $details = ("{0}: Total {1:N0} GB, Free {2:N0} GB ({3}%)" -f $v.DeviceID, ($v.Size/1GB), ($v.FreeSpace/1GB), $freePct)
            $results.Add((New-Result "Storage" "Disk Space $($v.DeviceID)" $stat $sev $details))
        }
    }
} catch {
    $results.Add((New-Result "Storage" "Disk Space" 'WARN' 'Medium' "Error: $_"))
}

# -------------------- DHCP --------------------
$results.AddRange((Test-ServiceOk -Name 'DHCPServer'))
$results.AddRange((Try-ImportModule -Name 'DhcpServer'))

try {
    if (Get-Module -List DhcpServer) {
        # Authorization
        try {
            $auth = Get-DhcpServerInDC -ErrorAction Stop | Where-Object { $_.IPAddress -or $_.DnsName }
            $isAuth = $auth | Where-Object { $_.DnsName -match $env:COMPUTERNAME }
            $results.Add((New-Result "DHCP" "Authorized in AD" (($isAuth)?'OK':'FAIL') (($isAuth)?'Low':'High') ( ($isAuth) ? "Authorized: $($isAuth.DnsName)" : "This server not found in AD DHCP authorized list" )))
        } catch {
            $results.Add((New-Result "DHCP" "Authorized in AD" 'WARN' 'Medium' "Unable to query: $_"))
        }

        # Scopes & utilization
        try {
            $scopes = Get-DhcpServerv4Scope -ErrorAction Stop
            if ($scopes) {
                foreach ($s in $scopes) {
                    $stats = Get-DhcpServerv4ScopeStatistics -ScopeId $s.ScopeId -ErrorAction SilentlyContinue
                    if ($stats) {
                        $util = [int]$stats.PercentageInUse
                        $sev='Low'; $stat='OK'
                        if ($util -ge 95) { $sev='High'; $stat='FAIL' }
                        elseif ($util -ge 85) { $sev='Medium'; $stat='WARN' }
                        $details = ("Scope {0} ({1}) - InUse {2}/{3} ({4}%), Free {5}" -f $s.ScopeId, $s.Name, $stats.InUse, $stats.Free + $stats.InUse, $util, $stats.Free)
                        $results.Add((New-Result "DHCP" "Scope Utilization" $stat $sev $details))
                    } else {
                        $results.Add((New-Result "DHCP" "Scope $($s.ScopeId)" 'WARN' 'Medium' "No stats returned"))
                    }
                }
            } else {
                $results.Add((New-Result "DHCP" "Scopes" 'WARN' 'Medium' "No IPv4 scopes found"))
            }
        } catch {
            $results.Add((New-Result "DHCP" "Scopes" 'WARN' 'Medium' "Error: $_"))
        }

        # Conflict detection attempts
        try {
            $srv = Get-DhcpServerv4Server -ComputerName $env:COMPUTERNAME -ErrorAction Stop
            $results.Add((New-Result "DHCP" "Conflict Detection Attempts" 'INFO' 'Info' ("Value: {0}" -f $srv.ConflictDetectionAttempts)))
        } catch {
            $results.Add((New-Result "DHCP" "Conflict Detection Attempts" 'WARN' 'Low' "Unable to query: $_"))
        }

        # Recent DHCP errors (System log, 48h)
        try {
            $dhcpErrs = Get-WinEvent -LogName "System" -ErrorAction Stop -MaxEvents 500 `
                        | Where-Object { $_.ProviderName -eq 'DHCPServer' -and $_.LevelDisplayName -eq 'Error' -and $_.TimeCreated -gt (Get-Date).AddDays(-2) }
            $count = ($dhcpErrs | Measure-Object).Count
            $results.Add((New-Result "DHCP" "Event Errors (48h)" ($count -gt 0 ? 'WARN' : 'OK') ($count -gt 0 ? 'Medium':'Low') "Errors: $count"))
        } catch {
            $results.Add((New-Result "DHCP" "Event Errors (48h)" 'WARN' 'Low' "Unable to query: $_"))
        }
    } else {
        $results.Add((New-Result "DHCP" "DHCP cmdlets" 'WARN' 'Medium' "DhcpServer module unavailable"))
    }
} catch {
    $results.Add((New-Result "DHCP" "General" 'WARN' 'Medium' "Error: $_"))
}

# -------------------- Export --------------------
try {
    $results | Sort-Object Component, Check | Export-Csv -Path $outFile -NoTypeInformation -Encoding UTF8
    Write-Host "Health report written to: $outFile" -ForegroundColor Green
} catch {
    Write-Warning "Failed to export CSV: $_"
    $results
}
