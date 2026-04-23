<# 
.SYNOPSIS
  Health check for Windows Server 2012 R2 running AD DS (FSMO), DNS, DHCP, and File Shares.

.OUTPUTS
  - CSV: Structured results (Pass/Fail/Warning)
  - TXT: Transcript with detailed command outputs (dcdiag/repadmin/config)

.NOTES
  Run as Domain Admin on the server (or a management box with RSAT, but local is easiest).
#>

[CmdletBinding()]
param(
  [string]$OutputFolder = "C:\HealthCheck",
  [int]$EventLogDays = 7,
  [int]$MinFreeSpaceGB = 20,
  [string]$ExternalDnsTestName = "microsoft.com"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------- Helpers ----------------
function New-Result {
  param(
    [string]$Category,
    [string]$Check,
    [ValidateSet("PASS","WARN","FAIL","INFO")] [string]$Status,
    [string]$Details
  )
  [pscustomobject]@{
    Timestamp = (Get-Date).ToString("s")
    Category  = $Category
    Check     = $Check
    Status    = $Status
    Details   = $Details
  }
}

function Try-ImportModule {
  param([string]$Name)
  try {
    if (-not (Get-Module -ListAvailable -Name $Name)) {
      return $false
    }
    Import-Module $Name -ErrorAction Stop
    return $true
  } catch {
    return $false
  }
}

function Add-EventLogSummary {
  param(
    [string]$LogName,
    [string]$Category,
    [datetime]$Since
  )
  try {
    $events = Get-WinEvent -FilterHashtable @{ LogName=$LogName; StartTime=$Since } -ErrorAction Stop |
      Where-Object { $_.LevelDisplayName -in @("Critical","Error") }

    $count = ($events | Measure-Object).Count
    if ($count -eq 0) {
      $script:Results.Add((New-Result $Category "$LogName errors (last $EventLogDays days)" "PASS" "No Critical/Error events found"))
    } else {
      $top = $events | Select-Object -First 10 TimeCreated, Id, ProviderName, LevelDisplayName, Message
      $details = "Found $count Critical/Error events. First 10:`n" + ($top | Format-List | Out-String)
      $script:Results.Add((New-Result $Category "$LogName errors (last $EventLogDays days)" "WARN" $details))
    }
  } catch {
    $script:Results.Add((New-Result $Category "$LogName errors (last $EventLogDays days)" "INFO" "Could not read log: $($_.Exception.Message)"))
  }
}

# ---------------- Setup output ----------------
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
if (-not (Test-Path $OutputFolder)) { New-Item -Path $OutputFolder -ItemType Directory | Out-Null }

$csvPath = Join-Path $OutputFolder "HealthCheck-$env:COMPUTERNAME-$stamp.csv"
$txtPath = Join-Path $OutputFolder "HealthCheck-$env:COMPUTERNAME-$stamp.txt"

$script:Results = New-Object System.Collections.Generic.List[object]

Start-Transcript -Path $txtPath -Force | Out-Null
Write-Host "Output CSV: $csvPath"
Write-Host "Transcript: $txtPath"
Write-Host ""

# ---------------- Basic system checks ----------------
try {
  $os = Get-CimInstance Win32_OperatingSystem
  $cs = Get-CimInstance Win32_ComputerSystem

  $uptime = (Get-Date) - $os.LastBootUpTime
  $script:Results.Add((New-Result "System" "OS Version" "INFO" "$($os.Caption) $($os.Version) Build $($os.BuildNumber)"))
  $script:Results.Add((New-Result "System" "Uptime" "INFO" ("{0:dd\.hh\:mm\:ss}" -f $uptime)))
  $script:Results.Add((New-Result "System" "Domain Joined" "INFO" ("Domain: {0}" -f $cs.Domain)))

  $drives = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
    Select-Object DeviceID, VolumeName, Size, FreeSpace

  foreach ($d in $drives) {
    $freeGB = [math]::Round($d.FreeSpace/1GB,2)
    $sizeGB = [math]::Round($d.Size/1GB,2)
    $status = if ($freeGB -lt $MinFreeSpaceGB) { "WARN" } else { "PASS" }
    $script:Results.Add((New-Result "Storage" "Free space $($d.DeviceID)" $status "Free: $freeGB GB / $sizeGB GB (Vol: $($d.VolumeName))"))
  }

  # Time sync sanity
  $w32tm = (w32tm /query /status 2>&1) | Out-String
  $script:Results.Add((New-Result "System" "Time Service (w32tm /query /status)" "INFO" $w32tm.Trim()))
}
catch {
  $script:Results.Add((New-Result "System" "Basic system checks" "FAIL" $_.Exception.Message))
}

# ---------------- Service checks ----------------
$servicesToCheck = @(
  "NTDS",          # AD DS
  "DNS",           # DNS Server
  "DHCPServer",    # DHCP Server
  "LanmanServer",  # File/Print sharing (Server)
  "Netlogon",      # Netlogon
  "DFSR"           # DFS Replication (SYSVOL likely)
)

foreach ($svc in $servicesToCheck) {
  try {
    $s = Get-Service -Name $svc -ErrorAction Stop
    $status = if ($s.Status -eq "Running") { "PASS" } else { "FAIL" }
    $script:Results.Add((New-Result "Services" "Service $svc" $status "Status: $($s.Status), StartType: $($s.StartType)"))
  } catch {
    $script:Results.Add((New-Result "Services" "Service $svc" "INFO" "Not found or not accessible: $($_.Exception.Message)"))
  }
}

# ---------------- Event logs ----------------
$since = (Get-Date).AddDays(-1 * $EventLogDays)
Add-EventLogSummary -LogName "System"            -Category "EventLogs" -Since $since
Add-EventLogSummary -LogName "Application"       -Category "EventLogs" -Since $since
Add-EventLogSummary -LogName "Directory Service" -Category "EventLogs" -Since $since
Add-EventLogSummary -LogName "DNS Server"        -Category "EventLogs" -Since $since
Add-EventLogSummary -LogName "DFS Replication"   -Category "EventLogs" -Since $since
Add-EventLogSummary -LogName "Microsoft-Windows-DHCP-Server/Operational" -Category "EventLogs" -Since $since

# ---------------- AD / DC checks ----------------
$adOk = Try-ImportModule -Name ActiveDirectory
if (-not $adOk) {
  $script:Results.Add((New-Result "AD" "ActiveDirectory module" "FAIL" "ActiveDirectory module not available. Install RSAT/ADDS tools."))
} else {
  try {
    $domain = Get-ADDomain
    $forest = Get-ADForest

    $script:Results.Add((New-Result "AD" "Domain" "INFO" "$($domain.DNSRoot) (NetBIOS: $($domain.NetBIOSName))"))
    $script:Results.Add((New-Result "AD" "Functional Level" "INFO" "Domain: $($domain.DomainMode); Forest: $($forest.ForestMode)"))

    $fsmo = [ordered]@{
      SchemaMaster         = $forest.SchemaMaster
      DomainNamingMaster   = $forest.DomainNamingMaster
      PDCEmulator          = $domain.PDCEmulator
      RIDMaster            = $domain.RIDMaster
      InfrastructureMaster = $domain.InfrastructureMaster
    }
    $fsmoText = ($fsmo.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "; "
    $script:Results.Add((New-Result "AD" "FSMO Role Holders" "INFO" $fsmoText))

    # Quick SYSVOL/NETLOGON share check
    $shares = Get-SmbShare -ErrorAction Stop | Select-Object -ExpandProperty Name
    foreach ($must in @("SYSVOL","NETLOGON")) {
      $status = if ($shares -contains $must) { "PASS" } else { "FAIL" }
      $script:Results.Add((New-Result "AD" "Share exists: $must" $status "Present: " + ($shares -contains $must)))
    }

    # Secure channel check (local)
    $sc = Test-ComputerSecureChannel -Verbose 2>&1 | Out-String
    $status = if ($sc -match "True") { "PASS" } else { "WARN" }
    $script:Results.Add((New-Result "AD" "Secure Channel (Test-ComputerSecureChannel)" $status $sc.Trim()))
  }
  catch {
    $script:Results.Add((New-Result "AD" "AD basic checks" "FAIL" $_.Exception.Message))
  }
}

# dcdiag / repadmin outputs (saved into transcript)
Write-Host "`n=== DCDIAG ==="
try {
  $dcdiagOut = (dcdiag /c /v 2>&1) | Out-String
  Write-Output $dcdiagOut
  if ($dcdiagOut -match "failed test" -or $dcdiagOut -match "fatal") {
    $script:Results.Add((New-Result "AD" "dcdiag (/c /v)" "WARN" "dcdiag reported failures. Review transcript."))
  } else {
    $script:Results.Add((New-Result "AD" "dcdiag (/c /v)" "PASS" "No obvious failures detected (still review transcript)."))
  }
} catch {
  $script:Results.Add((New-Result "AD" "dcdiag (/c /v)" "FAIL" $_.Exception.Message))
}

Write-Host "`n=== REPADMIN ==="
try {
  $replSummary = (repadmin /replsummary 2>&1) | Out-String
  Write-Output $replSummary
  $showRepl = (repadmin /showrepl * /csv 2>&1) | Out-String
  Write-Output $showRepl
  $script:Results.Add((New-Result "AD" "repadmin output" "INFO" "Captured repadmin output in transcript."))
} catch {
  $script:Results.Add((New-Result "AD" "repadmin output" "INFO" "repadmin not available or error: $($_.Exception.Message)"))
}

# ---------------- DNS checks ----------------
$dnsOk = Try-ImportModule -Name DnsServer
if (-not $dnsOk) {
  $script:Results.Add((New-Result "DNS" "DnsServer module" "INFO" "DnsServer module not available. Skipping deeper DNS checks."))
} else {
  try {
    $zones = Get-DnsServerZone -ErrorAction Stop
    $script:Results.Add((New-Result "DNS" "Zones found" "INFO" "Count: $($zones.Count)"))

    $badZones = $zones | Where-Object { $_.IsPaused -eq $true -or $_.IsShutdown -eq $true }
    if ($badZones) {
      $script:Results.Add((New-Result "DNS" "Zone status" "WARN" ("Paused/Shutdown zones:`n" + ($badZones | Format-Table -AutoSize | Out-String))))
    } else {
      $script:Results.Add((New-Result "DNS" "Zone status" "PASS" "No paused/shutdown zones detected."))
    }

    # Critical SRV record resolution (domain must be resolvable)
    $domainName = (Try { (Get-ADDomain).DNSRoot } Catch { $env:USERDNSDOMAIN })
    if ($domainName) {
      $srvName = "_ldap._tcp.dc._msdcs.$domainName"
      try {
        $srv = Resolve-DnsName -Name $srvName -Type SRV -ErrorAction Stop
        $script:Results.Add((New-Result "DNS" "Resolve SRV $srvName" "PASS" "Resolved $($srv.Count) record(s)."))
      } catch {
        $script:Results.Add((New-Result "DNS" "Resolve SRV $srvName" "FAIL" $_.Exception.Message))
      }
    }

    # External name resolution sanity
    try {
      $ext = Resolve-DnsName -Name $ExternalDnsTestName -ErrorAction Stop
      $script:Results.Add((New-Result "DNS" "External resolve ($ExternalDnsTestName)" "PASS" "Resolved: $($ext[0].NameHost)"))
    } catch {
      $script:Results.Add((New-Result "DNS" "External resolve ($ExternalDnsTestName)" "WARN" $_.Exception.Message))
    }
  }
  catch {
    $script:Results.Add((New-Result "DNS" "DNS checks" "FAIL" $_.Exception.Message))
  }
}

# ---------------- DHCP checks ----------------
$dhcpOk = Try-ImportModule -Name DhcpServer
if (-not $dhcpOk) {
  $script:Results.Add((New-Result "DHCP" "DhcpServer module" "INFO" "DhcpServer module not available. Skipping deeper DHCP checks."))
} else {
  try {
    # Authorization check
    try {
      $inDc = Get-DhcpServerInDC -ErrorAction Stop
      $authorized = $inDc | Where-Object { $_.DnsName -ieq $env:COMPUTERNAME -or $_.DnsName -ieq "$env:COMPUTERNAME.$env:USERDNSDOMAIN" }
      $status = if ($authorized) { "PASS" } else { "WARN" }
      $script:Results.Add((New-Result "DHCP" "Authorized in AD" $status ("Entries:`n" + ($inDc | Format-Table -AutoSize | Out-String))))
    } catch {
      $script:Results.Add((New-Result "DHCP" "Authorized in AD" "INFO" $_.Exception.Message))
    }

    $scopes = Get-DhcpServerv4Scope -ErrorAction Stop
    if (-not $scopes) {
      $script:Results.Add((New-Result "DHCP" "Scopes" "WARN" "No IPv4 scopes found."))
    } else {
      $script:Results.Add((New-Result "DHCP" "Scopes" "INFO" "Count: $($scopes.Count)"))
      foreach ($s in $scopes) {
        $stats = Get-DhcpServerv4ScopeStatistics -ScopeId $s.ScopeId -ErrorAction Stop
        $pctFree = if ($stats.AddressesInUse -eq 0 -and $stats.Free -eq 0) { 0 } else {
          [math]::Round(($stats.Free / ($stats.Free + $stats.AddressesInUse)) * 100, 2)
        }
        $status = if ($pctFree -lt 10) { "WARN" } else { "PASS" }
        $script:Results.Add((New-Result "DHCP" "Scope $($s.ScopeId) utilization" $status "Free: $($stats.Free), InUse: $($stats.AddressesInUse), %Free: $pctFree"))
      }
    }

    $serverStats = Get-DhcpServerv4Statistics -ErrorAction Stop
    $script:Results.Add((New-Result "DHCP" "Server Statistics" "INFO" ($serverStats | Format-List | Out-String)))
  }
  catch {
    $script:Results.Add((New-Result "DHCP" "DHCP checks" "FAIL" $_.Exception.Message))
  }
}

# ---------------- File share checks ----------------
try {
  $smbShares = Get-SmbShare -ErrorAction Stop |
    Where-Object { $_.Special -eq $false -and $_.Name -notin @("ADMIN$","C$","IPC$","SYSVOL","NETLOGON") }

  $script:Results.Add((New-Result "FileShares" "User shares found" "INFO" "Count: $($smbShares.Count)"))

  foreach ($sh in $smbShares) {
    $exists = Test-Path -Path $sh.Path
    $status = if ($exists) { "PASS" } else { "FAIL" }
    $script:Results.Add((New-Result "FileShares" "Share path exists: $($sh.Name)" $status "Path: $($sh.Path)"))
  }

  $smbCfg = Get-SmbServerConfiguration
  $script:Results.Add((New-Result "FileShares" "SMB Server Configuration" "INFO" ($smbCfg | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,EncryptData,RejectUnencryptedAccess,RequireSecuritySignature | Format-List | Out-String)))
}
catch {
  $script:Results.Add((New-Result "FileShares" "File share checks" "FAIL" $_.Exception.Message))
}

# ---------------- Write outputs ----------------
try {
  $script:Results | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
  Write-Host "`nSaved CSV: $csvPath"
} catch {
  Write-Host "Failed to write CSV: $($_.Exception.Message)"
}

Stop-Transcript | Out-Null

# Print a quick summary to console
$summary = $script:Results | Group-Object Status | Select-Object Name,Count
Write-Host "`nSummary:"
$summary | Sort-Object Name | Format-Table -AutoSize
Write-Host "`nDone."
