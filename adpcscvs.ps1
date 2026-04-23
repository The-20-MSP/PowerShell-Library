<#
.SYNOPSIS
  Export AD computer accounts with identity + OS + lifecycle + accurate last logon time (max across DCs).
  Optional: basic security signals from DC Security logs (primarily useful for failed logons).

.REQUIREMENTS
  - RSAT ActiveDirectory module
  - Permissions to read AD
  - If -IncludeSecuritySignals: permissions to read Security logs on DCs

.EXAMPLE
  .\Export-ADComputers-Audit.ps1 -OutCsv C:\Temp\ADComputersAudit.csv

.EXAMPLE
  .\Export-ADComputers-Audit.ps1 -OutCsv C:\Temp\ADComputersAudit.csv -SearchBase "OU=Workstations,DC=contoso,DC=local"

.EXAMPLE
  .\Export-ADComputers-Audit.ps1 -OutCsv C:\Temp\ADComputersAudit.csv -IncludeSecuritySignals -DaysBack 30
#>

[CmdletBinding()]
param(
  [string]$OutCsv = "C:\Temp\ADComputersAudit.csv",
  [string]$SearchBase,                 # Optional OU DN
  [switch]$IncludeSecuritySignals,
  [ValidateRange(1,365)]
  [int]$DaysBack = 14
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Convert-FileTime {
  param([Parameter(ValueFromPipeline=$true)]$FileTime)
  process {
    if ($null -eq $FileTime) { return $null }
    try {
      if ([int64]$FileTime -le 0) { return $null }
      return [DateTime]::FromFileTimeUtc([int64]$FileTime).ToLocalTime()
    } catch {
      return $null
    }
  }
}

function Get-TrueLastLogonMap {
  param(
    [string[]]$ComputerNames,
    [string[]]$DCs
  )

  # Map: computerName -> DateTime (max across DCs)
  $map = @{}
  foreach ($n in $ComputerNames) { $map[$n] = $null }

  foreach ($dc in $DCs) {
    Write-Verbose "Querying lastLogon from DC: $dc"
    foreach ($name in $ComputerNames) {
      try {
        $c = Get-ADComputer -Server $dc -Identity $name -Properties lastLogon
        $dt = Convert-FileTime $c.lastLogon
        if ($dt) {
          if (($null -eq $map[$name]) -or ($dt -gt $map[$name])) {
            $map[$name] = $dt
          }
        }
      } catch {
        continue
      }
    }
  }

  return $map
}

function Get-ComputerSecuritySignalsMap {
  param(
    [string[]]$ComputerNames,
    [string[]]$DCs,
    [datetime]$StartTime
  )

  # Roll up per computer (by TargetUserName being COMPUTER$ in many auth failures)
  $signals = @{}
  foreach ($n in $ComputerNames) {
    $signals[$n] = [ordered]@{
      FailedLogonCount = 0
      LastFailedLogonTime = $null
      LockoutCount = 0
      LastLockoutTime = $null
    }
  }

  # 4625 = failed logon (on DCs for many domain auth failures)
  # 4740 = account locked out (usually user, but can also involve computer accounts)
  $eventIds = @(4625,4740)

  foreach ($dc in $DCs) {
    Write-Verbose "Reading Security log on DC: $dc (since $StartTime)"
    $filter = @{
      LogName   = 'Security'
      Id        = $eventIds
      StartTime = $StartTime
    }

    try {
      $events = Get-WinEvent -ComputerName $dc -FilterHashtable $filter -ErrorAction Stop
    } catch {
      Write-Warning "Could not read Security log on $dc. Skipping DC. Error: $($_.Exception.Message)"
      continue
    }

    foreach ($evt in $events) {
      $time = $evt.TimeCreated
      $xml  = [xml]$evt.ToXml()

      $dataNodes = @{}
      foreach ($d in $xml.Event.EventData.Data) {
        $dataNodes[$d.Name] = $d.'#text'
      }

      # Common field for failures/lockouts
      $target = $null
      foreach ($k in @('TargetUserName','AccountName','SubjectUserName')) {
        if ($dataNodes.ContainsKey($k) -and $dataNodes[$k]) { $target = $dataNodes[$k]; break }
      }
      if (-not $target) { continue }

      # Normalize DOMAIN\name
      if ($target -like '*\*') { $target = ($target -split '\\')[-1] }

      # Computer accounts often appear as COMPUTERNAME$
      if ($target -notlike '*$') { continue }

      $compName = $target.TrimEnd('$')
      if (-not $signals.ContainsKey($compName)) { continue }

      switch ($evt.Id) {
        4625 {
          $signals[$compName].FailedLogonCount++
          if (($null -eq $signals[$compName].LastFailedLogonTime) -or ($time -gt $signals[$compName].LastFailedLogonTime)) {
            $signals[$compName].LastFailedLogonTime = $time
          }
        }
        4740 {
          $signals[$compName].LockoutCount++
          if (($null -eq $signals[$compName].LastLockoutTime) -or ($time -gt $signals[$compName].LastLockoutTime)) {
            $signals[$compName].LastLockoutTime = $time
          }
        }
      }
    }
  }

  return $signals
}

# --- Main ---
Import-Module ActiveDirectory

$dcHosts = (Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName | Sort-Object -Unique)
Write-Verbose ("Found DCs: " + ($dcHosts -join ", "))

$props = @(
  'Name','DNSHostName','SamAccountName','Enabled',
  'OperatingSystem','OperatingSystemVersion','OperatingSystemServicePack',
  'IPv4Address','LastLogonDate','LastLogonTimestamp','lastLogon',
  'PasswordLastSet','pwdLastSet',
  'whenCreated','whenChanged',
  'servicePrincipalName',
  'DistinguishedName','CanonicalName'
)

if ($SearchBase) {
  $computers = Get-ADComputer -Filter * -SearchBase $SearchBase -Properties $props
} else {
  $computers = Get-ADComputer -Filter * -Properties $props
}

$names = $computers | Where-Object { $_.Name } | Select-Object -ExpandProperty Name

Write-Verbose "Computing TrueLastLogon across all DCs (non-replicated lastLogon)..."
$trueLastLogonMap = Get-TrueLastLogonMap -ComputerNames $names -DCs $dcHosts

$securityMap = $null
if ($IncludeSecuritySignals) {
  $start = (Get-Date).AddDays(-1 * $DaysBack)
  Write-Verbose "Collecting Security signals from DC logs since $start ..."
  $securityMap = Get-ComputerSecuritySignalsMap -ComputerNames $names -DCs $dcHosts -StartTime $start
}

$out = foreach ($c in $computers) {
  $name = $c.Name
  $trueLast = $null
  if ($name -and $trueLastLogonMap.ContainsKey($name)) { $trueLast = $trueLastLogonMap[$name] }

  $lastLogonTs = Convert-FileTime $c.LastLogonTimestamp

  $obj = [ordered]@{
    ComputerName           = $c.Name
    DNSHostName            = $c.DNSHostName
    SamAccountName         = $c.SamAccountName
    Enabled                = $c.Enabled

    OperatingSystem        = $c.OperatingSystem
    OSVersion              = $c.OperatingSystemVersion
    OSServicePack          = $c.OperatingSystemServicePack
    IPv4Address            = $c.IPv4Address

    WhenCreated            = $c.whenCreated
    LastModified           = $c.whenChanged

    PasswordLastSet        = $c.PasswordLastSet
    PwdLastSetRaw          = $c.pwdLastSet

    # Replicated-but-delayed view:
    LastLogonTimestamp     = $lastLogonTs
    LastLogonDate          = $c.LastLogonDate

    # Accurate across all DCs:
    TrueLastLogon          = $trueLast

    SPNs                   = ($c.servicePrincipalName -join '; ')

    DN                     = $c.DistinguishedName
    CanonicalName          = $c.CanonicalName
  }

  if ($IncludeSecuritySignals -and $securityMap -and $name -and $securityMap.ContainsKey($name)) {
    $s = $securityMap[$name]
    $obj["FailedLogonCount_$DaysBack" + "d"] = $s.FailedLogonCount
    $obj["LastFailedLogonTime"]              = $s.LastFailedLogonTime
    $obj["LockoutCount_$DaysBack" + "d"]     = $s.LockoutCount
    $obj["LastLockoutTime"]                  = $s.LastLockoutTime
  }

  [pscustomobject]$obj
}

$dir = Split-Path -Path $OutCsv -Parent
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }

$out | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "Export complete: $OutCsv"