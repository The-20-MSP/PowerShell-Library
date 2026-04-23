<#
.SYNOPSIS
  Export all AD users with identity + password + change metadata + accurate last logon time.
  Optionally enrich with "security incident signals" by reading DC Security event logs.

.REQUIREMENTS
  - RSAT ActiveDirectory module (Get-ADUser, Get-ADDomainController)
  - Permissions to read AD
  - If -IncludeSecuritySignals: permissions to read Security logs on DCs (remote event log access)

.NOTES
  - TrueLastLogon is computed by querying each DC's non-replicated lastLogon attribute and taking the max.
  - LastLogonDate is included too, but it’s based on replicated lastLogonTimestamp (can be delayed).

.EXAMPLE
  .\Export-ADUsers-Audit.ps1 -OutCsv C:\Temp\ADUsersAudit.csv

.EXAMPLE
  .\Export-ADUsers-Audit.ps1 -OutCsv C:\Temp\ADUsersAudit.csv -IncludeSecuritySignals -DaysBack 30
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory=$false)]
  [string]$OutCsv = "C:\Temp\ADUsersAudit.csv",

  [Parameter(Mandatory=$false)]
  [string]$SearchBase,  # Optional OU DN, e.g. "OU=Users,DC=contoso,DC=local"

  [Parameter(Mandatory=$false)]
  [switch]$IncludeSecuritySignals,

  [Parameter(Mandatory=$false)]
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
      # AD filetime 0 means "never" in several attributes
      if ([int64]$FileTime -le 0) { return $null }
      return [DateTime]::FromFileTime([int64]$FileTime)
    } catch {
      return $null
    }
  }
}

function Get-TrueLastLogonMap {
  param(
    [string[]]$SamAccountNames,
    [string[]]$DCs
  )

  # Map: samAccountName -> DateTime (max across DCs)
  $map = @{}
  foreach ($sam in $SamAccountNames) { $map[$sam] = $null }

  foreach ($dc in $DCs) {
    Write-Verbose "Querying lastLogon from DC: $dc"
    # Query only needed users against this DC to keep it lighter
    foreach ($sam in $SamAccountNames) {
      try {
        $u = Get-ADUser -Server $dc -Identity $sam -Properties lastLogon
        $dt = Convert-FileTime $u.lastLogon
        if ($dt) {
          if (($null -eq $map[$sam]) -or ($dt -gt $map[$sam])) {
            $map[$sam] = $dt
          }
        }
      } catch {
        # If user can't be found on that DC (rare) or transient error, skip
        continue
      }
    }
  }

  return $map
}

function Get-SecuritySignalsMap {
  param(
    [string[]]$SamAccountNames,
    [string[]]$DCs,
    [datetime]$StartTime
  )

  # We roll up per user:
  # - LockoutCount (4740) and LastLockoutTime
  # - FailedLogonCount (4625) and LastFailedLogonTime
  # - PasswordChangeCount (4723) and LastPasswordChangeTime
  # - PasswordResetCount (4724) and LastPasswordResetTime
  # - UserChangeCount (4738) and LastUserChangeTime
  $signals = @{}
  foreach ($sam in $SamAccountNames) {
    $signals[$sam] = [ordered]@{
      LockoutCount = 0; LastLockoutTime = $null
      FailedLogonCount = 0; LastFailedLogonTime = $null
      PasswordChangeCount = 0; LastPasswordChangeTime = $null
      PasswordResetCount = 0; LastPasswordResetTime = $null
      UserChangeCount = 0; LastUserChangeTime = $null
    }
  }

  # Event IDs:
  # 4740 = account locked out (on DC that processed the lockout)
  # 4625 = failed logon (often on the source machine; on DCs too depending on scenario/auditing)
  # 4723 = password change attempt
  # 4724 = password reset attempt (admin reset)
  # 4738 = user account was changed
  $eventIds = @(4740,4625,4723,4724,4738)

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

      # Pull likely username fields across these event schemas
      $dataNodes = @{}
      foreach ($d in $xml.Event.EventData.Data) {
        $dataNodes[$d.Name] = $d.'#text'
      }

      # Candidate fields depending on event:
      $targetUser = $null
      foreach ($k in @('TargetUserName','AccountName','SubjectUserName','MemberName')) {
        if ($dataNodes.ContainsKey($k) -and $dataNodes[$k]) { $targetUser = $dataNodes[$k]; break }
      }
      if (-not $targetUser) { continue }

      # Normalize: strip domain if present (DOMAIN\user)
      if ($targetUser -like '*\*') { $targetUser = ($targetUser -split '\\')[-1] }

      if (-not $signals.ContainsKey($targetUser)) { continue }

      switch ($evt.Id) {
        4740 {
          $signals[$targetUser].LockoutCount++
          if (($null -eq $signals[$targetUser].LastLockoutTime) -or ($time -gt $signals[$targetUser].LastLockoutTime)) {
            $signals[$targetUser].LastLockoutTime = $time
          }
        }
        4625 {
          $signals[$targetUser].FailedLogonCount++
          if (($null -eq $signals[$targetUser].LastFailedLogonTime) -or ($time -gt $signals[$targetUser].LastFailedLogonTime)) {
            $signals[$targetUser].LastFailedLogonTime = $time
          }
        }
        4723 {
          $signals[$targetUser].PasswordChangeCount++
          if (($null -eq $signals[$targetUser].LastPasswordChangeTime) -or ($time -gt $signals[$targetUser].LastPasswordChangeTime)) {
            $signals[$targetUser].LastPasswordChangeTime = $time
          }
        }
        4724 {
          $signals[$targetUser].PasswordResetCount++
          if (($null -eq $signals[$targetUser].LastPasswordResetTime) -or ($time -gt $signals[$targetUser].LastPasswordResetTime)) {
            $signals[$targetUser].LastPasswordResetTime = $time
          }
        }
        4738 {
          $signals[$targetUser].UserChangeCount++
          if (($null -eq $signals[$targetUser].LastUserChangeTime) -or ($time -gt $signals[$targetUser].LastUserChangeTime)) {
            $signals[$targetUser].LastUserChangeTime = $time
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

# Pull all users (optionally within an OU)
$props = @(
  'GivenName','Surname','DisplayName','SamAccountName','UserPrincipalName','Enabled',
  'Mail','Title','Department','Company',
  'whenCreated','whenChanged',
  'PasswordLastSet','pwdLastSet',
  'LastLogonTimestamp','LastLogonDate',
  'AccountExpirationDate','LockedOut','LockoutTime',
  'BadLogonCount','badPwdCount','badPasswordTime','logonCount',
  'PasswordNeverExpires','CannotChangePassword',
  'DistinguishedName','CanonicalName'
)

if ($SearchBase) {
  $users = Get-ADUser -Filter * -SearchBase $SearchBase -Properties $props
} else {
  $users = Get-ADUser -Filter * -Properties $props
}

# Keep only real samAccountNames
$sams = $users | Where-Object { $_.SamAccountName } | Select-Object -ExpandProperty SamAccountName

Write-Verbose "Computing TrueLastLogon across all DCs (non-replicated lastLogon)..."
$trueLastLogonMap = Get-TrueLastLogonMap -SamAccountNames $sams -DCs $dcHosts

$securityMap = $null
if ($IncludeSecuritySignals) {
  $start = (Get-Date).AddDays(-1 * $DaysBack)
  Write-Verbose "Collecting Security signals from DC logs since $start ..."
  $securityMap = Get-SecuritySignalsMap -SamAccountNames $sams -DCs $dcHosts -StartTime $start
}

# Build output objects
$out = foreach ($u in $users) {
  $sam = $u.SamAccountName
  $trueLast = $null
  if ($sam -and $trueLastLogonMap.ContainsKey($sam)) { $trueLast = $trueLastLogonMap[$sam] }

  $badPwdTime = Convert-FileTime $u.badPasswordTime
  $lockoutTime = Convert-FileTime $u.LockoutTime
  $lastLogonTs = Convert-FileTime $u.LastLogonTimestamp

  $obj = [ordered]@{
    FirstName            = $u.GivenName
    LastName             = $u.Surname
    DisplayName          = $u.DisplayName
    LoginName            = $u.SamAccountName
    UPN                  = $u.UserPrincipalName
    Enabled              = $u.Enabled
    Email                = $u.Mail
    Title                = $u.Title
    Department           = $u.Department
    Company              = $u.Company

    WhenCreated          = $u.whenCreated
    LastModified         = $u.whenChanged

    PasswordLastSet      = $u.PasswordLastSet
    PwdLastSetRaw        = $u.pwdLastSet

    # Replicated-but-delayed view:
    LastLogonTimestamp   = $lastLogonTs
    LastLogonDate        = $u.LastLogonDate

    # Accurate max across all DCs:
    TrueLastLogon        = $trueLast

    LockedOut            = $u.LockedOut
    LockoutTime          = $lockoutTime

    LogonCount           = $u.logonCount
    BadLogonCount        = $u.BadLogonCount
    BadPwdCount          = $u.badPwdCount
    LastBadPasswordTime  = $badPwdTime

    PasswordNeverExpires = $u.PasswordNeverExpires
    CannotChangePassword = $u.CannotChangePassword

    AccountExpires       = $u.AccountExpirationDate

    DN                   = $u.DistinguishedName
    CanonicalName        = $u.CanonicalName
  }

  if ($IncludeSecuritySignals -and $securityMap -and $sam -and $securityMap.ContainsKey($sam)) {
    $s = $securityMap[$sam]
    $obj["LockoutCount_$DaysBack" + "d"]         = $s.LockoutCount
    $obj["LastLockoutTime"]                     = $s.LastLockoutTime
    $obj["FailedLogonCount_$DaysBack" + "d"]     = $s.FailedLogonCount
    $obj["LastFailedLogonTime"]                 = $s.LastFailedLogonTime
    $obj["PasswordChangeCount_$DaysBack" + "d"]  = $s.PasswordChangeCount
    $obj["LastPasswordChangeTime"]              = $s.LastPasswordChangeTime
    $obj["PasswordResetCount_$DaysBack" + "d"]   = $s.PasswordResetCount
    $obj["LastPasswordResetTime"]               = $s.LastPasswordResetTime
    $obj["UserChangeCount_$DaysBack" + "d"]      = $s.UserChangeCount
    $obj["LastUserChangeTime"]                  = $s.LastUserChangeTime
  }

  [pscustomobject]$obj
}

# Export
$dir = Split-Path -Path $OutCsv -Parent
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }

$out | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "Export complete: $OutCsv"