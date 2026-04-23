<#
.SYNOPSIS
  Export AD Users and Computers with "true" last logon time (queries all DCs) to CSV.

.NOTES
  - lastLogon is NOT replicated, so we query every DC and take the max value. [1](https://shellgeek.com/lastlogon-vs-lastlogontimestamp-vs-lastlogondate/)[3](https://www.lepide.com/blog/lastlogon-vs-lastlogontimestamp-vs-lastlogondate/)[4](https://stackoverflow.com/questions/13091719/converting-lastlogon-to-datetime-format)
  - lastLogonTimestamp is replicated but can lag ~9–14 days; included as a reference. [1](https://shellgeek.com/lastlogon-vs-lastlogontimestamp-vs-lastlogondate/)[2](https://activedirectoryfaq.com/2021/01/lastlogon-vs-lastlogontimestamp/)
#>

# ---------- CONFIG ----------
$OutputFolder = "C:\AD-Exports"
$UsersCsv     = Join-Path $OutputFolder "AD_Users_LastActivity.csv"
$ComputersCsv = Join-Path $OutputFolder "AD_Computers_LastActivity.csv"

# Optional: limit scope to an OU DN (leave $null for entire domain)
# Example: "OU=Users,DC=contoso,DC=local"
$UserSearchBase     = $null
$ComputerSearchBase = $null
# ---------------------------

# Create output folder if missing
if (!(Test-Path $OutputFolder)) { New-Item -Path $OutputFolder -ItemType Directory -Force | Out-Null }

# Load AD module (on 2008 R2 it’s typically available on a DC or via RSAT)
Import-Module ActiveDirectory -ErrorAction Stop

# Get all domain controllers
$DCs = Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName

function Convert-FileTime {
    param([Nullable[long]]$FileTime)
    if ($FileTime -and $FileTime -gt 0) {
        return [DateTime]::FromFileTimeUtc($FileTime).ToLocalTime()
    }
    return $null
}

function Get-TrueLastLogon {
    param(
        [Parameter(Mandatory=$true)][string]$Identity,
        [Parameter(Mandatory=$true)][ValidateSet("User","Computer")]$ObjectType
    )

    $max = 0L

    foreach ($dc in $DCs) {
        try {
            if ($ObjectType -eq "User") {
                $ll = (Get-ADUser -Server $dc -Identity $Identity -Properties lastLogon -ErrorAction Stop).lastLogon
            } else {
                $ll = (Get-ADComputer -Server $dc -Identity $Identity -Properties lastLogon -ErrorAction Stop).lastLogon
            }

            if ($ll -and $ll -gt $max) { $max = [long]$ll }
        } catch {
            # Ignore DC-specific lookup errors and continue
        }
    }

    return (Convert-FileTime -FileTime $max)
}

Write-Host "Collecting AD Users..." -ForegroundColor Cyan

# Pull users (optionally scoped to OU)
if ($UserSearchBase) {
    $Users = Get-ADUser -Filter * -SearchBase $UserSearchBase -Properties lastLogonTimestamp, whenCreated, Enabled, PasswordLastSet
} else {
    $Users = Get-ADUser -Filter * -Properties lastLogonTimestamp, whenCreated, Enabled, PasswordLastSet
}

$UserResults = foreach ($u in $Users) {
    $trueLast = Get-TrueLastLogon -Identity $u.SamAccountName -ObjectType User

    [PSCustomObject]@{
        ObjectType           = "User"
        SamAccountName       = $u.SamAccountName
        DisplayName          = $u.Name
        Enabled              = $u.Enabled
        WhenCreated          = $u.WhenCreated
        PasswordLastSet      = $u.PasswordLastSet
        TrueLastLogon        = $trueLast
        LastLogonTimestamp   = (Convert-FileTime -FileTime ([long]$u.lastLogonTimestamp))
        DistinguishedName    = $u.DistinguishedName
    }
}

$UserResults |
    Sort-Object TrueLastLogon -Descending |
    Export-Csv -Path $UsersCsv -NoTypeInformation -Encoding UTF8

Write-Host "Users export complete: $UsersCsv" -ForegroundColor Green


Write-Host "Collecting AD Computers..." -ForegroundColor Cyan

# Pull computers (optionally scoped to OU)
if ($ComputerSearchBase) {
    $Computers = Get-ADComputer -Filter * -SearchBase $ComputerSearchBase -Properties lastLogonTimestamp, whenCreated, Enabled, OperatingSystem, OperatingSystemVersion
} else {
    $Computers = Get-ADComputer -Filter * -Properties lastLogonTimestamp, whenCreated, Enabled, OperatingSystem, OperatingSystemVersion
}

$ComputerResults = foreach ($c in $Computers) {
    $trueLast = Get-TrueLastLogon -Identity $c.Name -ObjectType Computer

    [PSCustomObject]@{
        ObjectType           = "Computer"
        Name                 = $c.Name
        DNSHostName          = $c.DNSHostName
        Enabled              = $c.Enabled
        WhenCreated          = $c.WhenCreated
        OperatingSystem      = $c.OperatingSystem
        OSVersion            = $c.OperatingSystemVersion
        TrueLastLogon        = $trueLast
        LastLogonTimestamp   = (Convert-FileTime -FileTime ([long]$c.lastLogonTimestamp))
        DistinguishedName    = $c.DistinguishedName
    }
}

$ComputerResults |
    Sort-Object TrueLastLogon -Descending |
    Export-Csv -Path $ComputersCsv -NoTypeInformation -Encoding UTF8

Write-Host "Computers export complete: $ComputersCsv" -ForegroundColor Green
Write-Host "Done." -ForegroundColor Green