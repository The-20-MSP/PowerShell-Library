# Requires: SharePoint Online Management Shell
# Assumes: Connect-SPOService already executed
# Example Connect-SPOService -Url https://hmazlaw-admin.sharepoint.com/
# Use Powershell 5.1 NOT 7.x
<#
.SYNOPSIS
  Enumerate SharePoint Online site collection permissions (site admins + SP groups + members),
  capture group permission levels (when available), and export a single-tab Excel report with summary metrics.

.PREREQS
  - Connect-SPOService already executed
  - Microsoft.Online.SharePoint.PowerShell module installed
  - Optional (recommended): ImportExcel module for .xlsx output (no Excel required)
#>

param(
    [string]$ReportPath = ".\SharePoint_Site_Permissions_Report.xlsx",
    [switch]$IncludePersonalSites
)

function Get-GroupPermissionLevels {
    param($Group)

    # Many environments expose group permission levels via Roles/Role properties on SPO group objects.
    # If absent, return $null and we’ll label as Unknown.
    $propNames = @("Roles","Role","PermissionLevels","PermissionLevel")
    foreach ($p in $propNames) {
        $match = $Group.PSObject.Properties | Where-Object { $_.Name -eq $p }
        if ($match) {
            $val = $Group.$p
            if ($null -ne $val) {
                if ($val -is [System.Array]) { return ($val -join "; ") }
                return [string]$val
            }
        }
    }
    return $null
}

function Get-PermissionTier {
    param([string]$PermissionLevelsRaw)

    if ([string]::IsNullOrWhiteSpace($PermissionLevelsRaw)) { return "Unknown" }

    # Normalization tiering (best-effort): keep Raw levels too.
    # Full Control bucket includes "Full Control" (and often "Design" in some orgs)
    if ($PermissionLevelsRaw -match "(?i)\bFull Control\b" -or $PermissionLevelsRaw -match "(?i)\bDesign\b") { return "Full Control" }

    # Edit bucket includes "Edit" and "Contribute"
    if ($PermissionLevelsRaw -match "(?i)\bEdit\b" -or $PermissionLevelsRaw -match "(?i)\bContribute\b") { return "Edit" }

    # Read bucket includes "Read" and "View Only"
    if ($PermissionLevelsRaw -match "(?i)\bRead\b" -or $PermissionLevelsRaw -match "(?i)\bView Only\b") { return "Read" }

    return "Other/Custom"
}

# ---- Collect data ----
$results = New-Object System.Collections.Generic.List[object]

$sites = Get-SPOSite -Limit All -IncludePersonalSite:([bool]$IncludePersonalSites.IsPresent)

foreach ($site in $sites) {
    Write-Host "Processing:" $site.Url -ForegroundColor Cyan

    # Site collection admins
    $admins = Get-SPOUser -Site $site.Url | Where-Object { $_.IsSiteAdmin -eq $true }
    foreach ($a in $admins) {
        $results.Add([PSCustomObject]@{
            SiteUrl              = $site.Url
            PrincipalScope       = "Site Collection"
            PrincipalType        = "User"
            GroupName            = ""
            PermissionLevelsRaw  = "Site Collection Admin"
            PermissionTier       = "Full Control"
            UserLogin            = $a.LoginName
            UserDisplay          = $a.DisplayName
        })
    }

    # SharePoint groups + members
    $groups = Get-SPOSiteGroup -Site $site.Url
    foreach ($g in $groups) {

        $permRaw = Get-GroupPermissionLevels -Group $g
        $permTier = Get-PermissionTier -PermissionLevelsRaw $permRaw

        # If Roles/Role not exposed, keep Unknown but still list membership
        if ([string]::IsNullOrWhiteSpace($permRaw)) {
            $permRaw = "Unknown (not exposed by Get-SPOSiteGroup output)"
            $permTier = "Unknown"
        }

        $members = Get-SPOUser -Site $site.Url -Group $g.Title
        foreach ($m in $members) {
            $results.Add([PSCustomObject]@{
                SiteUrl              = $site.Url
                PrincipalScope       = "Group"
                PrincipalType        = "UserOrGroup"
                GroupName            = $g.Title
                PermissionLevelsRaw  = $permRaw
                PermissionTier       = $permTier
                UserLogin            = $m.LoginName
                UserDisplay          = $m.DisplayName
            })
        }
    }
}

# ---- Build summary metrics ----
$totalSites        = ($sites | Measure-Object).Count
$totalRows         = ($results | Measure-Object).Count
$uniqueUsers       = ($results | Select-Object -ExpandProperty UserLogin -Unique | Measure-Object).Count
$uniqueGroups      = ($results | Where-Object { $_.PrincipalScope -eq "Group" } |
                        Select-Object SiteUrl,GroupName -Unique | Measure-Object).Count
$unknownPermGroups = ($results | Where-Object { $_.PrincipalScope -eq "Group" -and $_.PermissionTier -eq "Unknown" } |
                        Select-Object SiteUrl,GroupName -Unique | Measure-Object).Count

$tierCounts = $results |
    Where-Object { $_.PrincipalScope -eq "Group" } |
    Select-Object SiteUrl,GroupName,PermissionTier -Unique |
    Group-Object PermissionTier |
    Sort-Object Name |
    Select-Object Name, Count

# ---- Export to Excel (single worksheet) ----
if (-not (Get-Module -ListAvailable -Name ImportExcel)) {
    try {
        Install-Module -Name ImportExcel -Scope CurrentUser -Force -ErrorAction Stop
    } catch {
        Write-Warning "ImportExcel module not available and install failed. Exporting CSV instead: .\SharePoint_Site_Permissions_Report.csv"
        $results | Export-Csv ".\SharePoint_Site_Permissions_Report.csv" -NoTypeInformation -Encoding UTF8
        return
    }
}

Import-Module ImportExcel -ErrorAction Stop

$wsName = "Permissions"
$dataStartRow = 10

# Write detail table starting lower so we can place summary at the top in the same tab
$pkg = $results |
    Export-Excel -Path $ReportPath `
        -WorksheetName $wsName `
        -TableName "SPOPermissions" `
        -TableStyle Medium9 `
        -AutoSize `
        -FreezeTopRow `
        -BoldTopRow `
        -StartRow $dataStartRow `
        -PassThru

$ws = $pkg.Workbook.Worksheets[$wsName]

# Title + metadata
$ws.Cells["A1"].Value = "SharePoint Site Permissions Report (Site Admins + Groups + Members)"
$ws.Cells["A2"].Value = "Generated"
$ws.Cells["B2"].Value = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
$ws.Cells["A3"].Value = "Report Path"
$ws.Cells["B3"].Value = $ReportPath

# Summary metrics block
$ws.Cells["A5"].Value = "Summary Metrics"
$ws.Cells["A6"].Value = "Total Sites"
$ws.Cells["B6"].Value = $totalSites
$ws.Cells["A7"].Value = "Total Rows (Detail)"
$ws.Cells["B7"].Value = $totalRows
$ws.Cells["A8"].Value = "Unique Groups (per-site)"
$ws.Cells["B8"].Value = $uniqueGroups
$ws.Cells["A9"].Value = "Unique Users"
$ws.Cells["B9"].Value = $uniqueUsers

$ws.Cells["D5"].Value = "Group Counts by Permission Tier"
$ws.Cells["D6"].Value = "Tier"
$ws.Cells["E6"].Value = "Count"

$row = 7
foreach ($tc in $tierCounts) {
    $ws.Cells["D$row"].Value = $tc.Name
    $ws.Cells["E$row"].Value = $tc.Count
    $row++
}

$ws.Cells["D$row"].Value = "Groups with Unknown PermissionLevelsRaw"
$ws.Cells["E$row"].Value = $unknownPermGroups

# Formatting
$ws.Cells["A1:E1"].Style.Font.Bold = $true
$ws.Cells["A5"].Style.Font.Bold = $true
$ws.Cells["D5"].Style.Font.Bold = $true
$ws.Cells["A6:A9"].Style.Font.Bold = $true
$ws.Cells["D6:E6"].Style.Font.Bold = $true

# Make header row for the detail table bold is already done by Export-Excel, but ensure panes look nice
$ws.View.FreezePanes($dataStartRow + 1, 1)

Close-ExcelPackage $pkg

Write-Host "Done. Report saved to: $ReportPath" -ForegroundColor Green