<#
.SYNOPSIS
  Export SharePoint Online site-level permissions for all sites in an M365 tenant.

.DESCRIPTION
  For each site:
   - Site Collection Admins
   - Web (site) role assignments (users, M365 groups, SharePoint groups)
   - Expands SharePoint group membership to users (effective access via group)

  NOTE: This is SITE-LEVEL only. It does NOT enumerate list/library/folder/item unique permissions.

.REQUIREMENTS
  - PnP.PowerShell module
  - Permissions to read tenant sites and site permissions (SharePoint Admin recommended)
#>

param(
  [Parameter(Mandatory=$true)]
  [string]$TenantName, # e.g. "contoso" (not the full URL)

  [Parameter(Mandatory=$false)]
  [string]$OutputFolder = ".\SPO-Permissions-Export"
)

# ---------- Setup ----------
$ErrorActionPreference = "Stop"

if (!(Test-Path $OutputFolder)) { New-Item -ItemType Directory -Path $OutputFolder | Out-Null }

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outCsv    = Join-Path $OutputFolder "SitePermissions_$TenantName_$timestamp.csv"
$logFile   = Join-Path $OutputFolder "SitePermissions_$TenantName_$timestamp.log"

function Write-Log {
  param([string]$Message)
  $line = "[{0}] {1}" -f (Get-Date -Format "s"), $Message
  $line | Tee-Object -FilePath $logFile -Append
}

function Add-Row {
  param(
    [System.Collections.Generic.List[object]]$Rows,
    [string]$SiteUrl,
    [string]$Scope,
    [string]$Via,
    [string]$PrincipalType,
    [string]$PrincipalName,
    [string]$LoginName,
    [string]$Roles,
    [string]$GroupName,
    [bool]$IsSiteAdmin
  )

  $Rows.Add([pscustomobject]@{
    SiteUrl        = $SiteUrl
    Scope          = $Scope               # "Web" for this script
    Via            = $Via                 # "Direct", "SharePointGroup", "SiteCollectionAdmin"
    PrincipalType  = $PrincipalType       # User, SharePointGroup, SecurityGroup, etc.
    PrincipalName  = $PrincipalName
    LoginName      = $LoginName
    Roles          = $Roles               # e.g. "Full Control; Read"
    GroupName      = $GroupName           # populated when Via=SharePointGroup
    IsSiteAdmin    = $IsSiteAdmin
  })
}

# ---------- Ensure module ----------
if (-not (Get-Module -ListAvailable -Name PnP.PowerShell)) {
  throw "PnP.PowerShell not found. Install it with: Install-Module PnP.PowerShell -Scope CurrentUser"
}

Import-Module PnP.PowerShell

# ---------- Connect to Admin Center ----------
$adminUrl = "https://$TenantName-admin.sharepoint.com"
Write-Log "Connecting to SharePoint Admin Center: $adminUrl"
Connect-PnPOnline -Url $adminUrl -Interactive

# ---------- Get all sites ----------
Write-Log "Pulling tenant sites..."
$sites = Get-PnPTenantSite -IncludeOneDriveSites:$false -Filter "Url -like 'https://'" -Detailed

Write-Log ("Found {0} sites." -f $sites.Count)

# Results container
$rows = New-Object System.Collections.Generic.List[object]

# ---------- Iterate sites ----------
foreach ($s in $sites) {
  $siteUrl = $s.Url
  Write-Log "Processing site: $siteUrl"

  try {
    # Connect to the site
    Connect-PnPOnline -Url $siteUrl -Interactive

    # --- Site Collection Admins ---
    $scas = Get-PnPSiteCollectionAdmin
    foreach ($sca in $scas) {
      Add-Row -Rows $rows `
        -SiteUrl $siteUrl -Scope "Web" -Via "SiteCollectionAdmin" `
        -PrincipalType "User" `
        -PrincipalName $sca.Title `
        -LoginName $sca.LoginName `
        -Roles "Site Collection Admin" `
        -GroupName "" `
        -IsSiteAdmin $true
    }

    # --- Web Role Assignments (site-level permissions) ---
    $web = Get-PnPWeb
    $ctx = Get-PnPContext

    # Load role assignments + bindings
    $ctx.Load($web)
    $ctx.Load($web.RoleAssignments)
    $ctx.ExecuteQuery()

    foreach ($ra in $web.RoleAssignments) {
      $ctx.Load($ra.Member)
      $ctx.Load($ra.RoleDefinitionBindings)
      $ctx.ExecuteQuery()

      $principalName = $ra.Member.Title
      $loginName     = $ra.Member.LoginName
      $ptype         = $ra.Member.PrincipalType.ToString()
      $roles         = ($ra.RoleDefinitionBindings | Select-Object -ExpandProperty Name) -join "; "

      # Record the principal itself (user/group) as directly assigned
      Add-Row -Rows $rows `
        -SiteUrl $siteUrl -Scope "Web" -Via "Direct" `
        -PrincipalType $ptype `
        -PrincipalName $principalName `
        -LoginName $loginName `
        -Roles $roles `
        -GroupName "" `
        -IsSiteAdmin $false

      # If it’s a SharePoint Group, expand members as effective access
      if ($ptype -match "SharePointGroup") {
        try {
          $spGroup = Get-PnPGroup -Identity $principalName -ErrorAction Stop
          $members = Get-PnPGroupMembers -Identity $spGroup -ErrorAction Stop

          foreach ($m in $members) {
            Add-Row -Rows $rows `
              -SiteUrl $siteUrl -Scope "Web" -Via "SharePointGroup" `
              -PrincipalType $m.PrincipalType.ToString() `
              -PrincipalName $m.Title `
              -LoginName $m.LoginName `
              -Roles $roles `
              -GroupName $principalName `
              -IsSiteAdmin $false
          }
        } catch {
          Write-Log "  WARN: Could not expand SharePoint group '$principalName' on $siteUrl. $($_.Exception.Message)"
        }
      }
    }

  } catch {
    Write-Log "  ERROR: Failed on site $siteUrl. $($_.Exception.Message)"
    continue
  }
}

# ---------- Export ----------
Write-Log "Exporting results to: $outCsv"
$rows | Sort-Object SiteUrl, Via, GroupName, PrincipalName | Export-Csv -Path $outCsv -NoTypeInformation -Encoding UTF8

Write-Log "Done."
Write-Log ("Rows exported: {0}" -f $rows.Count)

Write-Host ""
Write-Host "Export complete:" -ForegroundColor Green
Write-Host $outCsv
Write-Host $logFile
