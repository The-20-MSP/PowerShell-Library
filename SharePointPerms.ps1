# Requires: SharePoint Online Management Shell
# Assumes: Connect-SPOService already executed
# Example Connect-SPOService -Url https://hmazlaw-admin.sharepoint.com/
# Use Powershell 5.1 NOT 7.x


$Output = @()

$Sites = Get-SPOSite -Limit All -IncludePersonalSite:$false

foreach ($Site in $Sites) {

    Write-Host "Processing site:" $Site.Url -ForegroundColor Cyan

    # Get site admins
    $Admins = Get-SPOUser -Site $Site.Url | Where-Object { $_.IsSiteAdmin -eq $true }

    foreach ($Admin in $Admins) {
        $Output += [PSCustomObject]@{
            SiteUrl        = $Site.Url
            PermissionType = "Site Collection Admin"
            GroupName      = "N/A"
            UserLogin      = $Admin.LoginName
            UserDisplay    = $Admin.DisplayName
        }
    }

    # Get SharePoint groups
    $Groups = Get-SPOSiteGroup -Site $Site.Url

    foreach ($Group in $Groups) {

        $Users = Get-SPOUser -Site $Site.Url -Group $Group.Title

        foreach ($User in $Users) {
            $Output += [PSCustomObject]@{
                SiteUrl        = $Site.Url
                PermissionType = "SharePoint Group"
                GroupName      = $Group.Title
                UserLogin      = $User.LoginName
                UserDisplay    = $User.DisplayName
            }
        }
    }
}

# Export
$Output | Export-Csv ".\SharePoint_Site_Permissions.csv" -NoTypeInformation -Encoding UTF8
