# Output file
$OutputCsv = "C:\SMB_Share_Usage.csv"

# Collect results
$Results = @()

# Get SMB shares (Type 0 = Disk Drive)
$Shares = Get-WmiObject -Class Win32_Share |
    Where-Object {
        $_.Type -eq 0 -and
        $_.Name -notmatch '\$$' -and
        $_.Name -notin @('ADMIN', 'IPC', 'PRINT')
    }

foreach ($Share in $Shares) {

    $Path = $Share.Path
    $TotalBytes = 0

    if (Test-Path $Path) {
        try {
            Get-ChildItem -Path $Path -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { -not $_.PSIsContainer } |
                ForEach-Object {
                    $TotalBytes += $_.Length
                }
        }
        catch {
            $TotalBytes = 0
        }
    }

    $Results += New-Object PSObject -Property @{
        ShareName = $Share.Name
        LocalPath = $Path
        SizeGB    = :Round(($TotalBytes / 1GB), 2)
    }
}

# Export to CSV
$Results |
    Sort-Object SizeGB -Descending |
    Export-Csv -Path $OutputCsv -NoTypeInformation

Write-Host "Report complete. Output saved to $OutputCsv"