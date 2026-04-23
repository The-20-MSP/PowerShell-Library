<#
.SYNOPSIS
  Exports SMB file shares and their used disk space (GB) to CSV.

.NOTES
  - Designed for Windows Server 2016.
  - Must run elevated.
  - Disk usage is calculated by enumerating files under each share path.
#>

$OutputCsv = "C:\Temp\ShareDiskUsage.csv"
$ErrorLog  = "C:\Temp\ShareDiskUsage_Errors.log"

# Ensure output directory exists
$null = New-Item -Path (Split-Path $OutputCsv) -ItemType Directory -Force
$null = New-Item -Path (Split-Path $ErrorLog)  -ItemType Directory -Force

# Shares to exclude (common defaults / admin shares)
$ExcludedNames = @(
    "ADMIN$","C$","D$","E$","F$","G$","H$","IPC$","NETLOGON","SYSVOL","PRINT$"
)

# Helper: Calculate folder size safely
function Get-FolderStats {
    param(
        [Parameter(Mandatory=$true)]
        [string]$Path
    )

    $bytes = 0L
    $files = 0L
    $lastError = $null

    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            throw "Path not found: $Path"
        }

        # Enumerate files only; sum lengths
        Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction Stop |
            ForEach-Object {
                $bytes += $_.Length
                $files++
            }
    }
    catch {
        $lastError = $_.Exception.Message
        Add-Content -Path $ErrorLog -Value ("[{0}] {1} :: {2}" -f (Get-Date -Format s), $Path, $lastError)
    }

    [pscustomobject]@{
        Bytes     = $bytes
        Files     = $files
        Error     = $lastError
    }
}

# Pull SMB shares (requires the SMBShare module, present on Server 2016)
$shares = Get-SmbShare |
    Where-Object {
        $_.Name -notin $ExcludedNames -and
        $_.Special -eq $false -and
        $_.Temporary -eq $false
    } |
    Sort-Object Name

$results = foreach ($s in $shares) {
    $stats = Get-FolderStats -Path $s.Path

    # Convert bytes to GB (binary GiB style); adjust if you prefer decimal GB.
    $gb = [math]::Round(($stats.Bytes / 1GB), 2)

    [pscustomobject]@{
        ShareName      = $s.Name
        SharePath      = $s.Path
        Description    = $s.Description
        ShareState     = $s.ShareState
        FolderExists   = (Test-Path -LiteralPath $s.Path)
        UsedSpaceGB    = $gb
        UsedSpaceBytes = $stats.Bytes
        FileCount      = $stats.Files
        ScanError      = $stats.Error
    }
}

# Export
$results | Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8

Write-Host "Done. CSV: $OutputCsv"
Write-Host "Errors (if any): $ErrorLog"