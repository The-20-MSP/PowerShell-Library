# Run PowerShell as Administrator
# Ensure that execution policy allows running scripts:
# Run 'Set-ExecutionPolicy RemoteSigned' if needed

# Get the uninstall string from the registry
$uninstallString = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' `
                    -ErrorAction SilentlyContinue |
                    Where-Object { $_.DisplayName -like "*McAfee WebAdvisor*" }).UninstallString

# Check if the uninstall string was found
if ($uninstallString) {
    # Execute the uninstall command silently
    Start-Process cmd -ArgumentList "/c $uninstallString /quiet /norestart" -NoNewWindow -Wait
}