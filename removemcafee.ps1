try {
    # Query all installed applications and filter for McAfee
    $mcafeeProducts = Get-WmiObject -Query "SELECT * FROM Win32_Product WHERE Name LIKE '%WebAdvisor%'"

    # Iterate over all found McAfee products and uninstall each
    foreach ($product in $mcafeeProducts) {
        # Attempt to uninstall silently
        $uninstallResult = $product.Uninstall()
    }
}
catch {
    # Error handling code can be added here if silent reporting is needed
}