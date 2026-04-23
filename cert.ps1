# Generate, export, and back up a self-signed certificate for PnP PowerShell app registration 
$cert = New-SelfSignedCertificate -Subject "PnPRecycleBinRestoreApp" -CertStoreLocation "Cert:c:\temp" -KeyExportPolicy Exportable -KeySpec Signature -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(2) 

 
$path = “"$env:USERPROFILE\Desktop” 
# Export the public certificate (.cer) for upload to Entra 
Export-Certificate -Cert $cert -FilePath $path\PnPRecycleBinRestoreApp.cer" 
 
# Export the private key (.pfx) for backup (optional) 
Export-PfxCertificate -Cert $cert -FilePath "$path\PnPRecycleBinRestoreApp.pfx" -Password (ConvertTo-SecureString -String "PnPStrongPassword123!" -AsPlainText -Force) 

Write-Host “Your new certificate is located at $path” 