# A throwaway RSA-2048 certificate for the AD1 certificate-encryption fixture: C:\cdexp-scratch\ad1-test.pem (the
# certificate, for FTK Imager to encrypt to) and .pfx (with its private key, password cdexp-test-only, for cdexp's
# tests), copied to the Mac; then removed from the machine's store.
$ErrorActionPreference = 'Stop'
$cert = New-SelfSignedCertificate -Subject 'CN=cdexp AD1 test certificate' -CertStoreLocation Cert:\LocalMachine\My `
  -KeyExportPolicy Exportable -KeyAlgorithm RSA -KeyLength 2048 -KeyUsage KeyEncipherment, DataEncipherment `
  -Provider 'Microsoft Enhanced RSA and AES Cryptographic Provider' -NotAfter (Get-Date).AddDays(30)
$pw = ConvertTo-SecureString 'cdexp-test-only' -AsPlainText -Force
Export-PfxCertificate -Cert $cert -FilePath C:\cdexp-scratch\ad1-test.pfx -Password $pw | Out-Null
Export-Certificate -Cert $cert -FilePath C:\cdexp-scratch\ad1-test.cer -Type CERT | Out-Null
certutil -f -encode C:\cdexp-scratch\ad1-test.cer C:\cdexp-scratch\ad1-test.pem | Out-Null
Remove-Item "Cert:\LocalMachine\My\$($cert.Thumbprint)" -DeleteKey
Copy-Item C:\cdexp-scratch\ad1-test.pfx, C:\cdexp-scratch\ad1-test.pem '\\Mac\Home\AzureVhdExplorer\.cache\vm\ad1-out\' -Force
