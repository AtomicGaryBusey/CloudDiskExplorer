# On the Hyper-V host: download blobs from the fixtures storage account with the VM's managed identity (no keys,
# no SAS). Usage: host-fetch.ps1 -Account NAME -Blobs "iso/ws2012r2.iso=C:\refs1x\ws2012r2.iso", ...
param([string]$Account, [string[]]$Blobs)
$ErrorActionPreference = "Stop"
$token = (Invoke-RestMethod -Headers @{ Metadata = "true" } -Uri ("http://169.254.169.254/metadata/identity/oauth2/token" +
    "?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F")).access_token
foreach ($pair in $Blobs) {
    $blob, $target = $pair.Split("=", 2)
    New-Item -ItemType Directory -Force (Split-Path $target) | Out-Null
    $headers = @("-H", "Authorization: Bearer $token", "-H", "x-ms-version: 2021-08-06")
    & curl.exe -sS -f @headers -o $target "https://$Account.blob.core.windows.net/$blob"
    if ($LASTEXITCODE -ne 0) { throw "download of $blob failed ($LASTEXITCODE)" }
    "{0} -> {1} ({2} bytes, sha256 {3})" -f $blob, $target, (Get-Item $target).Length, (Get-FileHash -Algorithm SHA256 $target).Hash.ToLower()
}
