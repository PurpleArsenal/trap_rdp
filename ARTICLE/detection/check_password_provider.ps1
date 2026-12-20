# Integrity check of the built-in password credential provider. Read-only; run in an elevated PowerShell.
# Checks only the built-in password provider. Suspect = the module has no valid
# "CN=Microsoft Windows" signature, or lies outside System32, or is not credprovs.dll.
# The value type and the key owner are not checked: neither is an indicator. A missing key counts as suspect.
$clsid = '{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}'
$key = Get-Item "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -ErrorAction SilentlyContinue
if (-not $key) { 'SUSPECT|module=<key not found>|signer=MISSING'; return }
$dll = [Environment]::ExpandEnvironmentVariables([string]$key.GetValue('', $null, 'DoNotExpandEnvironmentNames'))
$sig = if ($dll -and (Test-Path -LiteralPath $dll)) { Get-AuthenticodeSignature -LiteralPath $dll } else { $null }
$ms = [bool]($sig -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -like 'CN=Microsoft Windows*')
$suspect = (-not $ms) -or ($dll -notlike "$env:SystemRoot\System32\*") -or ($dll -notlike '*\credprovs.dll')
$signer = if ($sig) { [string]$sig.SignerCertificate.Subject } else { 'MISSING' }
'{0}|module={1}|signer={2}' -f $(if ($suspect) { 'SUSPECT' } else { 'OK' }), $dll, $signer
