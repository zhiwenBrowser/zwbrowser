<#
.SYNOPSIS
  Verifies the SHA-256 checksum and Authenticode digital signature of an official
  ZWBrowser (指纹浏览器) Windows installer (Setup.exe) or release archive.

.PARAMETER Path
  Path to the downloaded installer or binary file.

.PARAMETER ExpectedSha256
  Optional official SHA-256 hash published on https://zwbrowser.com or GitHub Releases.

.EXAMPLE
  .\scripts\verify-release.ps1 -Path .\ZWBrowser-Setup.exe -ExpectedSha256 "a1b2c3..."
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Path,

  [Parameter(Mandatory = $false)]
  [string]$ExpectedSha256 = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Path)) {
  Write-Error "File not found: $Path"
  exit 1
}

$resolved = (Resolve-Path -LiteralPath $Path).Path
$item = Get-Item -LiteralPath $resolved
$hashObj = Get-FileHash -LiteralPath $resolved -Algorithm SHA256
$actualHash = $hashObj.Hash.ToLowerInvariant()

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " ZWBrowser Official Release Integrity Verifier" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ("File       : {0}" -f $item.Name)
Write-Host ("Size       : {0:N2} MB ({1} bytes)" -f ($item.Length / 1MB), $item.Length)
Write-Host ("SHA-256    : {0}" -f $actualHash)

if ($ExpectedSha256.Trim() -ne "") {
  $cleanExpected = $ExpectedSha256.Trim().ToLowerInvariant()
  if ($actualHash -eq $cleanExpected) {
    Write-Host "Hash Check : PASSED (Matches official SHA-256)" -ForegroundColor Green
  } else {
    Write-Host "Hash Check : FAILED! Expected $cleanExpected" -ForegroundColor Red
    exit 2
  }
}

if ($item.Extension -in @(".exe", ".dll", ".msi")) {
  $sig = Get-AuthenticodeSignature -LiteralPath $resolved
  Write-Host ("Signature  : {0}" -f $sig.Status)
  if ($sig.SignerCertificate) {
    Write-Host ("Signer     : {0}" -f $sig.SignerCertificate.Subject)
    Write-Host ("Issuer     : {0}" -f $sig.SignerCertificate.Issuer)
  }
  if ($sig.TimeStamperCertificate) {
    Write-Host ("Timestamp  : {0}" -f $sig.TimeStamperCertificate.Subject)
  }
  if ($sig.Status -ne "Valid") {
    Write-Host "Authenticode signature is NOT valid on this system. Do not run modified installers." -ForegroundColor Red
    exit 3
  } else {
    Write-Host "Signature  : PASSED (Trusted Authenticode digital signature)" -ForegroundColor Green
  }
}

Write-Host "============================================================" -ForegroundColor Cyan
exit 0
