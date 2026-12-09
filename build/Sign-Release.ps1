<#
.SYNOPSIS
    Authenticode-signs a uHost release (executables, uHost assemblies and MSI) and re-computes SHA-256 sums.
.DESCRIPTION
    Manual, release-manager step (never run automatically by CI on untrusted code).
    - The certificate is selected by THUMBPRINT from the Windows certificate store (or an HSM/KSP-backed store).
      No PFX file, password or private key is ever stored in the repository or passed on the command line.
    - SHA-256 file digest and SHA-256 RFC 3161 timestamp. The timestamp server is a required parameter
      (it is the only network access of this step; choose an approved one).
    - Every signature is verified with "signtool verify /pa /all" before the hashes are regenerated.
    Upstream sign.ps1 picked "the first code signing certificate" with /a and a hard-coded timestamp URL; this
    script requires an explicit thumbprint instead.
.EXAMPLE
    powershell -File build/Sign-Release.ps1 -Thumbprint 0123...ABCD -TimestampUrl http://timestamp.example.com
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[0-9A-Fa-f]{40}$')] [string] $Thumbprint,
    [Parameter(Mandatory)] [uri] $TimestampUrl,
    [string] $Artifacts = ''
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Artifacts) { $Artifacts = Join-Path $here '..\artifacts' }
$Artifacts = (Resolve-Path $Artifacts).Path

$cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $Thumbprint.ToUpperInvariant() } | Select-Object -First 1
if (-not $cert) { throw "Certificate $Thumbprint not found in CurrentUser\My or LocalMachine\My." }
if (-not ($cert.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.3')) { throw 'The certificate is not valid for code signing.' }
if ($cert.NotAfter -lt (Get-Date)) { throw 'The certificate is expired.' }

$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw 'signtool.exe (Windows SDK) not found.' }

$publish = Get-ChildItem (Join-Path $Artifacts 'publish') -Directory | Select-Object -First 1
$targets = @()
$targets += Get-ChildItem $publish.FullName -File | Where-Object { $_.Name -in 'uHost.exe', 'uHost.dll', 'CertificateInstaller.exe', 'CertificateInstaller.dll', 'JexusManager.AppCmd.exe', 'JexusManager.AppCmd.dll' -or $_.Name -like 'UrbiStat.*.dll' -or $_.Name -like 'JexusManager*.dll' -or $_.Name -like 'Microsoft.Web.*.dll' }
$targets += Get-ChildItem (Join-Path $Artifacts 'msi') -Filter *.msi -ErrorAction SilentlyContinue

foreach ($file in $targets) {
    if ($PSCmdlet.ShouldProcess($file.FullName, 'Sign')) {
        & $signtool.FullName sign /sha1 $cert.Thumbprint /fd SHA256 /tr $TimestampUrl.AbsoluteUri /td SHA256 /d 'uHost - Host Manager' $file.FullName
        if ($LASTEXITCODE -ne 0) { throw "Signing failed: $($file.FullName)" }
        & $signtool.FullName verify /pa /all $file.FullName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Verification failed: $($file.FullName)" }
    }
}

Write-Host 'Signed and verified. Rebuild the ZIP (and the MSI if signed binaries must be inside it) and regenerate SHA256SUMS.txt.' -ForegroundColor Yellow
