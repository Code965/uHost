<#
.SYNOPSIS
    Read-only check of uHost prerequisites. Changes nothing on the machine and needs no administrative rights.
#>
[CmdletBinding()]
param()

$ok = $true
function Report([string] $item, [bool] $passed, [string] $detail) {
    $state = if ($passed) { 'OK  ' } else { 'MISS' }
    Write-Host ("[{0}] {1,-38} {2}" -f $state, $item, $detail)
    if (-not $passed) { $script:ok = $false }
}

$os = [Environment]::OSVersion.Version
Report 'Windows 10/11 or Server 2019+' ($os.Major -ge 10) "$([Environment]::OSVersion.VersionString)"
Report '64-bit operating system' ([Environment]::Is64BitOperatingSystem) ''

$desktop = Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.WindowsDesktop.App'
$runtimes = if (Test-Path $desktop) { Get-ChildItem $desktop -Directory | Where-Object { $_.Name -like '10.*' } | Select-Object -ExpandProperty Name } else { @() }
Report '.NET Desktop Runtime 10 (x64)' ($runtimes.Count -gt 0) ($(if ($runtimes) { $runtimes -join ', ' } else { 'https://dotnet.microsoft.com/download/dotnet/10.0' }))

foreach ($path in @("$env:ProgramFiles\IIS Express\iisexpress.exe", "${env:ProgramFiles(x86)}\IIS Express\iisexpress.exe")) {
    if (Test-Path $path) {
        $sig = Get-AuthenticodeSignature $path
        $signer = $sig.SignerCertificate.Subject
        Report "IIS Express: $path" ($sig.Status -eq 'Valid' -and $signer -like '*O=Microsoft Corporation*') "$((Get-Item $path).VersionInfo.ProductVersion) - signature $($sig.Status)"
    }
    else {
        Report "IIS Express: $path" $false 'not installed (x64 required, x86 optional)'
    }
}

$fx = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
Report '.NET Framework 4.8 (for hosted Web Forms)' ($fx.Release -ge 528040) "Release $($fx.Release)"

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Report 'Running as standard user (recommended)' (-not $elevated) $(if ($elevated) { 'this shell is elevated' } else { '' })

$policy = Join-Path $env:ProgramData 'UrbiStat\uHost\policy.json'
Write-Host ("[INFO] Enterprise policy: {0}" -f $(if (Test-Path $policy) { $policy } else { 'not deployed (secure defaults apply)' }))

if ($ok) { exit 0 } else { exit 1 }
