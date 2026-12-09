<#
.SYNOPSIS
    Read-only verification of the OS-level protections of a uHost installation. Changes nothing.

.DESCRIPTION
    Checks and reports (exit code 1 when a check fails):
      - the installation folder and every .exe/.dll in it are not writable by non-administrators;
      - Authenticode status of uHost.exe, CertificateInstaller.exe and the uHost assemblies (unsigned builds are reported);
      - the enterprise policy folder %ProgramData%\UrbiStat\uHost is not writable by non-administrators (if present);
      - the private data folder %LOCALAPPDATA%\UrbiStat\uHost grants access only to the user, SYSTEM and Administrators;
      - the uHost firewall rule group exists (informational).
#>
[CmdletBinding()]
param(
    [string] $InstallDirectory = (Join-Path $env:ProgramFiles 'uHost')
)

$ErrorActionPreference = 'Stop'
$privileged = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') # SYSTEM, Administrators, TrustedInstaller
# WriteData/CreateFiles, AppendData/CreateDirectories, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles,
# WriteAttributes, Delete, ChangePermissions, TakeOwnership, GENERIC_ALL, GENERIC_WRITE (inherit-only ACEs use generic bits).
$writeRights = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$results = New-Object System.Collections.Generic.List[object]

function Add-Result([string] $check, [bool] $ok, [string] $detail) {
    $results.Add([pscustomobject]@{ Check = $check; Result = $(if ($ok) { 'OK' } else { 'FAIL' }); Detail = $detail })
}

function Get-NonAdminWriters([string] $path, [string[]] $allowedSids) {
    (Get-Acl -LiteralPath $path).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and (([int64][int]$_.FileSystemRights -band 0xFFFFFFFFL) -band $writeRights) -and
        ($allowedSids -notcontains $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value)
    } | ForEach-Object { "$($_.IdentityReference) ($($_.FileSystemRights))" }
}

if (Test-Path -LiteralPath $InstallDirectory) {
    $items = @(Get-Item -LiteralPath $InstallDirectory) + @(Get-ChildItem -LiteralPath $InstallDirectory -Recurse -Include *.exe, *.dll)
    $writable = foreach ($item in $items) { $w = Get-NonAdminWriters $item.FullName $privileged; if ($w) { "$($item.Name): $($w -join ', ')" } }
    Add-Result 'Install folder and binaries not writable by non-administrators' (-not $writable) ($(if ($writable) { $writable -join '; ' } else { "$($items.Count) items checked" }))

    foreach ($name in 'uHost.exe', 'CertificateInstaller.exe', 'uHost.dll', 'UrbiStat.uHost.Security.dll') {
        $file = Join-Path $InstallDirectory $name
        if (Test-Path -LiteralPath $file) {
            $signature = Get-AuthenticodeSignature -LiteralPath $file
            Add-Result "Authenticode $name" ($signature.Status -eq 'Valid') "$($signature.Status) $($signature.SignerCertificate.Subject)"
        }
    }
}
else {
    Add-Result 'Installation present' $false "$InstallDirectory not found"
}

$policyDir = Join-Path $env:ProgramData 'UrbiStat\uHost'
if (Test-Path -LiteralPath $policyDir) {
    $w = Get-NonAdminWriters $policyDir $privileged
    Add-Result 'Enterprise policy folder protected' (-not $w) ($(if ($w) { $w -join ', ' } else { $policyDir }))
}
else {
    Add-Result 'Enterprise policy folder protected' $true 'no enterprise policy installed (secure defaults apply)'
}

$dataDir = Join-Path $env:LOCALAPPDATA 'UrbiStat\uHost'
if (Test-Path -LiteralPath $dataDir) {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $others = (Get-Acl -LiteralPath $dataDir).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and (@($me) + $privileged) -notcontains $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } | ForEach-Object { "$($_.IdentityReference)" }
    Add-Result 'Private data folder owner-only' (-not $others) ($(if ($others) { $others -join ', ' } else { $dataDir }))
}

$rules = Get-NetFirewallRule -Group 'uHost' -ErrorAction SilentlyContinue
$results.Add([pscustomobject]@{ Check = 'Firewall outbound rules for uHost'; Result = $(if ($rules) { 'OK' } else { 'INFO' }); Detail = $(if ($rules) { "$(@($rules).Count) rule(s)" } else { 'not configured (IT decision)' }) })

$results | Format-Table -AutoSize -Wrap
if ($results.Result -contains 'FAIL') { exit 1 }
