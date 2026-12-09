<#
.SYNOPSIS
    One-time setup (administrator) of a local development host name such as http://ugeo/ on port 80 for a developer
    who runs uHost and IIS Express as a standard user. Reversible with -Remove.

.DESCRIPTION
    Windows (HTTP.sys) lets a standard user listen only on http(s)://localhost:<port>/ with a port above 1024. For
    http://ugeo:80/ two machine-wide changes are needed, both made here and nowhere else:

      1. hosts file:   127.0.0.1 ugeo   and   ::1 ugeo     (the name never leaves the machine; uHost treats a name
                       mapped ONLY to loopback in the hosts file as a local binding)
      2. URL ACL:      netsh http add urlacl url=http://ugeo:80/ user=<developer>   (listen right for that account only,
                       never Everyone)

    Lines added to the hosts file are tagged "# uHost:<name>" and -Remove deletes exactly those lines and the URL ACL.
    A backup of the hosts file is written next to it first (hosts.uhost-backup-<timestamp>).

    Note: HTTP.sys listens on every interface; with "Host: ugeo" a request from another machine could still reach the
    site unless Windows Firewall blocks inbound traffic on that port (default on most corporate profiles). Verify with IT.

.EXAMPLE
    # elevated PowerShell, once:
    .\Set-UHostLocalHostName.ps1 -HostName ugeo -Port 80 -User CONTOSO\developer -WhatIf
    .\Set-UHostLocalHostName.ps1 -HostName ugeo -Port 80 -User CONTOSO\developer
    .\Set-UHostLocalHostName.ps1 -HostName ugeo -Port 80 -User CONTOSO\developer -Remove
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')]
    [string] $HostName,

    [ValidateRange(1, 65535)]
    [int] $Port = 80,

    [ValidateSet('http', 'https')]
    [string] $Scheme = 'http',

    # The developer account (the one that runs uHost), not the administrator running this script.
    [Parameter(Mandatory = $true)]
    [string] $User,

    [switch] $Remove
)

$ErrorActionPreference = 'Stop'
if ($HostName -ieq 'localhost') {
    throw 'localhost needs no setup.'
}

# Resolve the account now: a typo must not produce an ACL for an unexpected principal.
$sid = (New-Object System.Security.Principal.NTAccount($User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
$url = "${Scheme}://${HostName}:${Port}/"
# System folder from the known-folder API, not from $env:windir (an environment variable the caller controls).
$system32 = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
if ([string]::IsNullOrEmpty($system32)) {
    throw 'The Windows system folder cannot be determined.'
}
$hosts = Join-Path $system32 'drivers\etc\hosts'
$tag = "# uHost:$($HostName.ToLowerInvariant())"
$netsh = Join-Path $system32 'netsh.exe'

$lines = @(Get-Content -LiteralPath $hosts -Encoding ASCII)
$tagged = @($lines | Where-Object { $_.TrimEnd().EndsWith($tag, [StringComparison]::OrdinalIgnoreCase) })

if ($Remove) {
    if ($tagged.Count -gt 0 -and $PSCmdlet.ShouldProcess($hosts, "Remove the $($tagged.Count) line(s) tagged '$tag'")) {
        Copy-Item -LiteralPath $hosts -Destination "$hosts.uhost-backup-$(Get-Date -Format yyyyMMddHHmmss)"
        $kept = @($lines | Where-Object { -not $_.TrimEnd().EndsWith($tag, [StringComparison]::OrdinalIgnoreCase) })
        Set-Content -LiteralPath $hosts -Value $kept -Encoding ASCII
    }

    if ($PSCmdlet.ShouldProcess($url, 'Delete the HTTP.sys URL reservation')) {
        & $netsh http delete urlacl "url=$url"
    }

    return
}

# The name must not already resolve elsewhere through the hosts file.
$conflicts = @($lines | Where-Object {
        $line = ($_ -split '#')[0].Trim()
        $fields = $line -split '\s+'
        $fields.Count -ge 2 -and ($fields[1..($fields.Count - 1)] -contains $HostName) -and $fields[0] -notin @('127.0.0.1', '::1')
    })
if ($conflicts.Count -gt 0) {
    throw "The hosts file already maps $HostName to a non-loopback address: $($conflicts -join '; ')"
}

if ($tagged.Count -eq 0 -and $PSCmdlet.ShouldProcess($hosts, "Map $HostName to 127.0.0.1 and ::1")) {
    Copy-Item -LiteralPath $hosts -Destination "$hosts.uhost-backup-$(Get-Date -Format yyyyMMddHHmmss)"
    Add-Content -LiteralPath $hosts -Encoding ASCII -Value @("127.0.0.1`t$HostName`t$tag", "::1`t$HostName`t$tag")
}

if ($PSCmdlet.ShouldProcess($url, "Reserve for $User ($sid) only: listen right")) {
    & $netsh http add urlacl "url=$url" "sddl=D:(A;;GX;;;$sid)"
    if ($LASTEXITCODE -ne 0) {
        throw "netsh http add urlacl failed (exit code $LASTEXITCODE). An existing reservation for $url may have to be removed first."
    }
}

Write-Host "Done. In uHost use the binding  *:${Port}:$HostName  and open $url. Undo: .\Set-UHostLocalHostName.ps1 -HostName $HostName -Port $Port -User $User -Remove"
