<#
.SYNOPSIS
    Adds (or removes) Windows Firewall rules that block outbound connections of uHost.exe and its privileged helper.

.DESCRIPTION
    uHost needs no network (NetworkPolicy is an application control; this is the OS-enforced counterpart). The rules
    apply ONLY to the uHost executables: IIS Express and the hosted web application are not affected (they may
    legitimately reach databases and corporate services). Loopback traffic is not filtered by Windows Firewall.

    REVERSIBLE: every rule is created in the group "uHost" and -Remove deletes exactly that group.
    Requires administrator rights and IT authorization; IT normally deploys the same rules with GPO/Intune.

.EXAMPLE
    .\Set-UHostFirewallRules.ps1 -WhatIf
    .\Set-UHostFirewallRules.ps1
    .\Set-UHostFirewallRules.ps1 -Remove
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $InstallDirectory = (Join-Path $env:ProgramFiles 'uHost'),

    [switch] $Remove
)

$ErrorActionPreference = 'Stop'
$group = 'uHost'

if ($Remove) {
    $existing = Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue
    if ($existing -and $PSCmdlet.ShouldProcess($group, "Remove $(@($existing).Count) firewall rule(s)")) {
        $existing | Remove-NetFirewallRule
        Write-Host "Removed the firewall rules of group '$group'."
    }

    return
}

foreach ($name in 'uHost.exe', 'CertificateInstaller.exe') {
    $program = Join-Path $InstallDirectory $name
    if (-not (Test-Path -LiteralPath $program)) {
        Write-Warning "$program not found: rule not created."
        continue
    }

    if ($PSCmdlet.ShouldProcess($program, 'Block all outbound connections (all profiles)')) {
        New-NetFirewallRule -DisplayName "uHost - block outbound ($name)" -Group $group -Direction Outbound -Action Block `
            -Program $program -Profile Any -Description 'uHost works offline; IIS Express and hosted apps are not affected.' | Out-Null
    }
}

Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Format-Table DisplayName, Direction, Action, Enabled -AutoSize
