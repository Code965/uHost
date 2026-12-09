<#
.SYNOPSIS
    Installs the uHost enterprise policy in %ProgramData%\UrbiStat\uHost with an ACL that standard users cannot change.

.DESCRIPTION
    uHost only honours policy.json when the file and its folder are NOT writable by non-administrators
    (SecurityPolicyLoader rejects it otherwise and falls back to secure defaults). This script creates the folder with:

        SYSTEM, Administrators   Full control
        Users                    Read & Execute

    and copies the given policy file. REVERSIBLE: the previous policy (if any) and the previous folder SDDL are saved
    in %ProgramData%\UrbiStat\uHost-hardening-backup\ and -Undo restores them (or removes what was created).
    Requires administrator rights; IT normally deploys the same result with GPO/Intune.

.EXAMPLE
    .\Set-UHostPolicyProtection.ps1 -PolicyFile .\policy.json -WhatIf
    .\Set-UHostPolicyProtection.ps1 -Undo
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Apply')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Apply')]
    [string] $PolicyFile,

    [Parameter(Mandatory = $true, ParameterSetName = 'Undo')]
    [switch] $Undo
)

$ErrorActionPreference = 'Stop'
$target = Join-Path $env:ProgramData 'UrbiStat\uHost'
$policy = Join-Path $target 'policy.json'
$backup = Join-Path $env:ProgramData 'UrbiStat\uHost-hardening-backup'

if ($Undo) {
    if (-not (Test-Path $backup)) {
        throw "No backup found in $backup."
    }

    if ($PSCmdlet.ShouldProcess($target, 'Restore the previous policy and folder ACL')) {
        $removeParent = Test-Path (Join-Path $backup 'created-parent.flag')
        if (Test-Path (Join-Path $backup 'created.flag')) {
            Remove-Item -LiteralPath $target -Recurse -Force
        }
        else {
            if (Test-Path (Join-Path $backup 'policy.json')) {
                Copy-Item -LiteralPath (Join-Path $backup 'policy.json') -Destination $policy -Force
            }
            elseif (Test-Path $policy) {
                Remove-Item -LiteralPath $policy -Force
            }

            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetSecurityDescriptorSddlForm((Get-Content -LiteralPath (Join-Path $backup 'folder.sddl') -Raw).Trim(), 'Access')
            (Get-Item -LiteralPath $target).SetAccessControl($acl)
        }

        Remove-Item -LiteralPath $backup -Recurse -Force
        $parent = Join-Path $env:ProgramData 'UrbiStat'
        if ($removeParent -and -not (Get-ChildItem -LiteralPath $parent -Force)) {
            Remove-Item -LiteralPath $parent -Force
        }

        Write-Host 'Previous state restored.'
    }

    return
}

# Validate the policy document before installing it (JSON, Security section).
$document = Get-Content -LiteralPath $PolicyFile -Raw | ConvertFrom-Json
if (-not $document.Security) {
    throw 'The policy file has no "Security" section.'
}

# uHost trusts the policy only if every folder below %ProgramData% is owned by SYSTEM/Administrators/TrustedInstaller.
# A pre-existing UrbiStat folder owned by someone else (possible squatting by a standard user) is not silently reused.
$parent = Join-Path $env:ProgramData 'UrbiStat'
$trustedOwners = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
foreach ($existing in @($parent, $target) | Where-Object { Test-Path -LiteralPath $_ }) {
    $owner = (Get-Acl -LiteralPath $existing).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($trustedOwners -notcontains $owner) {
        throw "$existing already exists and is owned by $owner, not by an administrative principal. Investigate (possible tampering), remove it, then run this script again."
    }
}

if (-not $PSCmdlet.ShouldProcess($policy, 'Install the enterprise policy (SYSTEM/Administrators full, Users read)')) {
    return
}

$createdParent = $false
if (-not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent | Out-Null
    $parentAcl = New-Object System.Security.AccessControl.DirectorySecurity
    $parentAcl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
        $parentAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($rule[0])), $rule[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }

    $parentAcl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    (Get-Item -LiteralPath $parent).SetAccessControl($parentAcl)
    $createdParent = $true
}

New-Item -ItemType Directory -Force -Path $backup | Out-Null
if (Test-Path $target) {
    Set-Content -LiteralPath (Join-Path $backup 'folder.sddl') -Value (Get-Acl -LiteralPath $target).GetSecurityDescriptorSddlForm('Access') -Encoding ASCII
    if (Test-Path $policy) {
        Copy-Item -LiteralPath $policy -Destination (Join-Path $backup 'policy.json')
    }
}
else {
    New-Item -ItemType Directory -Path $target | Out-Null
    Set-Content -LiteralPath (Join-Path $backup 'created.flag') -Value 'created by Set-UHostPolicyProtection.ps1'
}

if ($createdParent) {
    Set-Content -LiteralPath (Join-Path $backup 'created-parent.flag') -Value $parent
}

$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
foreach ($rule in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($rule[0])
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $rule[1], $inherit, 'None', 'Allow')))
}

$acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
(Get-Item -LiteralPath $target).SetAccessControl($acl)
Copy-Item -LiteralPath $PolicyFile -Destination $policy -Force
Write-Host "Policy installed in $policy. Undo: .\Set-UHostPolicyProtection.ps1 -Undo"
