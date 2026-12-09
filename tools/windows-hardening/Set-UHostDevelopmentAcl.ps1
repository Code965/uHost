<#
.SYNOPSIS
    Tightens (or restores) the NTFS ACL of a development root such as C:\Development.

.DESCRIPTION
    Folders created at the root of a drive inherit "Authenticated Users: Modify" and "Users: Read & Execute". Then
    every process of every local user - and a restricted-token IIS Express, whose restricting SIDs include
    Authenticated Users/Users - can read the repositories. This script replaces the DACL with an explicit, protected one:

        owner (the developer)  Full control
        SYSTEM                 Full control
        Administrators         Full control
        -Group (optional)      Modify       (for example a "uHost Developers" group)

    REVERSIBLE: the previous security descriptor (SDDL) is saved first in
    %LOCALAPPDATA%\UrbiStat\uHost-hardening\acl-backups\ and -Undo restores it.
    Changing ACLs is a system change: run it only with authorization (CLAUDE.md), ideally first in a VM, and with
    -WhatIf to preview. No administrator rights are needed if you own the folder.

.EXAMPLE
    .\Set-UHostDevelopmentAcl.ps1 -Path C:\Development -WhatIf
    .\Set-UHostDevelopmentAcl.ps1 -Path C:\Development
    .\Set-UHostDevelopmentAcl.ps1 -Path C:\Development -Undo
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [string] $Path,

    [string] $Group,

    [switch] $Undo
)

$ErrorActionPreference = 'Stop'
# Get-Item returns the long path (no 8.3 short names), so the location checks below compare like with like.
$full = (Get-Item -LiteralPath $Path).FullName.TrimEnd('\')
if ($full.Length -le 3) {
    throw 'Refusing to change the ACL of a drive root.'
}

$userProfile = (Get-Item -LiteralPath $env:USERPROFILE).FullName
$profileRoot = Split-Path $userProfile
$isSystem = $full.StartsWith($env:windir, [StringComparison]::OrdinalIgnoreCase) -or
    $full.StartsWith($env:ProgramFiles, [StringComparison]::OrdinalIgnoreCase) -or
    $full.StartsWith(${env:ProgramFiles(x86)}, [StringComparison]::OrdinalIgnoreCase) -or
    $full.StartsWith($env:ProgramData, [StringComparison]::OrdinalIgnoreCase)
$isOtherProfile = $full.StartsWith($profileRoot, [StringComparison]::OrdinalIgnoreCase) -and
    -not $full.StartsWith($userProfile, [StringComparison]::OrdinalIgnoreCase)
if ($isSystem -or $isOtherProfile) {
    throw "Refusing to change the ACL of a system location or another user's profile: $full"
}

$backupDir = Join-Path $env:LOCALAPPDATA 'UrbiStat\uHost-hardening\acl-backups'
$backupFile = Join-Path $backupDir (([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($full.ToLowerInvariant()))).Replace('/', '_').Replace('+', '-') + '.sddl')

if ($Undo) {
    if (-not (Test-Path $backupFile)) {
        throw "No backup found for $full ($backupFile)."
    }

    $sddl = Get-Content -LiteralPath $backupFile -Raw
    if ($PSCmdlet.ShouldProcess($full, 'Restore the saved security descriptor')) {
        # Only the DACL is written (Get-Acl/Set-Acl would also rewrite the SACL, which needs SeSecurityPrivilege).
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm($sddl.Trim(), 'Access')
        (Get-Item -LiteralPath $full).SetAccessControl($acl)
        Remove-Item -LiteralPath $backupFile
        Write-Host "Restored the previous ACL of $full."
    }

    return
}

$current = Get-Acl -LiteralPath $full
$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$none = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow
foreach ($sid in @($owner, (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, $none, $allow)))
}

if ($Group) {
    $groupSid = (New-Object System.Security.Principal.NTAccount($Group)).Translate([System.Security.Principal.SecurityIdentifier])
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($groupSid, 'Modify', $inherit, $none, $allow)))
}

Write-Host "Current ACL of ${full}:"
$current.Access | Format-Table IdentityReference, FileSystemRights, IsInherited -AutoSize | Out-String | Write-Host
if ($PSCmdlet.ShouldProcess($full, 'Replace the DACL with owner/SYSTEM/Administrators' + $(if ($Group) { "/$Group" } else { '' }) + ' (protected, inherited by children)')) {
    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    Set-Content -LiteralPath $backupFile -Value $current.GetSecurityDescriptorSddlForm('Access') -Encoding ASCII
    (Get-Item -LiteralPath $full).SetAccessControl($acl)
    Write-Host "ACL tightened. Backup: $backupFile. Undo: .\Set-UHostDevelopmentAcl.ps1 -Path `"$full`" -Undo"
}
