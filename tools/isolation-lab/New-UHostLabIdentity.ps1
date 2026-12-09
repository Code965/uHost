<#
.SYNOPSIS
    Creates the dedicated local account used by the uHost isolation lab (DedicatedIdentityTests).

.DESCRIPTION
    LABORATORY ONLY. Run in an authorized, disposable Windows VM, never on a developer workstation or a domain-joined
    production machine. It changes the system (creates a local account) and therefore requires administrator rights
    and explicit confirmation. Undo with Remove-UHostLabIdentity.ps1.

    - Creates a standard local user (member of Users only) with a random 32-character password.
    - Stores the password protected with DPAPI (CurrentUser of the person running the script) in
      %LOCALAPPDATA%\UrbiStat\uHost-lab\lab-identity.json. The password is never displayed or logged.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\isolation-lab\New-UHostLabIdentity.ps1 -WhatIf
    powershell -ExecutionPolicy Bypass -File tools\isolation-lab\New-UHostLabIdentity.ps1
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{2,19}$')]
    [string] $UserName = 'uhost-lab'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

$store = Join-Path $env:LOCALAPPDATA 'UrbiStat\uHost-lab\lab-identity.json'
if (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue) {
    throw "The local user '$UserName' already exists. Remove it first with Remove-UHostLabIdentity.ps1."
}

if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Create local lab user '$UserName' (member of Users)")) {
    return
}

# Random password satisfying complexity rules; kept only in memory and in the DPAPI-protected store.
$bytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$plain = 'Aa1!' + [Convert]::ToBase64String($bytes)
$secure = ConvertTo-SecureString -String $plain -AsPlainText -Force

$user = New-LocalUser -Name $UserName -Password $secure -Description 'uHost isolation lab (temporary, remove after use)' `
    -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires
Add-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-545') -Member $user

$protected = [System.Security.Cryptography.ProtectedData]::Protect(
    [System.Text.Encoding]::Unicode.GetBytes($plain), $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
$plain = $null
New-Item -ItemType Directory -Force -Path (Split-Path $store) | Out-Null
[pscustomobject]@{
    UserName          = $UserName
    Sid               = $user.SID.Value
    ProtectedPassword = [Convert]::ToBase64String($protected)
    CreatedUtc        = (Get-Date).ToUniversalTime().ToString('o')
} | ConvertTo-Json | Set-Content -Path $store -Encoding UTF8

Write-Host "Created local lab user '$UserName' ($($user.SID.Value)). Secret stored with DPAPI in $store."
Write-Host "Run: dotnet test UrbiStat.uHost.OsEnforcementTests -c Release --filter FullyQualifiedName~DedicatedIdentity"
Write-Host "Undo: tools\isolation-lab\Remove-UHostLabIdentity.ps1 -UserName $UserName"
