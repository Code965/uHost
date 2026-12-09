<#
.SYNOPSIS
    Removes the uHost isolation lab account created by New-UHostLabIdentity.ps1 (account, profile, DPAPI store).

.DESCRIPTION
    LABORATORY ONLY (authorized VM). Requires administrator rights and confirmation.
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{2,19}$')]
    [string] $UserName = 'uhost-lab'
)

$ErrorActionPreference = 'Stop'
$store = Join-Path $env:LOCALAPPDATA 'UrbiStat\uHost-lab\lab-identity.json'
$user = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
if ($user -and $user.Description -notlike 'uHost isolation lab*') {
    throw "'$UserName' was not created by New-UHostLabIdentity.ps1 (description mismatch): not removed."
}

if ($user -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Remove local lab user '$UserName' and its profile")) {
    $sid = $user.SID.Value
    Remove-LocalUser -SID $sid
    Get-CimInstance -ClassName Win32_UserProfile | Where-Object { $_.SID -eq $sid } | Remove-CimInstance
    Write-Host "Removed '$UserName' ($sid)."
}

if ((Test-Path $store) -and $PSCmdlet.ShouldProcess($store, 'Delete the DPAPI-protected lab secret')) {
    Remove-Item -LiteralPath $store -Force
}
