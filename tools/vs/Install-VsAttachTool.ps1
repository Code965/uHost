<#
.SYNOPSIS
    Installs the "Aggancia tutti" Visual Studio external tool (F1): attaches the debugger to every running IIS Express site.

.DESCRIPTION
    Copies Attach-IisExpressSite.ps1 to %USERPROFILE%\Documents\uHost and writes uHost-AttachTool.vssettings next to it.
    Import that file in Visual Studio (Tools > Import and Export Settings > Import selected environment settings) to get:
      - External tool "Aggancia tutti": powershell.exe -STA -NoProfile -ExecutionPolicy Bypass -File "...\Attach-IisExpressSite.ps1" -Site All
      - Keyboard shortcut F1 -> Tools.ExternalCommand1 (the first external tool; adjust the number if you already have others).
    Only the current user's Documents folder is written; nothing is registered or elevated.

.PARAMETER Shortcut
    Keyboard shortcut for the tool (default F1).
#>
[CmdletBinding()]
param(
    [string] $Shortcut = 'F1'
)

$ErrorActionPreference = 'Stop'
$documents = [Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
$target = Join-Path $documents 'uHost'
New-Item -ItemType Directory -Force -Path $target | Out-Null

$script = Join-Path $target 'Attach-IisExpressSite.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Attach-IisExpressSite.ps1') -Destination $script -Force

$powershell = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
$arguments = [System.Security.SecurityElement]::Escape("-STA -NoProfile -ExecutionPolicy Bypass -File `"$script`" -Site All")
$shortcutXml = [System.Security.SecurityElement]::Escape($Shortcut)

$settings = @"
<UserSettings>
  <ApplicationIdentity version="18.0"/>
  <ToolsOptions/>
  <Category name="Environment_Group" RegisteredName="Environment_Group">
    <Category name="Environment_ExternalTools" Category="{E8FAE9E8-FBA2-4474-B134-AB0FFCFB291D}" Package="{DA9FB551-C724-11d0-AE1F-00A0C90FFFC3}" RegisteredName="Environment_ExternalTools" PackageName="CVsShellPackage">
      <ExternalTools>
        <UserCreatedTool>
          <Arguments>$arguments</Arguments>
          <CloseOnExit>true</CloseOnExit>
          <Command>$powershell</Command>
          <Index>0</Index>
          <InitialDirectory></InitialDirectory>
          <IsGUIapp>false</IsGUIapp>
          <NameID>0</NameID>
          <Package>{00000000-0000-0000-0000-000000000000}</Package>
          <PromptForArguments>false</PromptForArguments>
          <SaveAllDocs>true</SaveAllDocs>
          <Title>Aggancia tutti</Title>
          <Unicode>false</Unicode>
          <UseOutputWindow>true</UseOutputWindow>
          <UseTaskList>false</UseTaskList>
        </UserCreatedTool>
      </ExternalTools>
    </Category>
    <Category name="Environment_KeyBindings" Category="{F09035F1-80D2-4312-8EC4-4D354A4BCB4C}" Package="{DA9FB551-C724-11d0-AE1F-00A0C90FFFC3}" RegisteredName="Environment_KeyBindings" PackageName="Visual Studio Environment Package">
      <Version>18.0.0.0</Version>
      <KeyboardShortcuts>
        <UserShortcuts>
          <Shortcut Command="Tools.ExternalCommand1" Scope="Global">$shortcutXml</Shortcut>
        </UserShortcuts>
      </KeyboardShortcuts>
    </Category>
  </Category>
</UserSettings>
"@

$settingsFile = Join-Path $target 'uHost-AttachTool.vssettings'
[System.IO.File]::WriteAllText($settingsFile, $settings, (New-Object System.Text.UTF8Encoding $false))

Write-Host "Script:        $script"
Write-Host "VS settings:   $settingsFile"
Write-Host "Visual Studio: Tools > Import and Export Settings > Import selected environment settings > $settingsFile"
Write-Host "               (External Tools + keyboard shortcut $Shortcut). Then press $Shortcut with the solution open."
