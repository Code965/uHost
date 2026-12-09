<#
.SYNOPSIS
    Attaches the Visual Studio debugger to the IIS Express process of a site, or of all sites (-Site All).

.DESCRIPTION
    Replaces "Debug > Attach to Process" for sites that are already running (started by the Windows Startup
    shortcuts or by uHost). It finds the iisexpress.exe of the site (/site:Name or /siteid:N), starts it through its
    Startup shortcut when it is not running, then asks Visual Studio (DTE automation through Visual Studio's own
    EnvDTE assemblies, no extension needed) to attach the managed .NET Framework 4.x debugger. With -Site All it
    attaches to every site that has a Startup shortcut or is running. Designed to be registered as an External Tool
    bound to a key: it attaches the Visual Studio instance that launched it.
    Reads only process information; changes nothing on the system.

.EXAMPLE
    powershell -STA -NoProfile -ExecutionPolicy Bypass -File Attach-IisExpressSite.ps1 -Site All
#>
[CmdletBinding()]
param(
    # Site name as in applicationhost.config, or All.
    [string] $Site = 'uGeo',

    # Only report what would be attached; starts nothing.
    [switch] $WhatIf
)

$ErrorActionPreference = 'Stop'
$managedV4 = '{FB0D4648-F776-4980-95F8-BB7F36EBC1EE}' # "Managed (.NET Framework 4.x)" engine, language independent
$startupFolder = [Environment]::GetFolderPath('Startup')

# Program Files from the known-folder API (not from environment variables the caller controls). Only executables
# installed there (by an administrator) are trusted: Visual Studio, whose interop DLLs are loaded into this process,
# and IIS Express, which a Startup shortcut may start.
$programFilesRoots = @(
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles),
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
) | Where-Object { -not [string]::IsNullOrEmpty($_) } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique

function Test-UnderProgramFiles([string] $path) {
    if ([string]::IsNullOrEmpty($path)) {
        return $false
    }

    try {
        $full = [System.IO.Path]::GetFullPath($path)
    }
    catch {
        return $false
    }

    foreach ($root in $programFilesRoots) {
        if ($full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }

    return $false
}

# A site name is used to build the Startup shortcut path: no path separators, no '..', no wildcard or invalid characters.
function Test-SiteName([string] $name) {
    return -not [string]::IsNullOrWhiteSpace($name) -and $name.IndexOfAny([char[]]'\/:*?"<>|') -lt 0 -and -not $name.Contains('..')
}

# The Startup shortcut must point to iisexpress.exe of the IIS Express installed in Program Files, nothing else.
function Test-IisExpressShortcut([string] $path) {
    $shell = New-Object -ComObject WScript.Shell
    try {
        $target = $shell.CreateShortcut($path).TargetPath
    }
    finally {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }

    if ([string]::IsNullOrEmpty($target)) {
        return $false
    }

    try {
        $full = [System.IO.Path]::GetFullPath($target)
    }
    catch {
        return $false
    }

    foreach ($root in $programFilesRoots) {
        if ([string]::Equals($full, (Join-Path $root 'IIS Express\iisexpress.exe'), [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }

    return $false
}

if ($Site -ne 'All' -and -not (Test-SiteName $Site)) {
    Write-Host "Nome sito non valido: '$Site'. Usa All oppure un nome senza \ / .. : * ? `" < > |"
    exit 1
}

# 1. The IIS Express process of a site (ignore the instances that Visual Studio started for its own projects).
#    The Startup shortcuts start sites by name (/site:Name), uHost by id (/siteid:N): both are recognized.
function Get-SiteName([string] $commandLine) {
    if ($commandLine -match '/site:"?([^"\s]+)"?') {
        return $Matches[1]
    }

    if ($commandLine -match '/siteid:(\d+)') {
        $id = $Matches[1]
        if ($commandLine -match '/config:"([^"]+)"' -and (Test-Path -LiteralPath $Matches[1])) {
            $settings = New-Object System.Xml.XmlReaderSettings
            $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $reader = [System.Xml.XmlReader]::Create($Matches[1], $settings)
            try {
                $xml = New-Object System.Xml.XmlDocument
                $xml.Load($reader)
                $node = $xml.SelectSingleNode("/configuration/system.applicationHost/sites/site[@id='$id']")
                if ($node -ne $null) {
                    return $node.GetAttribute('name')
                }
            }
            finally {
                $reader.Dispose()
            }
        }
    }

    return $null
}

function Find-SiteProcesses([string] $name) {
    @(Get-CimInstance Win32_Process -Filter "Name='iisexpress.exe'" | Where-Object {
            $_.CommandLine -notmatch '\\\.vs\\' -and (Test-UnderProgramFiles $_.ExecutablePath) -and (Get-SiteName $_.CommandLine) -eq $name
        })
}

# 2. The sites: one, or with All every site that has a Startup shortcut or is running.
if ($Site -eq 'All') {
    $sites = @(Get-ChildItem -LiteralPath $startupFolder -Filter 'IIS Express - *.lnk' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.BaseName.Substring('IIS Express - '.Length) })
    $sites += @(Get-CimInstance Win32_Process -Filter "Name='iisexpress.exe'" |
            Where-Object { $_.CommandLine -notmatch '\\\.vs\\' -and (Test-UnderProgramFiles $_.ExecutablePath) } |
            ForEach-Object { Get-SiteName $_.CommandLine } | Where-Object { $_ })
    $sites = @($sites | Where-Object { Test-SiteName $_ } | Sort-Object -Unique)
    if ($sites.Count -eq 0) {
        Write-Host "Nessun sito IIS Express trovato (ne' acceso ne' in Esecuzione automatica)."
        exit 1
    }
}
else {
    $sites = @($Site)
}

# 3. Visual Studio: the instance that launched this tool (parent process), otherwise any running one.
#    Only a devenv.exe installed under Program Files is trusted: its PublicAssemblies are loaded into this process.
$parent = [int](Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
$devenv = Get-CimInstance Win32_Process -Filter "ProcessId=$parent" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq 'devenv.exe' -and (Test-UnderProgramFiles $_.ExecutablePath) } | Select-Object -First 1
if ($devenv -eq $null) {
    $devenv = Get-CimInstance Win32_Process -Filter "Name='devenv.exe'" -ErrorAction SilentlyContinue |
        Where-Object { Test-UnderProgramFiles $_.ExecutablePath } | Select-Object -First 1
}

if ($devenv -eq $null) {
    if (@(Get-Process devenv -ErrorAction SilentlyContinue).Count -gt 0) {
        Write-Host "Visual Studio e' in esecuzione ma non da Program Files: non viene usato."
    }
    else {
        Write-Host "Visual Studio non e' in esecuzione."
    }

    exit 1
}

$publicAssemblies = Join-Path (Split-Path $devenv.ExecutablePath) 'PublicAssemblies'
# Visual Studio 2022+/2026 forward the EnvDTE types to Microsoft.VisualStudio.Interop.dll.
$references = @('envdte.dll', 'envdte80.dll', 'Microsoft.VisualStudio.Interop.dll') |
    ForEach-Object { Join-Path $publicAssemblies $_ } | Where-Object { Test-Path $_ }
foreach ($reference in $references) {
    [void][System.Reflection.Assembly]::LoadFrom($reference)
}
Add-Type -ReferencedAssemblies $references -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

// Visual Studio rejects automation calls while it is busy or a modal dialog is open (RPC_E_CALL_REJECTED):
// the standard OLE message filter retries them for a while instead of failing immediately.
[ComImport, Guid("00000016-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IOleMessageFilter
{
    [PreserveSig] int HandleInComingCall(int callType, IntPtr caller, int tickCount, IntPtr interfaceInfo);
    [PreserveSig] int RetryRejectedCall(IntPtr callee, int tickCount, int rejectType);
    [PreserveSig] int MessagePending(IntPtr callee, int tickCount, int pendingType);
}

class RetryFilter : IOleMessageFilter
{
    public int HandleInComingCall(int callType, IntPtr caller, int tickCount, IntPtr interfaceInfo) { return 0; }
    public int RetryRejectedCall(IntPtr callee, int tickCount, int rejectType) { return rejectType == 2 && tickCount < 15000 ? 200 : -1; }
    public int MessagePending(IntPtr callee, int tickCount, int pendingType) { return 2; }
}

public static class VisualStudioAttach
{
    [DllImport("ole32.dll")] private static extern int CoRegisterMessageFilter(IOleMessageFilter filter, out IOleMessageFilter previous);
    [DllImport("ole32.dll")] private static extern int GetRunningObjectTable(int reserved, out IRunningObjectTable rot);
    [DllImport("ole32.dll")] private static extern int CreateBindCtx(int reserved, out IBindCtx ctx);

    // Attaches the Visual Studio whose devenv.exe has the given PID (the one that launched the tool) or, when that one
    // is not found, the first instance. Returns its solution path, or null when no instance sees the process.
    public static string Attach(int processId, string engine, bool whatIf, int preferredDevenvId)
    {
        IOleMessageFilter previous;
        CoRegisterMessageFilter(new RetryFilter(), out previous);
        try
        {
            foreach (EnvDTE.DTE dte in Instances(preferredDevenvId))
            {
                var debugger = (EnvDTE80.Debugger2)dte.Debugger;
                foreach (EnvDTE80.Process2 process in debugger.LocalProcesses)
                {
                    if (process.ProcessID == processId)
                    {
                        if (!whatIf)
                        {
                            process.Attach2(engine);
                        }

                        return dte.Solution.FullName;
                    }
                }
            }

            return null;
        }
        finally
        {
            IOleMessageFilter ignored;
            CoRegisterMessageFilter(previous, out ignored);
        }
    }

    private static List<EnvDTE.DTE> Instances(int preferredDevenvId)
    {
        var result = new List<EnvDTE.DTE>();
        IRunningObjectTable rot; IEnumMoniker monikers; IBindCtx ctx;
        GetRunningObjectTable(0, out rot); rot.EnumRunning(out monikers); CreateBindCtx(0, out ctx);
        var one = new IMoniker[1];
        while (monikers.Next(1, one, IntPtr.Zero) == 0)
        {
            string name; one[0].GetDisplayName(ctx, null, out name);
            if (!name.StartsWith("!VisualStudio.DTE.", StringComparison.Ordinal))
            {
                continue;
            }

            object instance; rot.GetObject(one[0], out instance);
            if (name.EndsWith(":" + preferredDevenvId, StringComparison.Ordinal))
            {
                result.Insert(0, (EnvDTE.DTE)instance);
            }
            else
            {
                result.Add((EnvDTE.DTE)instance);
            }
        }

        return result;
    }
}
'@

# 4. Each site: start it when needed, then attach.
$failures = 0
foreach ($name in $sites) {
    $candidates = Find-SiteProcesses $name
    if ($candidates.Count -eq 0) {
        # Not running (for example closed together with a Visual Studio that was attached to it): start it with the
        # same Startup shortcut used at logon, then wait for it.
        $shortcut = Join-Path $startupFolder "IIS Express - $name.lnk"
        if ($WhatIf -or -not (Test-Path -LiteralPath $shortcut)) {
            Write-Host "[$name] IIS Express non e' acceso. Avvialo (Esecuzione automatica o uHost) e riprova."
            $failures++
            continue
        }

        if (-not (Test-IisExpressShortcut $shortcut)) {
            Write-Host "[$name] Il collegamento $shortcut non punta a iisexpress.exe in Program Files\IIS Express: non lo avvio."
            $failures++
            continue
        }

        Write-Host "[$name] IIS Express non e' acceso: lo avvio..."
        Start-Process -FilePath $shortcut
        for ($i = 0; $i -lt 30 -and $candidates.Count -eq 0; $i++) {
            Start-Sleep -Seconds 1
            $candidates = Find-SiteProcesses $name
        }

        if ($candidates.Count -eq 0) {
            Write-Host "[$name] IIS Express non si e' avviato. Controlla che la porta non sia occupata."
            $failures++
            continue
        }
    }

    $target = $candidates | Sort-Object CreationDate | Select-Object -Last 1
    try {
        $solution = [VisualStudioAttach]::Attach([int]$target.ProcessId, $managedV4, [bool]$WhatIf, [int]$devenv.ProcessId)
    }
    catch {
        if ($_.Exception.ToString() -match '0x8971001E|already being debugged|gia.* debug') {
            Write-Host "[$name] Il debugger e' gia' agganciato (PID $($target.ProcessId))."
            continue
        }

        Write-Host "[$name] Aggancio non riuscito: $($_.Exception.GetBaseException().Message)"
        $failures++
        continue
    }

    if ($solution -eq $null) {
        Write-Host "[$name] Nessuna istanza di Visual Studio vede il processo $($target.ProcessId)."
        $failures++
    }
    elseif ($WhatIf) {
        Write-Host "[$name] Visual Studio ($solution) si aggancerebbe al PID $($target.ProcessId)."
    }
    else {
        Write-Host "[$name] Debugger agganciato (PID $($target.ProcessId))."
    }
}

if ($failures -gt 0) {
    exit 1
}
