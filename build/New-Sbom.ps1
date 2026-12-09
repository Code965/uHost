<#
.SYNOPSIS
    Generates a CycloneDX 1.5 JSON SBOM for uHost from the resolved NuGet graph and vendored binaries.
.DESCRIPTION
    Uses only "dotnet list package --include-transitive --format json" (no third-party SBOM tool is downloaded).
    Vendored DLL/EXE files under lib/ are listed with their SHA-256 and flagged as "provenance not verified".
    Read-only with respect to the repository: writes only the output file.
#>
[CmdletBinding()]
param(
    [string] $Project = '',
    [string] $Output = '',
    [string] $Version = '1.0.0'
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 does not set $PSScriptRoot inside param() defaults.
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Resolve-Path (Join-Path $here '..')
if (-not $Project) { $Project = Join-Path $root 'JexusManager\JexusManager.csproj' }
if (-not $Output) { $Output = Join-Path $root "artifacts\sbom\uHost-$Version.cdx.json" }
New-Item -ItemType Directory -Force -Path (Split-Path $Output) | Out-Null

$json = & dotnet list $Project package --include-transitive --format json 2>$null | Out-String
if ($LASTEXITCODE -ne 0) { throw "dotnet list package failed ($LASTEXITCODE)" }
$graph = $json | ConvertFrom-Json

$components = [ordered]@{}
foreach ($p in $graph.projects) {
    foreach ($fw in $p.frameworks) {
        foreach ($pkg in @($fw.topLevelPackages) + @($fw.transitivePackages)) {
            if ($null -eq $pkg) { continue }
            $v = if ($pkg.resolvedVersion) { $pkg.resolvedVersion } else { $pkg.requestedVersion }
            $key = "$($pkg.id)@$v"
            if (-not $components.Contains($key)) {
                $components[$key] = [ordered]@{
                    type      = 'library'
                    'bom-ref' = "pkg:nuget/$($pkg.id)@$v"
                    name      = $pkg.id
                    version   = $v
                    purl      = "pkg:nuget/$($pkg.id)@$v"
                    scope     = 'required'
                }
            }
        }
    }
}

foreach ($file in Get-ChildItem (Join-Path $root 'lib') -File -Include *.dll, *.exe -Recurse) {
    $hash = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $rel = $file.FullName.Substring($root.Path.Length + 1)
    $components["file:$rel"] = [ordered]@{
        type       = 'file'
        'bom-ref'  = "file:$rel"
        name       = $rel
        hashes     = @(@{ alg = 'SHA-256'; content = $hash })
        properties = @(@{ name = 'uhost:provenance'; value = 'vendored binary, provenance not verified (see DEPENDENCY_AUDIT.md)' })
    }
}

$commit = (& git -C $root rev-parse HEAD 2>$null)
$bom = [ordered]@{
    bomFormat    = 'CycloneDX'
    specVersion  = '1.5'
    serialNumber = "urn:uuid:$([guid]::NewGuid())"
    version      = 1
    metadata     = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        tools     = @(@{ vendor = 'uHost'; name = 'build/New-Sbom.ps1'; version = $Version })
        component = [ordered]@{
            type       = 'application'
            'bom-ref'  = "uhost@$Version"
            name       = 'uHost'
            version    = $Version
            supplier   = @{ name = 'uHost' }
            licenses   = @(@{ license = @{ id = 'MIT' } })
            properties = @(
                @{ name = 'uhost:upstream'; value = 'https://github.com/jexuswebserver/JexusManager' },
                @{ name = 'uhost:commit'; value = "$commit" })
        }
    }
    components   = @($components.Values)
}

$bom | ConvertTo-Json -Depth 10 | Set-Content -Path $Output -Encoding utf8
Write-Host "SBOM: $Output ($($components.Count) components)"
