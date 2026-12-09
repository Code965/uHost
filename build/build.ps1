<#
.SYNOPSIS
    Repeatable uHost build: locked restore, Release build, tests, publish, SBOM, SHA-256, ZIP and (optionally) MSI.
.DESCRIPTION
    Replaces the upstream dist.*.bat / release.ps1 chain, which downloaded .NET release metadata at build time,
    installed the VSSetup module from the PowerShell Gallery and referenced a no longer existing JexusManager.sln.
    This script downloads nothing except NuGet packages pinned by packages.lock.json from the single mapped source.
    It never signs, never pushes and never installs anything on the machine.
.EXAMPLE
    pwsh -File build/build.ps1                       # build + unit/security tests + package (ZIP)
    pwsh -File build/build.ps1 -IntegrationTests     # also run the IIS Express end-to-end tests
    pwsh -File build/build.ps1 -Msi                  # also build the MSI (WiX v5 SDK from NuGet)
#>
[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [string] $Runtime = 'win-x64',
    [switch] $IntegrationTests,
    [switch] $Msi,
    [switch] $SkipTests,
    # Product version (MAJOR.MINOR.PATCH); default from Directory.Build.props. Used by the release workflow (tag vX.Y.Z).
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string] $Version = '1.0.0'
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$version = $Version
$versionProperties = @("-p:Version=$version", "-p:InformationalVersion=$version")
$artifacts = Join-Path $root 'artifacts'
$publish = Join-Path $artifacts "publish\uHost-$version-$Runtime"
$results = Join-Path $artifacts 'test-results'

function Invoke-Step([string] $name, [scriptblock] $block) {
    Write-Host "==> $name" -ForegroundColor Cyan
    & $block
    if ($LASTEXITCODE -ne 0) { throw "$name failed (exit code $LASTEXITCODE)" }
}

Push-Location $root
try {
    Remove-Item $artifacts -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $publish, $results | Out-Null

    Invoke-Step 'Restore (locked)' { dotnet restore JexusManager.slnx --locked-mode }
    Invoke-Step 'Build' { dotnet build JexusManager.slnx -c $Configuration --no-restore -nologo @versionProperties }

    if (-not $SkipTests) {
        Invoke-Step 'Security unit tests' { dotnet test UrbiStat.uHost.Security.Tests -c $Configuration --no-build --logger "trx;LogFileName=security.trx" --results-directory $results }
        # Upstream suites: known pre-existing failures are documented in docs/testing/TESTING_GUIDE.md (baseline comparison).
        dotnet test Tests -c $Configuration --no-build --logger "trx;LogFileName=upstream-tests.trx" --results-directory $results
        dotnet test Tests.JexusManager -c $Configuration --no-build --logger "trx;LogFileName=upstream-jexusmanager.trx" --results-directory $results
        Invoke-Step 'No new upstream test failures' { & (Join-Path $PSScriptRoot 'Assert-NoNewTestFailures.ps1') -TrxFiles (Join-Path $results 'upstream-tests.trx'), (Join-Path $results 'upstream-jexusmanager.trx') }
        if ($IntegrationTests) {
            Invoke-Step 'IIS Express end-to-end tests' { dotnet test UrbiStat.uHost.IntegrationTests -c $Configuration --no-build --logger "trx;LogFileName=integration.trx" --results-directory $results }
            # Windows-enforced isolation (restricted token, Low IL, AppContainer, Job Objects) on %TEMP% canaries.
            # The dedicated-identity tests are reported as Skipped unless a lab identity was provisioned in a VM.
            Invoke-Step 'Operating system enforcement tests' { dotnet test UrbiStat.uHost.OsEnforcementTests -c $Configuration --no-build --logger "trx;LogFileName=os-enforcement.trx" --results-directory $results }
        }
    }

    # Framework-dependent publish (ADR-0006): the .NET Desktop Runtime 10 is serviced centrally by Microsoft Update/IT.
    # No -r: a portable, framework-dependent publish keeps every project on the locked (RID-independent) graph;
    # the apphost (uHost.exe) is x64 because the build agent is x64.
    Invoke-Step 'Publish uHost' { dotnet publish JexusManager/JexusManager.csproj -c $Configuration --self-contained false -o $publish -p:RestoreLockedMode=true @versionProperties }
    Invoke-Step 'Publish privileged helper' { dotnet publish CertificateInstaller/CertificateInstaller.csproj -c $Configuration --self-contained false -o $publish -p:RestoreLockedMode=true @versionProperties }

    Copy-Item LICENSE.md, THIRD_PARTY_NOTICES.md -Destination $publish
    Copy-Item JexusManager/ThirdPartyNotices.txt -Destination $publish
    New-Item -ItemType Directory -Force -Path (Join-Path $publish 'policy') | Out-Null
    Copy-Item docs/configuration/policy.example.json -Destination (Join-Path $publish 'policy')
    Copy-Item tools/Test-uHostPrerequisites.ps1 -Destination $publish
    # Remove debugging symbols of third-party packages and any .pdb from the distributable.
    Get-ChildItem $publish -Filter *.pdb -Recurse | Remove-Item -Force

    Invoke-Step 'SBOM' { & (Join-Path $PSScriptRoot 'New-Sbom.ps1') -Output (Join-Path $artifacts "sbom\uHost-$version.cdx.json") -Version $version; $global:LASTEXITCODE = 0 }

    $zip = Join-Path $artifacts "uHost-$version-$Runtime-unsigned.zip"
    Compress-Archive -Path (Join-Path $publish '*') -DestinationPath $zip -CompressionLevel Optimal

    if ($Msi) {
        Invoke-Step 'MSI' { dotnet build Setup.uHost/uHost.wixproj -c $Configuration -p:PublishDir="$publish\" -p:ProductVersion=$version -o (Join-Path $artifacts 'msi') }
    }

    $sums = Get-ChildItem $artifacts -File -Recurse -Include *.zip, *.msi, *.cdx.json |
        ForEach-Object { "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.FullName.Substring($artifacts.Length + 1).Replace('\', '/') }
    $sums | Set-Content (Join-Path $artifacts 'SHA256SUMS.txt') -Encoding ascii

    $commit = git rev-parse HEAD
    @"
uHost $version ($Runtime) - build information
Commit:        $commit
Built (UTC):   $((Get-Date).ToUniversalTime().ToString('u'))
SDK:           $(dotnet --version)
Signed:        NO - development build. See docs/deployment/DEPLOYMENT_GUIDE.md for the signing procedure.
Hashes:        SHA256SUMS.txt
SBOM:          sbom/uHost-$version.cdx.json
"@ | Set-Content (Join-Path $artifacts 'BUILD_INFO.txt') -Encoding utf8

    Write-Host "Artifacts in $artifacts" -ForegroundColor Green
    Get-Content (Join-Path $artifacts 'SHA256SUMS.txt')
}
finally {
    Pop-Location
}
