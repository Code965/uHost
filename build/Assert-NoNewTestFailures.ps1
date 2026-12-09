<#
.SYNOPSIS
    Fails when a TRX result contains failing tests that are not in the documented baseline list.
.DESCRIPTION
    The upstream suites have pre-existing failures (machine/privilege dependent, see docs/testing/TESTING_GUIDE.md).
    They are not hidden or modified: this gate only prevents NEW failures (regressions) from being merged.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string[]] $TrxFiles,
    [string] $KnownFailures = ''
)

# Windows PowerShell 5.1 does not set $PSScriptRoot inside param() defaults.
if (-not $KnownFailures) { $KnownFailures = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'known-test-failures.txt' }

$known = Get-Content $KnownFailures | Where-Object { $_ -and -not $_.StartsWith('#') } | ForEach-Object { $_.Trim() }
$new = @()
$total = 0
# "powershell -File" passes an array as one comma-separated string.
$TrxFiles = $TrxFiles | ForEach-Object { $_ -split ',' } | Where-Object { $_ }
foreach ($file in $TrxFiles) {
    if (-not (Test-Path $file)) {
        # Fail secure: a missing result file must never be reported as "no failures".
        Write-Host "Test result file not found: $file" -ForegroundColor Red
        exit 2
    }

    [xml] $trx = Get-Content $file
    $ns = @{ t = 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010' }
    foreach ($result in (Select-Xml -Xml $trx -XPath '//t:UnitTestResult[@outcome="Failed"]' -Namespace $ns)) {
        $total++
        $name = ($result.Node.testName -replace '\(.*$', '').Trim()
        if ($known -notcontains $name) { $new += $name }
    }
}

Write-Host "Failed tests: $total (known baseline: $($known.Count))"
if ($new.Count -gt 0) {
    Write-Host 'NEW failing tests (regressions):' -ForegroundColor Red
    $new | Sort-Object -Unique | ForEach-Object { Write-Host "  $_" }
    exit 1
}

Write-Host 'No new test failures compared with the documented baseline.' -ForegroundColor Green
exit 0
