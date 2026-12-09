# Third-party notices - uHost 1.0.0

uHost is derived from **Jexus Manager** (https://github.com/jexuswebserver/JexusManager), MIT License,
Copyright (c) 2014-2017 Lex Li. The original notices of Jexus Manager are distributed unchanged in
`ThirdPartyNotices.txt` (installed next to `uHost.exe`); note that it still lists components that uHost no
longer ships (Octokit, Rollbar.NET, Ookii.Dialogs, PeNet, INI File Parser, JSON.NET, ASP.NET Web API Client
Libraries, Bouncy Castle, Mono.Security; removed in 1.1 together with Jexus, PHP Manager and Server Certificates).

Components compiled from source in this repository:

| Component | Origin | License |
|---|---|---|
| Jexus Manager (all `JexusManager.*`, `Microsoft.Web.*` re-implementations, `CertificateInstaller`) | github.com/jexuswebserver/JexusManager | MIT |
| CheckBox ComboBox (`lib/CheckBoxComboBox`) | codeproject.com article 21085 | CPOL 1.02 - legal review recommended |
| Vista.Controls.BreadcrumbBar (`JexusManager.Breadcrumb`) | github.com/camalot/breadcrumbbar | see ThirdPartyNotices.txt |
| Icons (Tango) | see README of the upstream project | CC BY-SA 3.0 / Public Domain |
| UrbiStat.uHost.Security and uHost changes | uHost contributors | MIT |

NuGet packages resolved for the shipped projects (from `packages.lock.json`; license read from each package `.nuspec`):

| Package | Version | Use | License (nuspec) | Notes |
|---|---|---|---|---|
| ActionListWinForms | 2.0.0 | direct | CPL-1.0 | CPL-1.0 (weak copyleft): unmodified use; legal review recommended. |
| Enums.NET | 5.0.0 | direct | MIT |  |
| MakarovDev.ExpandCollapsePanel | 1.0.0 | direct | see http://www.opensource.org/licenses/mit-license.php | .NET Framework-only package (NU1701), MIT. |
| Microsoft.Bcl.AsyncInterfaces | 10.0.0 | transitive | MIT |  |
| Microsoft.Diagnostics.NETCore.Client | 0.2.510501 | transitive | MIT |  |
| Microsoft.Diagnostics.Tracing.TraceEvent | 3.1.21 | direct | MIT |  |
| Microsoft.Extensions.DependencyInjection | 10.0.0 | transitive | MIT |  |
| Microsoft.Extensions.DependencyInjection | 6.0.0 | transitive | MIT |  |
| Microsoft.Extensions.DependencyInjection.Abstractions | 10.0.0 | transitive | MIT |  |
| Microsoft.Extensions.Logging | 10.0.0 | direct | MIT |  |
| Microsoft.Extensions.Logging | 6.0.0 | transitive | MIT |  |
| Microsoft.Extensions.Logging.Abstractions | 10.0.0 | direct | MIT |  |
| Microsoft.Extensions.Options | 10.0.0 | transitive | MIT |  |
| Microsoft.Extensions.Options | 6.0.0 | transitive | MIT |  |
| Microsoft.Extensions.Primitives | 10.0.0 | transitive | MIT |  |
| Microsoft.Extensions.Primitives | 6.0.0 | transitive | MIT |  |
| Microsoft.NETCore.Platforms | 1.1.0 | transitive | see http://go.microsoft.com/fwlink/?LinkId=329770 |  |
| Microsoft.Windows.CsWin32 | 0.3.183 | direct | MIT | Build-time source generator only (not redistributed). |
| Microsoft.Windows.SDK.Win32Docs | 0.1.42-alpha | transitive | see https://aka.ms/WinSDKLicenseURL |  |
| Microsoft.Windows.SDK.Win32Metadata | 61.0.15-preview | transitive | file: sdk_license.txt |  |
| Microsoft.Windows.WDK.Win32Metadata | 0.12.8-experimental | transitive | file: sdk_license.txt |  |
| Mono.Options | 6.12.0.148 | direct | see https://go.microsoft.com/fwlink/?linkid=865025 |  |
| NETStandard.Library | 2.0.3 | direct | see https://github.com/dotnet/standard/blob/master/LICENSE.TXT |  |
| NuGet.Versioning | 6.14.0 | direct | Apache-2.0 |  |
| Serilog | 4.2.0 | transitive | Apache-2.0 |  |
| Serilog.Enrichers.Process | 3.0.0 | direct | Apache-2.0 |  |
| Serilog.Sinks.File | 7.0.0 | direct | Apache-2.0 |  |
| System.Buffers | 4.6.1 | transitive | MIT |  |
| System.CodeDom | 10.0.0 | transitive | MIT |  |
| System.Diagnostics.DiagnosticSource | 10.0.0 | transitive | MIT |  |
| System.Management | 10.0.0 | direct | MIT |  |
| System.Memory | 4.6.3 | transitive | MIT |  |
| System.Numerics.Vectors | 4.6.1 | transitive | MIT |  |
| System.Reactive | 6.0.1 | direct | MIT |  |
| System.Reflection.TypeExtensions | 4.7.0 | transitive | MIT |  |
| System.Runtime.CompilerServices.Unsafe | 6.1.2 | transitive | MIT |  |
| System.Security.Cryptography.ProtectedData | 10.0.0 | direct | MIT |  |
| System.ServiceProcess.ServiceController | 10.0.0 | direct | MIT |  |
| System.Threading.Tasks.Extensions | 4.6.3 | transitive | MIT |  |

The machine-readable inventory is the CycloneDX SBOM produced by `build/New-Sbom.ps1`.
