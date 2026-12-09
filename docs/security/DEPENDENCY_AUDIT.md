# Dependency audit

Data: 2026-12-08. Fonti: `packages.lock.json` (versioni risolte), `.nuspec` dei pacchetti (licenze), `dotnet list package --vulnerable/--deprecated --include-transitive` (NuGet audit), GitHub Advisory DB (ricerca per pacchetto). Inventario machine-readable: [`sbom/uHost-1.0.0.cdx.json`](sbom/uHost-1.0.0.cdx.json) (CycloneDX 1.5, generato da `build/New-Sbom.ps1`). Tabella licenze completa: [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

## 1. Risultati scansione vulnerabilità

- `dotnet list JexusManager.slnx package --vulnerable --include-transitive`: **nessun pacchetto vulnerabile** segnalato per i progetti della solution (feed nuget.org, 2026-12-08).
- GitHub Advisory DB: nessun advisory per i pacchetti diretti principali (Portable.BouncyCastle, Mono.Security, Octokit, WebApi.Client, System.Reactive, TraceEvent, ini-parser, Serilog.Sinks.File, Microsoft.VisualBasic, GitVersion.MsBuild).
- **Nota**: le CVE-2024-29857 / CVE-2024-30171 / CVE-2024-30172 (BouncyCastle C# < 2.3.1) sono mappate su `BouncyCastle`/`BouncyCastle.Cryptography`, **non** su `Portable.BouncyCastle 1.9.0`, che deriva dalla stessa linea di codice. **Risolto in 1.1 (D-01)**: `Portable.BouncyCastle` è rimosso; il solo modulo Certificates (non caricato) usa `BouncyCastle.Cryptography` 2.6.2, le altre parti usano API .NET.
- `--deprecated`: solo `xunit 2.9.3` (Legacy → xunit.v3) nei progetti di test.

## 2. Dipendenze dirette dei progetti distribuiti

| Pacchetto | Versione | Licenza | Uso | Stato / rischio | Azione |
|---|---|---|---|---|---|
| ActionListWinForms | 2.0.0 | CPL-1.0 | UI azioni (JexusManager) | NU1701 (.NET Framework), autore upstream | Mantieni; review legale CPL |
| Enums.NET | 5.0.0 | MIT | enum helper | OK | — |
| ~~ini-parser~~ | 2.5.2 | MIT | PHP diagnostics | — | **Rimosso** in 1.1 con PHP Manager/diagnostics (D-04) |
| MakarovDev.ExpandCollapsePanel | 1.0.0 | MIT | UI Rewrite | NU1701 | Mantieni |
| ~~Microsoft.AspNet.WebApi.Client~~ | 6.0.0 | MS .NET Library EULA | client Jexus | — | **Rimosso** in 1.1 con il codice Jexus (D-02) |
| ~~Microsoft.Diagnostics.Tracing.TraceEvent~~ | 3.1.21 | MIT | nessuno (riferimento inutilizzato in JexusManager.Shared) | includeva binari nativi (`KernelTraceControl.dll`, `msdia140.dll`) | **Rimosso** in 1.1 (D-07) |
| Microsoft.Extensions.Logging(.Abstractions) | 10.0.0 | MIT | logging UI | supportato | Allineato a 10.x in 1.1 (D-05) |
| ~~Microsoft.VisualBasic~~ | 10.4.0-preview.18571.3 | MIT | Features.Access/Asp | — | **Rimosso** in 1.1: l'API è nel framework condiviso .NET (D-03) |
| Microsoft.Windows.CsWin32 | 0.3.183 | MIT | generatore P/Invoke (build-time) | non distribuito | — |
| Mono.Options | 6.12.0.148 | MIT | parsing argomenti | OK | — |
| ~~Mono.Security~~ | 5.4.0.201 | MIT (mono) | Features.Certificates | — | **Rimosso** in 1.1 con il modulo Server Certificates |
| NuGet.Versioning | 6.14.0 | Apache-2.0 | versioni | OK | — |
| ~~Octokit~~ | 14.0.0 | MIT | update check | — | **Rimosso** |
| ~~GitVersion.MsBuild~~ | 5.12.0 | MIT | versioning build-time (esegue tool) | — | **Rimosso** (versione fissa 1.0.0) |
| ~~Portable.BouncyCastle~~ | 1.9.0 | BouncyCastle (MIT-like) | — | — | **Sostituito** in 1.1 (D-01): encoding esadecimale con `Convert.ToHexStringLower` (.NET) in Shared/HttpApi/SSL diag; `BouncyCastle.Cryptography` solo nel modulo Certificates |
| ~~BouncyCastle.Cryptography~~ | 2.6.2 | MIT | Features.Certificates | — | **Rimosso** in 1.1 con il modulo Server Certificates: nessuna libreria BouncyCastle è più distribuita |
| Serilog.* | 3.0.0/9.0.0/7.0.0 | Apache-2.0 | log dell'helper | OK | — |
| System.Management | 10.0.0 | MIT | identificazione processi (WMI) | OK | — |
| System.Reactive | 6.0.1 | MIT | feature UI | OK | — |
| System.Security.Cryptography.ProtectedData | 10.0.0 | MIT | DPAPI backup | OK (nuova, Microsoft) | — |
| System.ServiceProcess.ServiceController | 10.0.0 | MIT | Microsoft.Web.Management | OK | Allineato a 10.x in 1.1 (D-05) |

Transitive rilevanti: `Microsoft.Windows.SDK.Win32Metadata` (licenza SDK, build-time). `Newtonsoft.Json` non è più distribuito (1.1: era transitivo via WebApi.Client; le diagnostiche usano `System.Text.Json`); resta solo nei progetti di test (via `Microsoft.TestPlatform`).

## 3. Componenti non NuGet

| Componente | Provenienza | Rischio | Azione |
|---|---|---|---|
| `lib/CheckBoxComboBox` (sorgente) | CodeProject, CPOL 1.02 | licenza non OSI | review legale; sostituzione possibile |
| ~~`lib/Paraffin.exe`, `lib/Mono.Posix.dll`, `lib/xmldiffpatch.dll`, `lib/XmlDiffPatch.View.dll`~~ | binari senza provenienza verificabile | — | **Rimossi** in 1.1 (D-06) con `Tests.IIS` e il supporto IIS completo; nessun binario precompilato resta in `lib/` |
| ~~Submodule `phpmanager`~~ | github.com/phpmanager/phpmanager | — | **Rimosso** in 1.1 con PHP Manager |
| Submodule `LanguageServer.Framework` | github.com/CppCXY | — | non usato da uHost |
| Snapshot JSON release .NET (`JexusManager/Resources`) | builds.dotnet.microsoft.com (upstream) | I | dati statici, aggiornabili con review |

## 4. Pipeline

| Elemento | Upstream | uHost |
|---|---|---|
| Azioni GitHub | `actions/checkout@v2`, `setup-dotnet@v1`, token default | `@v4`, `permissions: contents: read`; **da pinnare a SHA** prima dell'attivazione |
| Script scaricati a build-time | `Install-Module VSSetup`, JSON .NET | nessuno |
| Sorgenti NuGet | default macchina | `NuGet.config`: solo nuget.org con **package source mapping** |
| Firme NuGet | `accept` | `signatureValidationMode=require` + `trustedSigners` con i certificati repository nuget.org (SHA256, `allowUntrustedRoot=false`); da verificare con un restore su macchina connessa |
| Submodule | `submodules: true` | `submodules: false` in CI (`LanguageServer.Framework` non è in `JexusManager.slnx`) |
| Scansione vulnerabilità CI | — | `dotnet list package --vulnerable --include-transitive --format json` analizzato in PowerShell (indipendente dalla lingua; fallisce su vulnerabilità, problemi o output non valido) |
| Lock file | no | `packages.lock.json` per ogni progetto, `RestoreLockedMode` in CI |
| NuGet audit | no | `NuGetAudit=true`, `NuGetAuditMode=all` |
| SBOM | no | CycloneDX in build e CI |
| Strumenti di packaging | WiX v3 + Paraffin.exe | WiX v5 SDK (NuGet, MS-RL). **WiX v6+ richiede OSMF** per organizzazioni con ricavi > 10.000 USD: valutare prima di aggiornare. Supporto sicurezza v5 terminato (fonte secondaria, da verificare) → pianificare v6 con OSMF o alternativa |

## 5. Procedura di aggiornamento

1. Dependabot apre PR (NuGet/Actions) — nessun merge automatico.
2. Per ogni aggiornamento: motivazione, changelog/breaking change, vulnerabilità risolte, impatto runtime, test (`build/build.ps1 -IntegrationTests`).
3. Rigenerare lock file (`dotnet restore --force-evaluate`), SBOM e `THIRD_PARTY_NOTICES.md`.
4. Review dei maintainer della sicurezza (CODEOWNERS).

## 6. Piano (D-xx)

| ID | Azione | Priorità |
|---|---|---|
| D-01 | Sostituire `Portable.BouncyCastle` con `BouncyCastle.Cryptography` ≥ 2.3.1 o API .NET | Alta — **fatto (1.1)** |
| D-02 | Rimuovere il codice Jexus e `Microsoft.AspNet.WebApi.Client` | Media — **fatto (1.1)** |
| D-03 | Rimuovere `Microsoft.VisualBasic` preview | Media — **fatto (1.1)** |
| D-04 | Rimuovere PHP diagnostics e `ini-parser` (fuori perimetro) | Bassa — **fatto (1.1)** |
| D-05 | Allineare `Microsoft.Extensions.*` e `ServiceController` a 10.x | Bassa — **fatto (1.1)** |
| D-06 | Rimuovere i binari non verificabili in `lib/` (servono solo a `Tests.IIS`) | Media — **fatto (1.1)** con la rimozione di IIS completo |
| D-07 | Rimuovere `Microsoft.Diagnostics.Tracing.TraceEvent` (nessun uso nel codice, binari nativi distribuiti) | Media — **fatto (1.1)** |

## 7. Aggiornamento 1.1 (2026-12-09)

- Rimossi con il codice relativo: `Microsoft.AspNet.WebApi.Client` (+ `Newtonsoft.Json`, `Newtonsoft.Json.Bson`), `ini-parser`, `Microsoft.VisualBasic` preview, `Portable.BouncyCastle`, `BouncyCastle.Cryptography`, `Mono.Security`, `Serilog.Settings.Configuration` (+ `Microsoft.Extensions.Configuration.*`, `DependencyModel`), `System.Management` dall'helper e dalla CLI (resta in `UrbiStat.uHost.Security` per l'identificazione dei processi), submodule `phpmanager`, binari `lib/`.
- Rimosso `Microsoft.Diagnostics.Tracing.TraceEvent` (D-07: nessun `using Microsoft.Diagnostics` nella solution) con i transitivi `Microsoft.Diagnostics.NETCore.Client`, `System.Reflection.TypeExtensions` e `Microsoft.Extensions.*` 6.0.0; lock file rigenerati. Lo SBOM `sbom/uHost-1.0.0.cdx.json` descrive la release 1.0.0 e non è stato modificato: va rigenerato (`build/New-Sbom.ps1`) per la 1.1.
- Aggiornati: `Microsoft.Extensions.Logging(.Abstractions)` e `System.ServiceProcess.ServiceController` 10.0.0.
- Componente di terze parti **esterno** rilevato: l'installazione di IIS Express contiene `Microsoft.VisualStudio.Telemetry.dll` e `Microsoft.VisualStudio.RemoteControl.dll` (non distribuiti da uHost). Il traffico del processo IIS Express va verificato in VM (NETWORK_ACCESS_INVENTORY).
- Progetti di laboratorio (`UrbiStat.uHost.IsolationLab*`, `UrbiStat.uHost.OsEnforcementTests`): nessuna dipendenza NuGet oltre a quelle di test; non distribuiti.
