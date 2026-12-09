# Build guide

## Requisiti

| Strumento | Versione verificata | Note |
|---|---|---|
| Windows | 11 Enterprise 26200 x64 | Windows Forms richiede Windows |
| .NET SDK | 10.0.403 | `global.json` non presente: qualsiasi SDK 10.0.x |
| Visual Studio | non richiesto | VS 2026/2022 17.14+ con workload .NET desktop per sviluppo IDE (slnx) |
| MSBuild | quello dell'SDK | il progetto legacy `lib/CheckBoxComboBox` (v4.6.2) compila con l'SDK |
| PowerShell | Windows PowerShell 5.1 o PowerShell 7 | script in `build/` compatibili con entrambi |
| IIS Express 10 | per i test end-to-end e i test di isolamento | opzionale (test saltati se assente) |
| Submodule Git | nessuno necessario | `phpmanager` rimosso in 1.1; `LanguageServer.Framework` non usato dalla build. Una clonazione semplice basta per una build completa |
| Rete | solo nuget.org (pacchetti bloccati da lock file) | nessun altro download |

Non servono: targeting pack .NET Framework (uHost è .NET 10), WiX installato (SDK WiX da NuGet), certificati.

## Comandi

```powershell
dotnet restore JexusManager.slnx --locked-mode
dotnet build JexusManager.slnx -c Release
dotnet test UrbiStat.uHost.Security.Tests -c Release
dotnet test UrbiStat.uHost.IntegrationTests -c Release      # IIS Express reale, utente standard
dotnet test UrbiStat.uHost.OsEnforcementTests -c Release     # isolamento imposto da Windows (file canary in %TEMP%)
powershell -ExecutionPolicy Bypass -File build\build.ps1 -Msi -IntegrationTests
```

`build/build.ps1` esegue: restore bloccato → build → test (security + upstream con gate "nessun nuovo fallimento" + opzionalmente E2E) → publish framework-dependent → SBOM → ZIP → MSI → `SHA256SUMS.txt` → `BUILD_INFO.txt`. Output in `artifacts/` (ignorato da Git).

## Configurazioni e piattaforme

- Debug/Release; piattaforma x64 (AnyCPU con apphost x64). x86 di uHost non prodotto (non necessario: uHost avvia comunque IIS Express x86). ARM64 non prodotto (ADR-0006).
- Versione fissa `1.0.0` in `Directory.Build.props`; build deterministica; `ContinuousIntegrationBuild` in CI.

## Aggiornare i lock file

Dopo modifiche ai `PackageReference`:
```powershell
dotnet restore JexusManager.slnx --force-evaluate
```
e committare i `packages.lock.json` insieme alla modifica.

## Build della baseline upstream (riferimento)

```powershell
git switch upstream-baseline
dotnet build JexusManager.slnx -c Release      # net9: richiede runtime .NET 9 per i test, oppure DOTNET_ROLL_FORWARD=Major
```
Esito registrato: 0 errori, 132 warning; test 80/83 e 283/301 (vedi TESTING_GUIDE).
