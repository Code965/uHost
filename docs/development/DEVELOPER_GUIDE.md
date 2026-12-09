# Developer guide

## Struttura

Vedi [ARCHITECTURE](../architecture/ARCHITECTURE.md#2-mappa-dei-progetti). Codice nuovo: `UrbiStat.uHost.Security/`, `JexusManager/UrbiStat/`, `JexusManager.Shared/UHostBrand.cs`, `CrashReporter.cs`, `Microsoft.Web.Administration/PrivilegedHelper.cs`.

## Regole di codice (obbligatorie)

1. **File system**: mai `File.*`/`Directory.*`/`XDocument.Load(path)` su file di progetto o configurazione. Usare `SecurityContext.Current.Files` (`OpenRead`, `ReadAllText`, `WriteAllText/Bytes`, `EnumerateFiles`, `Delete`) con un `FileOperationContext` (operazione, progetto, motivo). Eccezioni ammesse solo se documentate in `FILE_ACCESS_INVENTORY.md`.
2. **XML**: `SafeXml.Load(...)` (DTD proibite).
3. **Processi**: IIS Express solo con `SecureProcessLauncher`; operazioni privilegiate solo con `PrivilegedHelper.Run` (passa da `ElevationGate`). Mai `cmd.exe`, mai `Verb = "runas"` altrove, mai concatenare input in command line.
4. **Rete**: nessuna connessione in uscita; link nel browser con `DialogHelper.ProcessStart` (applica `NetworkPolicy`).
5. **Log**: `SecurityContext.Current.Audit.Write(...)` per eventi di sicurezza; mai contenuti di file, password, connection string; `SecretMasker.Redact` per testi esterni.
6. **Errori**: fail secure; non inghiottire eccezioni di I/O in scrittura.
7. **Test**: ogni modifica al livello di sicurezza richiede test in `UrbiStat.uHost.Security.Tests` (laboratorio in `%TEMP%`, dati fittizi).
8. Stile: quello del file circostante (upstream: namespace con `using` interni; codice nuovo: file-scoped standard, analizzatori `latest-recommended`, warning come errori nel progetto Security).

## Aggiungere un permesso o una regola built-in

Le regole built-in sono in `SecurityContext.CreateBuiltInRules()` e devono essere: granulari, motivate (`Reason`), documentate in SECURITY_GUIDE e coperte da test. Le cartelle sensibili sono in `SensitivePaths`.

## Debug

- Avviare `JexusManager` (uHost) da Visual Studio/`dotnet run` come utente standard.
- Dati di sviluppo: `%LOCALAPPDATA%\UrbiStat\uHost` (log JSONL leggibili).
- Policy di test: impostare `SecurityContext.Current` con `SecurityPaths { DataDirectory, EnterprisePolicyFile, SkipEnterpriseAclCheck = true }` (solo test).

## Strumenti

- Claude Code / Codex / Antigravity: leggere [`CLAUDE.md`](../../CLAUDE.md) (regole permanenti).
- VS Code: aprire la cartella; build/test con i comandi di [BUILD_GUIDE](BUILD_GUIDE.md).
- L'estensione VS Code upstream `lextudio.iis` lancia Jexus Manager: non è compatibile né supportata con uHost (ROADMAP: estensione dedicata).
- CLI: `JexusManager.AppCmd.exe /mode:iisexpress /config:<file> list sites` (stessa policy della GUI, non interattiva).
