# CLAUDE.md — regole permanenti del progetto uHost

uHost (Host Manager) è un fork di Jexus Manager limitato a **IIS Express locale e sicuro**.
Requisiti completi: `docs/PROJECT_REQUIREMENTS.md`. Stato e tracciabilità: `docs/IMPLEMENTATION_STATUS.md` (aggiornarlo a ogni modifica rilevante).

## Comandi

```powershell
dotnet restore JexusManager.slnx --locked-mode
dotnet build JexusManager.slnx -c Release
dotnet test UrbiStat.uHost.Security.Tests -c Release              # unit + security (devono passare tutti)
dotnet test UrbiStat.uHost.IntegrationTests -c Release            # IIS Express reale, utente standard
dotnet test Tests -c Release; dotnet test Tests.JexusManager -c Release   # upstream: solo i fallimenti in build/known-test-failures.txt
powershell -ExecutionPolicy Bypass -File build\build.ps1 -Msi -IntegrationTests   # build completa + pacchetti in artifacts/
```
`pwsh` può non essere installato: usare Windows PowerShell 5.1. Dopo modifiche ai pacchetti: `dotnet restore JexusManager.slnx --force-evaluate` e committare i `packages.lock.json`.

## Regole di sicurezza (non negoziabili)

1. File di progetto/configurazione solo tramite `SecurityContext.Current.Files` (Default Deny); XML solo con `SafeXml`. Nuovi accessi diretti vanno documentati in `docs/security/FILE_ACCESS_INVENTORY.md`.
2. Processi: IIS Express solo con `SecureProcessLauncher`; elevazione solo con `PrivilegedHelper` (passa da `ElevationGate`). Mai `cmd.exe`, mai `Verb = "runas"` altrove, mai command line concatenate con input.
3. Nessuna comunicazione di rete in uscita dal processo uHost; link nel browser solo via `DialogHelper.ProcessStart`.
4. Audit con `Audit.Write`; mai password, token, connection string, contenuti di file nei log; `SecretMasker` sui testi esterni.
5. Fail secure: nessun catch che nasconde errori di scrittura; nessun permesso ampio di default.
6. Non rinominare i namespace upstream (`JexusManager.*`, `Microsoft.Web.*`); codice nuovo in `UrbiStat.uHost.*`.
7. Non modificare le asserzioni dei test upstream per farli passare; i fallimenti preesistenti sono in `build/known-test-failures.txt`.
8. Test solo con dati fittizi in `%TEMP%`; mai repository, database o credenziali aziendali reali.

## Operazioni che richiedono conferma esplicita dell'utente

Push, creazione di remote/release, installazione dell'MSI, modifiche a firewall/URL ACL/certificati/servizi/ACL di sistema, firma con certificati reali, accesso a risorse aziendali, rimozione di funzionalità essenziali.

## Git

- `upstream-baseline` (= `c169dbe`) e `master` non si toccano. Lavoro su branch dedicati (vedi ADR-0001), commit piccoli e tematici.
- Messaggi di commit in inglese, descrittivi; aggiornare `CHANGELOG.md`.

## Documenti di riferimento

- Architettura: `docs/architecture/ARCHITECTURE.md`; decisioni: `docs/decisions/ADR-*.md`
- Sicurezza: `docs/security/` (audit, inventari, threat model, risk register, baseline, isolamento, guida)
- Guide: `docs/user-guide/`, `docs/installation/`, `docs/configuration/`, `docs/development/`, `docs/deployment/`, `docs/testing/`, `docs/troubleshooting/`
- Feature e roadmap: `docs/FEATURE_MATRIX.md`, `docs/ROADMAP.md`
