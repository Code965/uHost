# Report iniziale (M0) e piano — uHost

> Prodotto il 2026-12-08 all'inizio del lavoro e aggiornato a fine esecuzione. L'utente ha chiesto di procedere senza interruzioni: il piano è stato eseguito direttamente (vedi nota in PROJECT_REQUIREMENTS).

## Executive Summary

Jexus Manager (MIT, LeXtudio) è un gestore WinForms .NET 9 per IIS, IIS Express e Jexus. Il codice è maturo e funzionale ma, rispetto al contesto di uHost (IIS Express locale, sviluppatori standard user, offline, tracciabilità), presenta problemi di sicurezza rilevanti: **elevation hijacking** dell'helper cercato nella cartella corrente, **command injection eseguita con privilegi elevati** tramite `cmd /c`, **build automatica** di progetti all'avvio di un sito, comunicazioni esterne (GitHub, Microsoft) non necessarie, credenziali Jexus in chiaro, salvataggi non atomici con errori ignorati, DTD elaborate nel parsing XML, runtime .NET 9 fuori supporto.

uHost 1.0.0 mantiene l'interfaccia e il motore di configurazione upstream, li confina a IIS Express locale e introduce un livello di sicurezza centralizzato (`UrbiStat.uHost.Security`): Default Deny sul file system, policy aziendale prevalente, audit mascherato, backup cifrati con scrittura atomica, launcher IIS Express verificato senza shell né elevazione, elevazione disabilitata di default, Security Center. Tutto è coperto da 170 test nuovi (unit, security, end-to-end con IIS Express reale) senza regressioni sui 384 test upstream.

Blocchi per la distribuzione: certificato di firma aziendale, verifiche manuali in VM, approvazione IT.

## Stato del repository

- Base `c169dbe` (master, 2026-08-17), 5 commit dopo `v14.0.11.0`; 965 commit di storia; remote `origin` upstream.
- 46 progetti nella cartella (37 nella solution `.slnx`, più CLI/PHP referenziati); 2 submodule; 4 binari vendorizzati in `lib/`.
- Toolchain locale: .NET SDK 10.0.403, runtime 8 e 10 (non 9), nessun Visual Studio, IIS Express 10.0.26013 x64/x86 firmato Microsoft, utente non amministratore.

## Struttura dei progetti, dipendenze, architettura

Vedi [ARCHITECTURE](architecture/ARCHITECTURE.md) (diagramma attuale e proposto, mappa progetti) e [DEPENDENCY_AUDIT](security/DEPENDENCY_AUDIT.md).

## Rischi di sicurezza

Vedi [SECURITY_AUDIT §4](security/SECURITY_AUDIT.md#4-risultati-finding) (24 finding: 2 Critical, 5 High, 9 Medium) e [RISK_REGISTER](security/RISK_REGISTER.md).

## Funzionalità da mantenere / rimuovere

Vedi [FEATURE_MATRIX](FEATURE_MATRIX.md) e [ADR-0003](decisions/ADR-0003-attack-surface-reduction.md).

## Modifiche proposte (ed eseguite)

| Area | Modifica | File / progetti |
|---|---|---|
| Runtime | net9 → net10 LTS | tutti i csproj |
| Sicurezza | nuovo progetto `UrbiStat.uHost.Security` | nuovo |
| Config I/O | SFAL + SafeXml in `FileContext`, `ConfigurationElement`, `AspNetCoreHelper` | Microsoft.Web.Administration |
| Processi | `SecureProcessLauncher`, `NativeProcess`, `PrivilegedHelper` | Security, Microsoft.Web.Administration |
| UI | rimozioni, branding, Security Center, access request, About | JexusManager, Shared |
| Build | `build/*`, `Directory.Build.props`, `NuGet.config`, lock file, WiX v5 | nuovi |
| CI | `uhost-ci.yml`, governance | `.github` |

Nuovi progetti: `UrbiStat.uHost.Security`, `UrbiStat.uHost.Security.Tests`, `UrbiStat.uHost.IntegrationTests`, `Setup.uHost`.

## Strategie

- **Test**: [TESTING_GUIDE](testing/TESTING_GUIDE.md) — baseline registrata, gate sui nuovi fallimenti, laboratorio in %TEMP%.
- **Compilazione**: [BUILD_GUIDE](development/BUILD_GUIDE.md).
- **Distribuzione**: [DEPLOYMENT_GUIDE](deployment/DEPLOYMENT_GUIDE.md), [INSTALLATION_GUIDE](installation/INSTALLATION_GUIDE.md).
- **Upstream**: [UPSTREAM_MAINTENANCE](development/UPSTREAM_MAINTENANCE.md).
- **Isolamento Windows**: [WINDOWS_ISOLATION](security/WINDOWS_ISOLATION.md).

## Criticità

1. .NET 9 fuori supporto → risolto con .NET 10.
2. Esecuzione di codice elevato iniettabile → risolto.
3. Il SFAL non è una sandbox (R-01) → misure OS a carico IT.
4. Dipendenze non mantenute (BouncyCastle portable, Mono.Security, VB preview) → piano D-01..D-06.
5. WiX v6 con OSMF → decisione IT.

## Decisioni da approvare (maintainer / IT)

| # | Decisione | Proposta |
|---|---|---|
| 1 | Certificato di firma e TSA | certificato aziendale EV/OV su HSM; TSA approvata |
| 2 | Policy aziendale iniziale | `policy.example.json` con `AllowUserPathRules=true`, `AllowElevation=false` |
| 3 | Firewall outbound per `uHost.exe` | sì |
| 4 | Owner CODEOWNERS (maintainer e responsabili della sicurezza) | definire |
| 5 | Repository remoto aziendale `uHost` e push | autorizzare |
| 6 | Logo/brand uHost | fornire asset definitivi |
| 7 | WiX v6 (OSMF) o alternativa (MSIX/Intune) | valutare entro la fine del supporto v5 |
| 8 | Rimozione fisica dei moduli dormienti in 1.1 | sì |

## Attività per priorità e Definition of Done

| Milestone | Definition of Done |
|---|---|
| M0 | report e mappa progetti con evidenze |
| M1 | 8 documenti + SBOM, lacune dichiarate |
| M2 | build originale e nuova riproducibili, test baseline registrati |
| M3 | entry point rimossi, ADR, nessuna regressione di test |
| M4 | SFAL integrato in tutti i flussi di config, test di bypass superati |
| M5 | valutazione tecnologie + misure senza privilegi attive + raccomandazioni IT |
| M6 | nessuna connessione automatica; policy testata; inventario |
| M7 | backup/ripristino/retention testati, scritture atomiche |
| M8 | audit strutturato mascherato, rotazione, export |
| M9 | E2E reali su IIS Express x64/x86, Web Forms VB/C# |
| M10 | diagnostiche offline, export mascherato |
| M11 | `uHost.exe`, About con attribuzione |
| M12 | stato onesto delle protezioni |
| M13 | suite automatiche + gate in build/CI |
| M14 | MSI/ZIP/SBOM/SHA-256 riproducibili, procedura di firma |
| M15 | pipeline least-privilege |
| M16 | documentazione completa e tracciabilità |
| M17 | build firmata + verifiche manuali superate |
| M18 | approvazione IT formale |

Stato attuale: [IMPLEMENTATION_STATUS](IMPLEMENTATION_STATUS.md).
