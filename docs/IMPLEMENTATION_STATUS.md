# Implementation status — uHost 1.0.0

Aggiornato: 2026-12-08 · Branch: `feature/config-backup` (catena da `upstream-baseline`) · Requisiti: [PROJECT_REQUIREMENTS](PROJECT_REQUIREMENTS.md)

Stati: NOT STARTED · ANALYZING · PLANNED · IN PROGRESS · IMPLEMENTED · TESTED · **VERIFIED** · BLOCKED · COMPLETED.
**IMPLEMENTED ≠ TESTED ≠ VERIFIED; nessuno equivale a "certificato sicuro".** TESTED = test automatici del progetto superati. VERIFIED (dal 1.1) = confermato da una verifica indipendente che non ha usato questo documento come evidenza (codice, test, prove di bypass: [INDEPENDENT_VERIFICATION_1.1](security/INDEPENDENT_VERIFICATION_1.1.md)). COMPLETED = implementato, testato e documentato per il perimetro 1.0.0.
**Per lo stato aggiornato al 1.1 vedere la §5 in fondo**: le tabelle §1–§4 descrivono la 1.0.0 e restano come storico.

## 1. Milestone

| ID | Milestone | Stato | Evidenze | Mancante |
|---|---|---|---|---|
| M0 | Repository Analysis | COMPLETED | [INITIAL_REPORT](INITIAL_REPORT.md), [ARCHITECTURE](architecture/ARCHITECTURE.md) | — |
| M1 | Security Audit | COMPLETED (con lacune dichiarate) | `docs/security/*`, SBOM | analisi dinamica con ProcMon/TCPView/Defender (manuale, §8 SECURITY_AUDIT) |
| M2 | Independent Build | COMPLETED | baseline net9 0 errori; `build/build.ps1`; lock file | — |
| M3 | Attack Surface Reduction | TESTED | ADR-0003; smoke test; test upstream; 1.1: Jexus e PHP Manager rimossi fisicamente | rimozione fisica IIS completo e Server Certificates (+ `Mono.Security`) |
| M4 | Secure File Access | TESTED | `UrbiStat.uHost.Security`; 159 test; E2E; 1.1: diagnostiche VS/Kestrel su SFAL (A9/A10) | residui C4–C10, C12 documentati in FILE_ACCESS_INVENTORY §3 |
| M5 | Windows Isolation | IMPLEMENTED (misure senza privilegi) / PLANNED (misure OS) | WINDOWS_ISOLATION, ADR-0005 | decisione e applicazione IT (firewall, ACL, AppLocker/WDAC) |
| M6 | Network Security | TESTED | NetworkPolicy, rimozioni, test | verifica offline in VM |
| M7 | Backup and Restore | TESTED | BackupManager, AtomicFile, Security Center, E2E restore | — |
| M8 | Audit Logging | TESTED | AuditLogger, SecretMasker, Security Center | inoltro SIEM (roadmap) |
| M9 | IIS Express Features | TESTED | 11 E2E + test upstream | E2E HTTPS/auth/progetti compilati |
| M10 | Diagnostics | IMPLEMENTED | diagnostiche upstream offline, export mascherato | test automatici delle diagnostiche |
| M11 | uHost Branding | COMPLETED | `uHost.exe`, About, titoli, Start Page, metadati | logo attuale: quadrato verde arrotondato con pin di mappa bianco contenente un piccolo server |
| M12 | Security Center | IMPLEMENTED | `SecurityCenterForm`, `SecurityStatus` | test UI automatici |
| M13 | Automated Testing | TESTED | 4 suite, gate baseline | scenari in TESTING_GUIDE §"Non ancora coperto" |
| M14 | Installer | IMPLEMENTED | MSI WiX v5 (ICE ok), ZIP, SHA-256, SBOM | installazione/disinstallazione verificate in VM; **firma** |
| M15 | CI/CD | IMPLEMENTED | `uhost-ci.yml`, Dependabot, CODEOWNERS, template | esecuzione su GitHub (nessun push autorizzato), pin SHA |
| M16 | Documentation | COMPLETED | `docs/`, README, CLAUDE.md | — |
| M17 | Release Candidate | BLOCKED | build RC prodotta non firmata | certificato di firma aziendale (R-08), verifiche manuali |
| M18 | Enterprise Validation | BLOCKED | — | approvazione IT, owner CODEOWNERS, policy aziendale definitiva |

## 2. Attività principali

| ID | Descrizione | Prio | Stato | File | Decisioni / rischi | Test | Risultato |
|---|---|---|---|---|---|---|---|
| T-01 | Baseline, branch, build e test originali | Alta | COMPLETED | — | ADR-0001 | build/test baseline | 0 errori; 80/83, 283/301 |
| T-02 | Retarget .NET 10 | Alta | TESTED | `*.csproj` | ADR-0002 | tutte le suite | risultati identici |
| T-03 | Libreria `UrbiStat.uHost.Security` | Alta | TESTED | `UrbiStat.uHost.Security/*` | ADR-0007 | 159 | OK |
| T-04 | Integrazione SFAL in `FileContext`/`configSource`/ANCM | Alta | TESTED | `Microsoft.Web.Administration/*` | — | upstream + E2E | OK |
| T-05 | Launcher IIS Express sicuro, no handle inheritance | Alta | TESTED | `SecureProcessLauncher`, `NativeProcess`, `IisExpressServerManager` | ADR-0008 | E2E | OK |
| T-06 | Elevazione centralizzata | Alta | TESTED | `PrivilegedHelper`, `ElevationGate`, BindingUtility, HttpApi, Certificates, IisServerManager | R-10 | U | OK (gate off) |
| T-07 | Riduzione superficie | Alta | TESTED | MainForm, Program, HomePage, TypePage, DialogHelper, Kestrel | ADR-0003 | smoke + UP | OK |
| T-08 | Branding uHost | Media | COMPLETED | csproj, AssemblyInfo, UI, About | ADR-0004 | smoke | OK |
| T-09 | Security Center + access request | Alta | IMPLEMENTED | `JexusManager/UrbiStat/*` | — | manuale (avvio) | da testare UI in RC |
| T-10 | SafeXml | Alta | TESTED | `SafeXml` + 4 call site | — | U + E2E | OK |
| T-11 | Build/packaging/SBOM/MSI | Alta | IMPLEMENTED | `build/*`, `Setup.uHost/*` | ADR-0006, R-16 | build eseguita | MSI/ZIP/SBOM/SHA prodotti |
| T-12 | CI/CD + governance | Media | IMPLEMENTED | `.github/*` | R-09 | non eseguita (no push) | — |
| T-13 | Documentazione | Media | COMPLETED | `docs/*` | — | — | — |
| T-14 | Firma release | Alta | BLOCKED | `build/Sign-Release.ps1` | manca certificato | — | — |

## 3. Matrice di tracciabilità

Colonne: requisito (sezione del Master Prompt) → implementazione/evidenza → test → stato.

### §4 Obiettivi

| Req | Requisito | Implementazione | Test | Stato |
|---|---|---|---|---|
| G-01 | Gestione IIS Express da GUI | uHost.exe (upstream UI) | E2E, smoke | TESTED |
| G-02 | Mantenere funzionalità utili | FEATURE_MATRIX | UP | TESTED |
| G-03 | Limitare accessi FS | SFAL | U/E | TESTED |
| G-04 | Minimo privilegio | asInvoker, gate, nessun runas | U, smoke | TESTED |
| G-05 | Ridurre superficie | ADR-0003 | smoke/UP | TESTED |
| G-06 | Rimuovere comunicazioni esterne | Octokit/WebClient rimossi, NetworkPolicy | U | TESTED |
| G-07 | Rimuovere telemetria | nessuna presente (verificato); CLI telemetry opt-out in CI | audit | COMPLETED |
| G-08 | Disabilitare update esterni | UpdateHelper rimosso | smoke | COMPLETED |
| G-09 | Tracciare operazioni sensibili | AuditLogger | U | TESTED |
| G-10 | Backup automatici | BackupManager | U/E | TESTED |
| G-11 | Ripristino | Restore | U/E | TESTED |
| G-12 | Offline | nessuna rete richiesta | E (loopback) | IMPLEMENTED (verifica VM pendente) |
| G-13 | Nessun admin per uso ordinario | E2E come utente standard | E | TESTED |
| G-14 | Web Forms legacy | CLR4 Integrated/Classic | E (VB/C#) | TESTED |
| G-15 | Differenti ambienti | connessioni multiple | M | IMPLEMENTED |
| G-16 | Test automatici | 4 suite + gate | — | TESTED |
| G-17 | Documentazione | docs/ | — | COMPLETED |
| G-18 | Build indipendente | build.ps1 | eseguito | COMPLETED |
| G-19 | Installer verificabile | MSI + SHA-256 + SBOM | build | IMPLEMENTED (firma BLOCKED) |
| G-20 | Manutenibilità | ADR, UPSTREAM_MAINTENANCE, namespace invariati | — | COMPLETED |

### §5 Regole operative

| Req | Requisito | Evidenza | Stato |
|---|---|---|---|
| R5-01 | Analisi integrale (struttura, README, licenza, doc, submodule, release, commit, solution, progetti, dipendenze, script build/install/firma, CI, codice generato, binari) | SECURITY_AUDIT §1-2, INITIAL_REPORT | COMPLETED |
| R5-02 | Verificare ogni elemento nel codice, non inventare | inventari con file:riga; limiti dichiarati | COMPLETED |
| R5-03 | Non modificare il branch originale | `master` invariato; `upstream-baseline` | COMPLETED |
| R5-04 | Non eseguire script di terze parti non esaminati | script upstream letti, **non eseguiti** (dist/release/sign) | COMPLETED |
| R5-05 | Nessun accesso a risorse aziendali; dati fittizi | test in %TEMP%; la config IIS Express globale dell'utente è stata solo letta all'avvio dell'app | COMPLETED |
| R5-06 | Nessun servizio/firewall/certificato/permessi di sistema | nessuno modificato; MSI non installato | COMPLETED |

### §6 Audit (Fase 1)

| Req | Requisito | Evidenza | Stato |
|---|---|---|---|
| A-01 | Licenza progetto e dipendenze, provenienza | SECURITY_AUDIT, DEPENDENCY_AUDIT, THIRD_PARTY_NOTICES | COMPLETED |
| A-02 | Submodule, NuGet, DLL distribuite | SECURITY_AUDIT §2, SBOM | COMPLETED |
| A-03 | CVE/advisory/SECURITY.md/GitHub Security | DEPENDENCY_AUDIT §1, SECURITY_AUDIT §2 | COMPLETED |
| A-04 | Storico, release, firma installer, hash, MSI, pipeline, azioni | SECURITY_AUDIT §2, F-15 | COMPLETED (firma MSI upstream non verificata: limite) |
| A-05 | Update, HTTP(S), socket, telemetria, crash, feedback, download | NETWORK_ACCESS_INVENTORY | COMPLETED |
| A-06 | File system, registro, env, certificati, credenziali | FILE_ACCESS_INVENTORY §1-5 | COMPLETED |
| A-07 | Processi, elevazione, API native, P/Invoke, COM | PRIVILEGE_AUDIT, SECURITY_AUDIT F-01..F-04 | COMPLETED |
| A-08 | XML, deserializzazione, comandi, percorsi esterni, share, caricamento assembly, plugin, estensioni | F-11, F-14, F-21, F-22 | COMPLETED |
| A-09 | Log, file temporanei, install/uninstall | FILE_ACCESS_INVENTORY, INSTALLATION_GUIDE | COMPLETED |
| A-10 | Incongruenze doc/repo | SECURITY_AUDIT §2 | COMPLETED |
| A-11 | Relazione sorgente↔binari | dichiarata non verificabile | COMPLETED (limite) |
| A-12 | Inventario accessi file con 15 attributi e rischio | FILE_ACCESS_INVENTORY (attributi principali per voce; righe residue raggruppate) | COMPLETED |
| A-13 | Inventario rete con 10 attributi | NETWORK_ACCESS_INVENTORY | COMPLETED |
| A-14 | 8 deliverable + SBOM | `docs/security/*`, `sbom/` | COMPLETED |
| A-15 | Lacune documentate | SECURITY_AUDIT §8 | COMPLETED |

### §7 Build (Fase 2)

| Req | Requisito | Evidenza | Stato |
|---|---|---|---|
| B-01 | Versione stabile e commit base | ADR-0001 | COMPLETED |
| B-02 | Strategia Git (originale/uHost/upstream/fix/release) | ADR-0001, UPSTREAM_MAINTENANCE | COMPLETED (release/1.0.0 creato alla fine) |
| B-03 | Analisi slnx e script | SECURITY_AUDIT §2 | COMPLETED |
| B-04 | VS/MSBuild/SDK/targeting/runtime/NuGet/Debug-Release/x64/ARM64/x86/packaging/prerequisiti | BUILD_GUIDE, ADR-0006 | COMPLETED |
| B-05 | Compilare originale, eseguire test, registrare errori | SECURITY_AUDIT §3, known-test-failures | COMPLETED |
| B-06 | Build ripetibile documentata | build.ps1, lock file | COMPLETED |

### §8 Riduzione superficie (Fase 3)

| Req | Elemento | Stato |
|---|---|---|
| S-01 | IIS completo | COMPLETED (non caricato; gate) |
| S-02 | Server remoti / Jexus / amministrazione remota | COMPLETED |
| S-03 | Telemetria, crash esterno, feedback | COMPLETED (assenti) |
| S-04 | Update automatici, download | COMPLETED |
| S-05 | Funzionalità non necessarie (PHP, certificati) | COMPLETED |
| S-06 | Elevazione automatica, admin non indispensabile | COMPLETED |
| S-07 | Estensioni non autorizzate | COMPLETED (nessun caricamento plugin; verificato F-22) |
| S-08 | Rimozione anche dei percorsi di esecuzione | IMPLEMENTED (entry point rimossi; 1.1: codice Jexus e PHP eliminato; IIS completo/Server Certificates ancora dormienti) |
| S-09 | Documentare rimozioni | COMPLETED (ADR-0003) |

### §9 Secure File Access Layer (Fase 4)

| Req | Requisito | Implementazione | Test | Stato |
|---|---|---|---|---|
| F-01 | Livello centralizzato, struttura indicata | `SecureFileService`, `ISecureFileService`, `PathValidator`, `AccessPolicy`, `PermissionManager`, `AuditLogger`, `BackupManager`, `NetworkPolicy`, `SecuritySettings` (+ loader, context) | U | TESTED |
| F-02 | DI dove compatibile | costruttori + `SecurityContext` (ADR-0007) | U | COMPLETED |
| F-03 | Default Deny, niente autorizzazioni ampie | `AccessPolicy`, `SensitivePaths.IsTooBroad` | `DefaultDenyWithoutRules`, `UserCannotGrantBroadLocations` | TESTED |
| F-04 | Whitelist: file, directory, ricorsiva esplicita, read/write/create/delete, progetto, configurazione, temporanee, revoca, verifica regole | `PathRule`, `FilePermission`, `PermissionManager` | `AccessPolicyTests`, `RevokedRuleNoLongerAuthorizes`, `ExpiredTemporaryRuleIsIgnored` | TESTED |
| F-05 | Separazione read/enumerate/create/modify/rename/delete | `FilePermission` | U | TESTED (Rename: modellato, nessuna operazione di rename esposta) |
| F-06 | Visibilità regole all'utente | Security Center → Authorized paths | M | IMPLEMENTED |
| F-07 | Policy aziendale non modificabile | `SecurityPolicyLoader` + ACL check | `PolicyLoaderTests` | TESTED |
| F-08 | Percorsi normalmente autorizzabili (§9.3) | built-in rules + richieste | U/E | TESTED |
| F-09 | Lettura ≠ modifica; config ≠ cartella | file rule vs directory | `ReadDoesNotImplyWrite`, `FileRuleDoesNotAuthorizeSiblings` | TESTED |
| F-10 | Distinguere permessi uHost / IIS Express / app | CONFIGURATION_GUIDE, THREAT_MODEL | — | COMPLETED (documentato) |
| F-11 | Risorse da proteggere (§9.4) | `SensitivePaths` deny built-in, env scrubbing | `BuiltInDenyCoversSshFolder`, `EnvironmentSecretsAreScrubbed` | TESTED |
| F-12 | Validazione (§9.5): tutte le forme | `PathValidator`, `SecureFileService` | `PathValidatorTests`, `SecureFileServiceTests` | TESTED (symlink solo con Developer Mode; mount point coperto dalla verifica di destinazione reale, non testato separatamente) |
| F-13 | No StartsWith ingenuo; destinazioni reali; handle | `IsSameOrDescendant`, `GetFinalPathNameByHandle` | U | TESTED |
| F-14 | TOCTOU/race documentati | THREAT_MODEL T6, R-14 | parziale | IMPLEMENTED |
| F-15 | Configurazione JSON enterprise+utente, non hardcoded | `policy.json`, `settings.json` | U | TESTED |

### §10 Windows (Fase 5)

| Req | Requisito | Evidenza | Stato |
|---|---|---|---|
| W-01 | Analisi tecnologie con 15 criteri | WINDOWS_ISOLATION §2 | COMPLETED |
| W-02 | Non scegliere AppContainer senza verifica | ADR-0005 | COMPLETED |
| W-03 | Separazione GUI/config/launcher/broker | WINDOWS_ISOLATION §3 (logica nel processo, broker futuro) | PLANNED |
| W-04 | Broker con operazioni definite | `PrivilegedHelper` (whitelist) / broker in roadmap | IMPLEMENTED (parziale, R-10) |
| W-05 | Funzionare senza admin | E2E | TESTED |
| W-06 | Elevazione: motivo, risorse, conferma, policy, singola, log, nega se disabilitata | `ElevationGate`, conferma UI | U | TESTED |

### §11 Rete (Fase 6)

| Req | Requisito | Evidenza | Stato |
|---|---|---|---|
| N-01 | Offline; niente telemetria/update/download | rimozioni | TESTED (verifica VM pendente) |
| N-02 | Errori salvati localmente | `CrashReporter` | IMPLEMENTED |
| N-03 | Network Policy con default richiesti | `NetworkPolicy` | TESTED |
| N-04 | Distinguere i 5 flussi | NETWORK_ACCESS_INVENTORY §2 | COMPLETED |
| N-05 | Non bloccare l'app ospitata | nessun filtro | COMPLETED |
| N-06 | Firewall: proposta, nessuna modifica automatica | NETWORK_ACCESS_INVENTORY §4 | COMPLETED |
| N-07 | Update via release aziendali | DEPLOYMENT_GUIDE | COMPLETED |

### §12 Backup (Fase 7)

| Req | Requisito | Test | Stato |
|---|---|---|---|
| K-01 | Backup applicationHost/web.config/custom, snapshot manuali e automatici | `WriteCreatesBackupAndIsAtomic`, E2E | TESTED |
| K-02 | Storico, data/ora, utente, progetto, operazione, hash | metadati JSON | TESTED |
| K-03 | Confronto, ripristino, retention, eliminazione controllata | `RestoreRecovers...`, `Retention...`, Security Center | TESTED (confronto/eliminazione: M) |
| K-04 | Scritture atomiche, concorrenza, file bloccati, XML non valido, errori, interruzioni, rollback | `AtomicFile`, `ConcurrentWritersNeverCorruptTheFile`, `InvalidXmlIsReportedAndFileIsNotModified` | TESTED (disco pieno/interruzione: per costruzione, non simulati) |
| K-05 | Protezione/cifratura; niente contenuti nei log; niente copie sorgenti | DPAPI, ACL | `EncryptedBackupDoesNotContainPlainSecrets` | TESTED |

### §13 Audit logging (Fase 8)

| Req | Requisito | Stato |
|---|---|---|
| L-01 | Eventi elencati (avvio/chiusura, IIS Express start/stop, scritture/eliminazioni, negati, rete, policy, backup/restore, elevazione, errori, versione) | TESTED (creazione/modifica/eliminazione sito e binding tracciati come `File.Write` del config con operazione; eventi semantici per-sito → 1.1) |
| L-02 | Campi (timestamp, tipo, severità, operazione, risorsa, progetto, utente, esito, motivo) | TESTED |
| L-03 | Mai segreti; masking | TESTED |
| L-04 | Rotazione, retention, limite, filtri, ricerca, export, protezione | TESTED (ricerca/filtri: M) |
| L-05 | Distinzione log app/OS; nessuna pretesa di immutabilità | COMPLETED |

### §14 IIS Express (Fase 9)

| Req | Requisito | Stato |
|---|---|---|
| I-01 | Matrice funzionalità | COMPLETED (FEATURE_MATRIX) |
| I-02 | §14.1 connessioni (globale, custom, sln, .vs, multiple, nomi, import, rimozione senza cancellare, Documents reindirizzata, guida se manca) | IMPLEMENTED (upstream + SFAL; Documents via KnownFolder) |
| I-03 | §14.2 siti (CRUD, start/stop/restart, browse, stato, porte, host, percorsi, app, vdir, più siti, conflitti, processi attivi, conferma e verifica identità) | TESTED |
| I-04 | §14.3 binding (HTTP/HTTPS, host, porte, IP, localhost, occupate, duplicati, diagnostica, URL reservation; default locale) | TESTED (HTTPS: N) |
| I-05 | §14.4 runtime/architettura (Web Forms VB/C#, 4.6.2/4.7.2/4.8 = CLR4, Integrated/Classic, x86/x64, rilevamento, validazione eseguibile, installazioni custom) | TESTED (4.6.2/4.8 distinti: N) |
| I-06 | §14.5 Application Pool: spiegare differenze | COMPLETED (USER_GUIDE §1, §8) — nota nell'UI: PLANNED |
| I-07 | §14.6 configurazioni web | TESTED (UP) |

### §15–§17 Diagnostica, HTTP.sys, processi

| Req | Requisito | Stato |
|---|---|---|
| D-01 | Binding/SSL/Project(VS)/ASP.NET Core diagnostics | IMPLEMENTED (upstream, offline) |
| D-02 | Diagnostica errori HTTP (400…500.19) | COMPLETED come guida (TROUBLESHOOTING); analizzatore automatico → 1.1 |
| D-03 | Report esportabili con redazione | IMPLEMENTED |
| H-01 | HTTP API in sola lettura; modifiche disabilitate; nessuna modifica automatica di firewall/URL ACL/SSL/trust/certificati/IIS globale | TESTED (gate) |
| H-02 | Nessuna shell con input concatenato | TESTED |
| P-01 | Centralizzazione avvio processi, whitelist, validazione, working dir, env, output, errori, ciclo di vita, identificazione | TESTED |
| P-02 | Avvio equivalente a `/config` + `/site` | COMPLETED (`/siteid`, ADR-0008) |

### §18 UI e branding

| Req | Requisito | Stato |
|---|---|---|
| U-01 | Branding (nome, titolo, About, eseguibile, metadati, descrizione, installer, cartelle) | COMPLETED |
| U-02 | Icona/logo | IMPLEMENTED (1.1) — logo e `uhost.ico` dal pacchetto di redesign (`docs/design/uhost-redesign-green/brand`) |
| U-03 | Attribuzioni licenza | COMPLETED |
| U-04 | Namespace condivisi invariati | COMPLETED (ADR-0004) |
| U-05 | Stile: Connections/Features/Actions preservati; DPI; tastiera | IMPLEMENTED — tema chiaro bianco/verde e redesign (1.1), checklist in `docs/design/REDESIGN_STATUS.md` |
| U-06 | Security Center con 13 elementi e stati onesti | IMPLEMENTED (dipendenze: tab Components) |
| U-07 | Gestione ambienti | IMPLEMENTED (connessioni multiple; nessuna creazione automatica) |
| U-08 | Richieste di accesso (7 requisiti) | TESTED (logica) / IMPLEMENTED (dialog) |

### §19–§22

| Req | Requisito | Stato |
|---|---|---|
| X-01 | Analisi progetti e mappa dipendenze | COMPLETED (ARCHITECTURE §2) |
| X-02 | Principi architetturali, no overengineering, compatibilità upstream | COMPLETED |
| X-03 | ADR per modifiche importanti | COMPLETED (8 ADR) |
| X-04 | Diagrammi Mermaid (12 temi) | COMPLETED (ARCHITECTURE, THREAT_MODEL, WINDOWS_ISOLATION) |
| X-05 | Supply chain (vulnerabili, obsoleti, licenze, DLL, pipeline, lock, source mapping, hash, SBOM, monitoraggio, procedure) | COMPLETED / D-01..D-05 IMPLEMENTED (1.1), D-06 PLANNED |
| X-06 | Analisi statica/dinamica con strumenti | IMPLEMENTED (CodeQL in CI, analizzatori Roslyn nel progetto Security) / BLOCKED (ProcMon, TCPView, Defender, VirusTotal non disponibili: procedura manuale) |

### §23 Test

| Req | Stato |
|---|---|
| Unit test dei 12 componenti | TESTED (validazione config: via test upstream) |
| Security test (26 voci + XML) | TESTED (eccezioni documentate in TESTING_GUIDE) |
| Integration test | TESTED (import/più configurazioni: parziale) |
| End-to-end (10 progetti) | IN PROGRESS: 1,2,3,7 TESTED; 4,5,6 parziali (stesso CLR, pagine inline); 8,9,10 PLANNED |
| Condizioni (offline, standard user, accesso negato, file bloccati, config non valida, porta occupata, IIS Express assente, runtime mancante, disco pieno) | standard user, accesso negato, config non valida, porta occupata, file bloccati (retry) TESTED; altri PLANNED (VM) |

### §24–§26

| Req | Requisito | Stato |
|---|---|---|
| V-01 | Integrazione VS/VS Code/Claude Code/Codex/Antigravity/PowerShell/GitHub | COMPLETED (analisi in DEVELOPER_GUIDE; CLAUDE.md) |
| V-02 | CLI che rispetta le policy | IMPLEMENTED (appcmd IIS Express + policy); CLI dedicata PLANNED |
| V-03 | Estensione VS Code | PLANNED |
| Q-01 | Installer (16 requisiti) | IMPLEMENTED (rilevamento runtime/IIS Express via script di prerequisiti, non come launch condition MSI) |
| Q-02 | Modalità portabile non per aggirare policy | COMPLETED |
| Q-03 | Documentare file/registro installati | COMPLETED |
| Q-04 | Firma SHA-256, nessun segreto nel repo, niente certificati fittizi, build non firmata identificata | IMPLEMENTED / firma BLOCKED |
| Q-05 | Pubblicare hash, versione, changelog, SBOM, commit, test, firma, limitazioni | IMPLEMENTED (BUILD_INFO, SHA256SUMS, CHANGELOG) |
| C-01 | Pipeline 13 passi | IMPLEMENTED (firma: manuale) |
| C-02 | Least privilege, secret, PR non fidate | IMPLEMENTED |
| C-03 | SECURITY, CONTRIBUTING, CHANGELOG, CODEOWNERS, template, policy vulnerabilità, upstream, release | COMPLETED (owner da definire) |
| C-04 | Nessun push/remote/release senza autorizzazione | COMPLETED |

### §27–§31

| Req | Requisito | Stato |
|---|---|---|
| DOC-01 | Struttura `docs/` e 27 documenti | COMPLETED (`LICENSE` = `LICENSE.md`) |
| DOC-02 | Guida utente passo-passo (23 voci) e concetti (13) | COMPLETED |
| DOC-03 | Esempio uGeo-Dev e XML VB.NET | COMPLETED |
| DOC-04 | Studio documentazione originale, link verificati | COMPLETED (tutti i link HTTP 200; `docs.jexusmanager.com` → 301) |
| LIC-01 | Licenza MIT verificata, copyright e notice mantenuti, About con attribuzione, asset grafici | COMPLETED (icone upstream: licenze in README upstream/notice) |
| RM-01 | Roadmap separata | COMPLETED |
| ACC-01 | Criteri di accettazione 1.0.0 | vedi §4 |

## 4. Criteri di accettazione 1.0.0 (§31)

| Criterio | Esito |
|---|---|
| Compila; build documentata e ripetibile | ✅ |
| Funzionalità principali IIS Express | ✅ (E2E) |
| Senza privilegi amministrativi | ✅ |
| Branding | ✅ (logo provvisorio) |
| Licenza rispettata; attribuzioni | ✅ |
| Dipendenze inventariate; vulnerabilità valutate; nessuna Critical aperta | ✅ |
| Accesso file centralizzato dove possibile; residui documentati | ✅ |
| Whitelist e Default Deny verificati; traversal/bypass superati | ✅ |
| Telemetria/update/comunicazioni esterne rimosse | ✅ |
| Offline verificato | ⚠️ verifica in VM pendente |
| Backup, ripristino, logging, segreti non nei log, accessi negati tracciati | ✅ |
| Operazioni privilegiate disabilitate/controllate | ✅ |
| Limiti isolamento documentati | ✅ |
| Config IIS Express gestite; VB.NET Web Forms verificato | ✅ |
| Diagnostica funzionante | ⚠️ funzionante upstream, test automatici assenti |
| Installer verificabile; SHA-256; SBOM | ✅ (non firmato) |
| Documentazione completa; test eseguiti e documentati; rischi dichiarati | ✅ |
| Nessuna modifica non autorizzata al sistema | ✅ |
| **Approvazione IT** | ❌ **BLOCKED** (M18) |

**Esito**: uHost 1.0.0 è un *release candidate tecnico* **non ancora distribuibile**: mancano firma con certificato aziendale, verifiche manuali in VM e approvazione IT.

## 5. Stato al hardening 1.1 (branch `feature/hardening-1.1`, 2026-12-09)

Versione del prodotto invariata (1.0.0) fino alla definizione del perimetro della release. Test all'ultima esecuzione completa: `Security.Tests` 184/184, `IntegrationTests` 40/40, `OsEnforcementTests` 24/24 + 1 Skipped (identità dedicata: solo VM), upstream entro `known-test-failures.txt`.

### 5.1 Milestone

| ID | Milestone | Stato 1.1 | Mancante |
|---|---|---|---|
| M2 | Independent Build | TESTED — script di build/test/SBOM versionati; build da clone pulito senza submodule (§5.4) | — |
| M3 | Attack Surface Reduction | **VERIFIED** — Jexus, PHP, IIS completo, Server Certificates, operazioni dell'helper rimossi fisicamente | — |
| M4 | Secure File Access | **VERIFIED** con rilievi risolti (owner della policy, hard link, shell) | TOCTOU per nome in scrittura (R-14), regole cartella dati (R-27) |
| M5 | Windows Isolation | IMPLEMENTED/TESTED (Job Object, VERIFIED) · PoC TESTED · Restricted Token come opzione di policy **TESTED** (E2E di produzione; non ancora verificato indipendentemente) · script IT **IMPLEMENTED** (non eseguiti in VM) | esecuzione in VM; verifica indipendente dell'opzione |
| M6 | Network Security | TESTED; rilievo "localhost = filtro Host" dichiarato | firewall inbound (IT), verifica offline in VM |
| M8 | Audit Logging | TESTED; masking esteso (VERIFIED dopo fix) | audit failure visibile (R-27) |
| M9 | IIS Express Features | TESTED — HTTPS, Windows auth, Web Forms precompilati C#/VB aggiunti | più configurazioni contemporanee; targeting pack 4.6.2/4.8 |
| M13 | Automated Testing | TESTED — nuova suite Operating System Enforcement Tests | identità dedicata in VM |
| M17/M18 | Release Candidate / Enterprise Validation | **BLOCKED** — firma aziendale, approvazione IT, verifiche in VM | invariato |

### 5.2 Matrice per requisito (Master Prompt)

| Req. | Requisito | Implementato | Testato | Verificato indip. | Bloccato | Da implementare |
|---|---|---|---|---|---|---|
| §8 | Riduzione superficie: IIS completo, remoti, Jexus, PHP, certificati, update, download, elevazione automatica | ✅ rimozione fisica (1.1) | ✅ build/test upstream | ✅ | — | — |
| §9.1–9.2 | Default Deny, whitelist granulare, policy aziendale non aggirabile | ✅ | ✅ | ✅ dopo fix owner (gap 1) | — | — |
| §9.3–9.4 | Percorsi autorizzabili / protetti | ✅ | ✅ | ⚠️ parziale (cartella dati, R-27) | — | regole per sottocartella |
| §9.5 | Validazione percorsi, link, hard link, TOCTOU | ✅ | ✅ | ✅ lettura; ⚠️ scrittura per nome | — | rinomina relativa all'handle |
| §6.1 / R-1.1 | Inventario completo e migrazione degli accessi applicativi | ✅ (diagnostiche, albero sito, cartelle web.config, CLI) | ✅ | ✅ (classificazione residui) | — | — |
| §10 | Sicurezza reale Windows: analisi tecnologie | ✅ con misure (PoC) | ✅ `OsEnforcementTests` | ✅ (validità dei test) | — | — |
| §10 | ACL NTFS / policy protetta / eseguibili e DLL | ✅ script reversibili + verifica owner nel prodotto | ⚠️ ACL progetti provato su `%TEMP%`; script admin non eseguiti | — | **BLOCKED**: esecuzione richiede VM/IT autorizzati | eseguire in VM |
| §10 | Job Objects / restrizioni processi figli | ✅ produzione | ✅ kernel + E2E | ✅ | — | — |
| §10 | Restricted Token / AppContainer / identità dedicate | ✅ laboratorio; ✅ RT in produzione come opzione `RestrictIisExpressToken` (off di default) | ✅ RT (lab + E2E di produzione), AppContainer; identità: Skipped | ✅ laboratorio; opzione di produzione: da verificare | identità: **BLOCKED** (account solo in VM) | test del debug VS con l'opzione attiva |
| §10 | Broker / IPC | ✅ nessuna IPC; helper validato lato elevato | ✅ helper reale | ✅ dopo fix (gap 5, 6, 15) | — | broker con named pipe (roadmap) |
| §11 | Rete: offline, NetworkPolicy, firewall | ✅; revoca offline; nomi locali via file hosts | ✅ | ⚠️ "localhost" = filtro Host (R-25) | firewall: decisione IT | regola inbound (IT) |
| §13 | Audit, masking | ✅ | ✅ | ✅ dopo fix masking | — | indicatore errori audit |
| §14.3 | Binding HTTPS, hostname, porte < 1024 | ✅ HTTPS localhost; nomi locali e porta 80 con URL ACL esistente | ✅ | — | porta 80/`ugeo`: richiede amministratore una volta (script) | — |
| §16 | HTTP.sys: modifiche solo tramite gate | ✅ | ✅ | ✅ | — | — |
| §17 | Processi: un solo launcher | ✅ anche CLI (1.1) | ✅ | ✅ | — | — |
| §21 | Supply chain: dipendenze/binari non necessari | ✅ D-01..D-06; Serilog, Mono.Security, BouncyCastle rimossi | ✅ build | — | — | traffico telemetria IIS Express da verificare in VM (R-22) |
| §23 | E2E: HTTPS, autenticazione, progetto compilato | ✅ | ✅ | ✅ (eseguiti) | — | più configurazioni; 4.6.2/4.8 con targeting pack |
| §23 | Test di sicurezza OS (canary) | ✅ | ✅ | ✅ con riserve (vedi verifica §16) | — | skip esplicito se IIS Express manca |
| §25 | Installer: nessuna modifica di sistema | ✅ | ✅ build MSI | — | firma: **BLOCKED** | — |
| §31 | Approvazione IT | — | — | — | **BLOCKED** | — |

### 5.3 Rilievi aperti (dettaglio in INDEPENDENT_VERIFICATION_1.1, SECURITY_REVIEW_2026-12-09 e RISK_REGISTER)

Revisione completa del 2026-12-09: 1 alto e 11 medi corretti; test `Security.Tests` 269/269, `IntegrationTests` 40/40, `OsEnforcementTests` 24/24 + 1 Skipped. Nuovi rilievi aperti: R-32, R-33.

R-14 (TOCTOU per nome), R-22 (telemetria IIS Express), R-23 (ACL progetti prima del Restricted Token), R-24 (script admin non eseguiti), R-25 (binding locali = filtro Host), R-26, R-27, R-28.

### 5.4 Evidenze di build
Build completa (`build\build.ps1 -Msi -IntegrationTests`) eseguita da un **clone pulito** del branch, senza submodule: vedi CHANGELOG.
