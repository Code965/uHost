# Architettura di uHost 1.0.0

## 1. Panoramica

uHost è un'applicazione WinForms .NET 10 (x64) derivata da Jexus Manager. Mantiene la struttura di IIS Manager (Connections a sinistra, Features View al centro, Actions a destra) e la libreria `Microsoft.Web.Administration` re-implementata upstream, a cui uHost aggiunge un livello di sicurezza centralizzato: **`UrbiStat.uHost.Security`**.

### Architettura attuale (upstream)

```mermaid
flowchart TB
  UI["JexusManager.exe (WinForms)\nUpdateHelper (Octokit→GitHub)"] --> SH["JexusManager.Shared\nDialogHelper, BindingUtility"]
  UI --> FEAT["JexusManager.Features.* (27)\n+ Jexus + PHP Manager"]
  FEAT --> MWM["Microsoft.Web.Management"]
  SH --> MWA["Microsoft.Web.Administration\nFileContext (File.*), IisExpressServerManager"]
  MWA -->|"cmd /c + runas"| CI["CertificateInstaller.exe\n(cercato anche nella cwd)"]
  CI --> IIS["iisexpress.exe"]
  MWA -->|HttpClient| JEXUS["Jexus server remoto"]
  MWA -->|"dotnet restore/build"| DOTNET["dotnet.exe"]
  UI -->|WebClient| MSFT["builds.dotnet.microsoft.com"]
```

### Architettura uHost

```mermaid
flowchart TB
  subgraph App["uHost.exe (utente standard)"]
    UI["MainForm + Security Center\nAccessRequestDialog, AboutDialog"]
    FEAT["Features IIS Express\n(Jexus, PHP, Server Certificates, IIS completo: rimossi in 1.1)"]
    MWA["Microsoft.Web.Administration\nFileContext, IisExpressServerManager,\nPrivilegedHelper"]
    SEC["UrbiStat.uHost.Security\nSecureFileService · PathValidator · AccessPolicy\nPermissionManager · SecurityPolicyLoader\nAuditLogger · SecretMasker · BackupManager · AtomicFile\nNetworkPolicy · ElevationGate · SecureProcessLauncher\nNativeProcess · AuthenticodeVerifier · SafeXml · SecurityStatus"]
    UI --> FEAT --> MWA --> SEC
    UI --> SEC
  end
  SEC -->|"CreateProcessW sospeso, handle list,\nAuthenticode Microsoft, Job Object"| IIS["iisexpress.exe (x64/x86)\nin Job Object kill-on-close"]
  SEC -. "ElevationGate (off)" .-> HELP["CertificateInstaller.exe (runas, solo cartella app;\nsolo SSL binding / URL ACL)"]
  POL[("policy.json %ProgramData%")] --> SEC
  SEC --> DATA[("%LOCALAPPDATA%\\UrbiStat\\uHost\nsettings · logs · backups · crash")]
  CLI["JexusManager.AppCmd.exe (CLI)"] --> MWA
  CLI -->|"avvio siti via SecureProcessLauncher (1.1)"| SEC
```

I dati privati sono in `%LOCALAPPDATA%\UrbiStat\uHost` e la policy in `%ProgramData%\UrbiStat\uHost`: il nome di cartella `UrbiStat` è mantenuto per compatibilità con policy e dati esistenti.

## 2. Mappa dei progetti

| Progetto | Responsabilità | Dipendenze principali | Necessario per uHost | Modifiche uHost |
|---|---|---|---|---|
| `JexusManager` (→ `uHost.exe`) | GUI, albero connessioni, dialog principali, diagnostiche | tutti i Features, Shared, MWA | Sì | branding, Security Center, startup sicuro, rimozioni |
| `JexusManager.Shared` | helper UI, binding, dialog | MWA, MWM, TraceEvent | Sì | `ProcessStart` con policy, `PrivilegedHelper`, cartelle private, `CrashReporter`, `UHostBrand` |
| `JexusManager.Features.*` (23) | moduli IIS (Default Document, Handlers, MIME, Modules, Rewrite, Auth, Authorization, Request Filtering, IP Security, Logging, FRT, Caching, Compression, HTTP API, ecc.) | Shared, MWM | Sì | HttpApi: elevazione via helper |
| ~~`JexusManager.Features.Jexus` / `.PHPManager(.Server)` / `.Certificates`~~ | Jexus, PHP Manager, Server Certificates | — | — | **rimossi** in 1.1 (con `IisServerManager`, `Tests.IIS`, binari `lib/`) |
| `Microsoft.Web.Administration` | modello config IIS (re-implementazione), server manager | AppHostFileProvider, Security | Sì | SFAL, launcher, configSource, SafeXml, fix `SiteCollection.Add` |
| `Microsoft.Web.Management` | framework moduli/servizi in-process | MWA | Sì | client name |
| `Microsoft.Web.Configuration.AppHostFileProvider` | logging helper, provider | — | Sì | nessuna |
| `JexusManager.Breadcrumb`, `JexusManager.Notifications`, `lib/CheckBoxComboBox` | controlli UI | — | Sì | nessuna |
| `JexusManager.CLI` (`JexusManager.AppCmd.exe`) | clone `appcmd` | MWA | Sì (minimo) | policy uHost, modalità IIS rimossa, avvio siti via `SecureProcessLauncher` (1.1) |
| `CertificateInstaller` | helper privilegiato (solo SSL binding e URL ACL dal 1.1) | Security (masking) | Solo con elevazione abilitata | invocato solo via `PrivilegedHelper` |
| **`UrbiStat.uHost.Security`** | sicurezza centralizzata | ProtectedData, System.Management | Sì | **nuovo** |
| **`UrbiStat.uHost.Security.Tests`**, **`UrbiStat.uHost.IntegrationTests`** | test | xunit | — | **nuovi** |
| **`UrbiStat.uHost.IsolationLab`**, **`.IsolationLab.Probe`** | laboratorio di isolamento Windows (Restricted Token, Low IL, AppContainer, identità dedicata) | Security | No (mai distribuiti) | **nuovi** (1.1) |
| **`UrbiStat.uHost.OsEnforcementTests`** | Operating System Enforcement Tests | IsolationLab, xunit | — | **nuovo** (1.1) |
| `Tests`, `Tests.JexusManager` | test upstream | — | — | setup policy di laboratorio, 1 skip motivato |
| `Setup.uHost` | MSI WiX v5 | WixToolset.Sdk | — | **nuovo** (sostituisce `Setup/` WiX v3) |
| `IIS.LanguageServer(.Tests)`, `JexusManager.*.Demo`, `Setup/` | upstream, fuori solution | — | No | non toccati |

## 3. Accesso al file system e autorizzazione

```mermaid
sequenceDiagram
  participant C as Chiamante (FileContext, UI)
  participant F as SecureFileService
  participant V as PathValidator
  participant P as AccessPolicy
  participant U as AccessRequestDialog
  participant B as BackupManager
  participant A as AuditLogger
  C->>F: WriteAllBytes(path, data, context)
  F->>V: Validate(path) (sintassi, UNC, ADS, link, destinazione reale)
  V-->>F: apparent + real path
  F->>P: Evaluate(apparent), Evaluate(real)
  alt negato e regole utente consentite e nessun deny
    F->>U: AccessRequest (percorso, motivo, progetto, permesso)
    U-->>F: Deny / AllowOnce / AllowFile / AllowDirectory
    F->>A: Security.AccessRequest
  end
  alt negato
    F->>A: Security.AccessDenied
    F-->>C: SecureFileAccessDeniedException
  else consentito
    F->>F: verifica target (no symlink, link count = 1, real path autorizzato)
    F->>B: Backup(contenuto attuale) [DPAPI, retention]
    F->>F: AtomicFile (temp + flush + SHA-256 + File.Replace)
    F->>A: File.Write
  end
```

Lettura: `OpenRead` apre il file e **ri-verifica la destinazione reale sull'handle** (`GetFinalPathNameByHandle`) prima di restituire lo stream (mitigazione TOCTOU), poi limita la dimensione.

## 4. Merge delle policy

```mermaid
flowchart LR
  D["Default sicuri\n(tutto false, audit/backup/cifratura on)"] --> M{Merge}
  E["policy.json enterprise\n(rifiutata se scrivibile da non-admin)"] --> M
  U["settings.json utente"] --> M
  M --> S["SecuritySettings effettivi"]
  M -. "flag Allow*: enterprise AND utente" .- S
  M -. "audit/backup: enterprise forza; utente può solo attivare" .- S
  M -. "regole utente: solo se AllowUserPathRules,\nmax MaxUserPermission, non troppo ampie" .- S
  M -. "deny: built-in ∪ enterprise ∪ utente (prevalgono)" .- S
```

## 5. Avvio e arresto di IIS Express

```mermaid
sequenceDiagram
  participant UI as Site Start
  participant M as IisExpressServerManager
  participant N as NetworkPolicy
  participant L as SecureProcessLauncher
  participant W as NativeProcess
  UI->>M: Start(site)
  M->>M: binding richiede admin? → errore (mai elevare)
  M->>N: CheckBinding(ogni binding)
  M->>M: AspNetCoreHelper.GetLauncherEnvironment (nessuna build)
  M->>L: StartIisExpress(config, siteId, x86?, env)
  L->>L: FindIisExpress: Program Files + Authenticode "O=Microsoft Corporation"
  L->>L: argomenti strutturati, env scrubbing
  L->>W: CreateProcessW (handle list: pipe + NUL), cwd = cartella IIS Express
  W-->>L: processo + output
  L->>L: uscita entro 3 s → errore con output mascherato
  L-->>M: pid (registrato con start time)
  Note over UI,L: Stop: WMI (exe + command line) → owner via token → se non avviato da questa sessione, conferma utente → Kill + audit
```

## 6. Backup e ripristino

```mermaid
flowchart LR
  W["Scrittura autorizzata"] --> R["Legge contenuto attuale"] --> E["DPAPI (CurrentUser) + SHA-256"] --> S[("backups/<file>-<hash>/\n<timestamp>.bak.dpapi + .json")]
  S --> RET["Retention: N versioni / giorni\n(snapshot manuali esclusi)"]
  S --> RS["Ripristino: decifra → verifica SHA-256 →\nscrittura via SFAL (backup dello stato corrente)"]
  S --> DF["Confronto LCS con il file attuale (solo a video)"]
```

## 7. Logging

```mermaid
flowchart LR
  EV["Evento (tipo, severità, operazione, risorsa, progetto, esito, motivo)"] --> MASK["SecretMasker"] --> J[("audit-YYYYMMDD[-NNN].jsonl\nACL owner-only")]
  J --> ROT["Rotazione per dimensione · retention giorni"]
  J --> SC["Security Center: ricerca, filtro 'solo negati', export mascherato"]
  EX["Eccezioni non gestite"] --> CR[("crash-*.txt mascherati")]
```

I log sono **applicativi**: non sono a prova di manomissione. Evidenze OS (Event Log, Sysmon, firewall log) restano separate e gestite da IT.

## 8. Confini di sicurezza e comunicazioni di rete

Vedi [THREAT_MODEL](../security/THREAT_MODEL.md) (diagramma dei confini) e [NETWORK_ACCESS_INVENTORY](../security/NETWORK_ACCESS_INVENTORY.md).

```mermaid
flowchart LR
  U["uHost.exe"] -->|nessuna connessione\n(policy loopback-only)| X(("Internet"))
  U -->|link esterni: solo se AllowExternalLinks| BR["Browser"]
  BR --> X
  BR -->|localhost:porta| IIS["iisexpress.exe"]
  IIS --> APP["App ospitata"] -->|non filtrato da uHost| DB[("DB/servizi")]
  LAN(("LAN")) -.->|binding esposti rifiutati| IIS
```

## 9. Process isolation e broker privilegiato

```mermaid
flowchart TB
  U["uHost.exe (Medium IL, utente standard)"] -->|"CreateProcessW\nno handle inheritance\nenv filtrato"| IIS["iisexpress.exe (stesso utente, Medium IL)"]
  U -->|"ElevationGate → conferma → UAC"| H["CertificateInstaller.exe (High IL)\nswitch whitelist, valori validati"]
  H --> SYS["HTTP.sys / LocalMachine cert store"]
  F["Futuro: broker come servizio Windows\n(contratto minimo, named pipe, SID check)"] -.-> SYS
```

## 10. Decisioni

Vedi [`docs/decisions/`](../decisions/).
