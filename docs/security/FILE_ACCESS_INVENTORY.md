# Inventario degli accessi al file system

Metodo: ricerca di `File.*`, `Directory.*`, `FileInfo`, `DirectoryInfo`, `FileStream`, `StreamReader/Writer`, `XDocument.Load/Save`, `Path.GetTempFileName`, `Registry`, P/Invoke, processi figli; poi lettura dei metodi e dei chiamanti (flussi indiretti, es. `CommitChanges → Application.Save → FileContext.Save`). Progetti esclusi: test, submodule, `IIS.LanguageServer` (fuori solution).

Legenda rischio: C=Critical, H=High, M=Medium, L=Low, I=Informational. "SFAL" = passa dal Secure File Access Layer.

## 1. Accessi centralizzati (SFAL)

| # | Progetto / File / Metodo | Operazione | Percorso e origine | Motivazione | Permesso | Dati sensibili | Rischio upstream → uHost | Modifica |
|---|---|---|---|---|---|---|---|---|
| A1 | Microsoft.Web.Administration / `FileContext.LoadDocument` | Read | `applicationhost.config` (connessione utente, `.vs`, globale) | Caricare la configurazione | Read | Connection string, credenziali vdir | M → L | `Files.OpenRead` + `SafeXml`, verifica handle |
| A2 | `FileContext.Save` (via `ServerManager.CommitChanges`, `Application.Save`, `Site.Save`) | Write | applicationhost.config, web.config dei siti | Salvare modifiche | Write | idem | **M** (non atomico, errori ignorati) → L | `Files.WriteAllBytes`: autorizzazione, backup cifrato, atomic replace, audit |
| A3 | `FileContext.EnsureDocumentExists` | Create + Read | `web.config` nella cartella fisica del sito | Creare web.config quando serve | Create | — | L → L | SFAL; la cartella deve essere autorizzata (Create); 1.1: anche la creazione della cartella mancante richiede `Authorize(Create)` |
| A4 | `ConfigurationElement` (attributo `configSource`) | Read | file referenziato dal config | IIS `configSource` | Read | possibili segreti | **M** (traversal) → L | `ResolveWithin` + SFAL |
| A5 | `AspNetCoreHelper.FixConfigFile` | Read+Write | config passato da riga di comando | Abilitare ANCM | Read/Write | — | M (scrittura senza backup) → L | SFAL |
| A6 | `AspNetCoreHelper.FindSingleProject/LoadProject` | Enumerate+Read | `*.csproj` nella cartella del sito | Riconoscere progetti SDK | Enumerate/Read | — | L | SFAL non interattivo |
| A7 | `MainForm.LoadIisExpress / actSave` | Read/Write | `%LOCALAPPDATA%\UrbiStat\uHost\lists\iisExpressList` | Elenco connessioni | Read/Write | percorsi | L | SFAL, atomico; **nessuna credenziale** |
| A8 | `SecurityCenterForm` (confronto/snapshot/ripristino) | Read/Write | file di config scelti dall'utente | Backup e ripristino | Read/Write | segreti nel diff (solo a video) | — | SFAL |
| A9 | `VsDiagDialog` (diagnostica VS) | Enumerate + Read | `*.csproj` nella cartella del sito, `Properties\launchSettings.json` | Analisi diagnostica del progetto | Enumerate/Read | — | M → L | SFAL non interattivo (`Interactive = false`), XML via `SafeXml`; ex C1 (1.1) |
| A10 | `KestrelDiagDialog` (diagnostica ASP.NET Core) | Read | `<app>.runtimeconfig.json` nella cartella fisica | Versione runtime | Read | — | L | SFAL non interattivo; ex C2 (1.1). Restano solo controlli di esistenza/versione di DLL di sistema (`FileVersionInfo`, informativo) |
| A11 | `ManagerTreeNode.LoadChildren` (albero del sito) | Enumerate | cartella fisica del sito | Mostrare le sottocartelle | Enumerate | — | L | `Files.EnumerateDirectories` non interattivo (1.1): cartelle non autorizzate non mostrate, reparse point saltati |

## 2. Accessi interni del livello di sicurezza (fidati, cartelle private)

| # | Componente | Percorso | Protezione |
|---|---|---|---|
| B1 | `AuditLogger` | `%LOCALAPPDATA%\UrbiStat\uHost\logs\audit-*.jsonl` | ACL owner-only, masking, rotazione, retention |
| B2 | `BackupManager` | `%LOCALAPPDATA%\UrbiStat\uHost\backups\<file>-<hash>\` | ACL owner-only, DPAPI CurrentUser, SHA-256 verificato |
| B3 | `SecurityPolicyLoader` | `%ProgramData%\UrbiStat\uHost\policy.json` (sola lettura; rifiutata se scrivibile da utenti standard), `%LOCALAPPDATA%\UrbiStat\uHost\settings.json` | dimensione massima 1 MB, JSON tipizzato |
| B4 | `CrashReporter` | `%LOCALAPPDATA%\UrbiStat\uHost\crash\` | masking |
| B5 | `AtomicFile` | file temporaneo `.<nome>.uhost-<guid>.tmp` nella stessa cartella del target | `CreateNew`, WriteThrough, verifica SHA-256, rimosso sempre (`finally`) |
| B6 | `SecureDirectory` | creazione cartelle private | DACL esplicita |

## 3. Accessi residui non centralizzati

Inventario rifatto in 1.1 (ricerca di `File.*`, `Directory.*`, `FileInfo`, `DirectoryInfo`, stream, `XDocument.Load`, `Process.Start` sui progetti distribuiti, più lettura dei metodi). Migrazioni 1.1: C1/C2 → A9/A10; elenco cartelle del sito → A11; creazione cartella di `web.config` → A3 (prima autorizzazione); parsing degli schema con `SafeXml`. Eliminati con il codice: C3 (PHP), C10 (Certificates), C11/C13 (Jexus), C12 (IIS completo). Gli accessi restanti sono **metadati** (esistenza), **percorsi fidati** (Program Files/cartella di installazione) o **destinazioni scelte esplicitamente dall'utente**.

| # | File / Metodo | Operazione | Origine percorso | Rischio | Motivazione del mantenimento |
|---|---|---|---|---|---|
| C4 | `BindingDiagDialog`, `KestrelDiagDialog`, `SslDiagDialog`, `VsDiagDialog` "Save report" | Write | `SaveFileDialog` (utente) | L | destinazione scelta dall'utente; contenuto mascherato (`SecretMasker`) |
| C5 | `SecurityCenterForm` export log | Write | `SaveFileDialog` | L | idem; eventi già mascherati |
| C6 | `FileContext` costruttore (`File.Exists`, `Directory.Exists`) | Metadata | config | I | solo esistenza; contenuto via SFAL |
| C7 | `IisExpressServerManager.GetSchemaFiles`, `ServerManager.GetSchemaFiles`, `FileContext.LoadSchemasFromMode` | Enumerate/Read | `Program Files\IIS Express\config\schema`, cartella di installazione | I | percorsi non scrivibili dagli utenti; XML con `SafeXml` (1.1) |
| C8 | `AboutDialog` | Read | cartella di installazione (licenze) | I | fidata |
| C9 | `CertificateInstaller` (helper elevato) | Read store LocalMachine (sola lettura) | argomenti validati lato elevato | L | 1.1: niente PFX/password, niente file risultato, **nessun file di log** (esito = exit code) |
| C14 | `AppCmdEngine.WriteOutput` (`/resultFile`) | Write | argomento esplicito del chiamante CLI | L | destinazione scelta dall'utente come un `SaveFileDialog`; contiene solo l'output del comando. Mantenuto diretto: il test upstream `ResultFileIsWritten` scrive in `%TEMP%` non autorizzato |
| C15 | `MainForm` (`File.Exists` della config globale e della lista connessioni), `BrowsePage`, `SolutionTypePage`, `NewMappingDialog` | Metadata | config/selezione utente | I | solo esistenza; le letture passano dallo SFAL (A1, A7) |
| C16 | `KestrelDiagDialog` (`File.Exists` + `FileVersionInfo` di moduli ANCM, `msvcp140.dll`, eseguibile del sito) | Metadata | config, System32 | I | versione/esistenza per la diagnostica |
| C17 | `LoggingFeature`, `TraceFailedRequestsFeature` (cartella dei log) | Metadata | config | I | 1.1 (revisione 2026-12-09): percorso validato con `ShellTarget.RequireLocalDirectory` (locale, esistente, niente UNC) prima di qualsiasi accesso, poi `DialogHelper.Explore`; prima un `Directory.Exists` non validato poteva contattare una condivisione di rete e l'apertura falliva |
| C18 | `AspNetCoreHelper` (`File.Exists` di `dotnet`, dev server) | Metadata | config/PATH di sistema | I | rilevamento runtime |
| C19 | `CertificateInstallerLocator`, `Helper`, `ServerManager.Exists` | Metadata | cartella di installazione | I | — |
| C20 | `CrashReporter` | Write | `%LOCALAPPDATA%\UrbiStat\uHost\crash` | L | cartella privata (B4) |
| C21 | `LanguageServerSchemaService` (`XDocument.Load`) | Read | schema | I | usato solo da `IIS.LanguageServer`, fuori dalla solution/distribuzione |

## 4. Accessi tramite processi figli e librerie

- **IIS Express**: legge/scrive con l'identità dell'utente i propri file (config, log in `Documents\IISExpress\Logs`, `TraceLogFiles`, cartelle fisiche dei siti, `Temporary ASP.NET Files`). **Non** è soggetto allo SFAL: vedi [THREAT_MODEL](THREAT_MODEL.md) e [WINDOWS_ISOLATION](WINDOWS_ISOLATION.md). 1.1: gira in un Job Object (ciclo di vita, nessun limite sui file); il PoC dimostra che un Restricted Token impedisce a IIS Express e all'app ospitata di leggere i file concessi solo all'utente.
- **CLI `appcmd` (1.1)**: avvio/arresto dei siti tramite `SecureProcessLauncher` (prima `Process.Start` diretto).
- **Applicazione web ospitata**: accesso libero entro i diritti dell'utente. Non limitabile da uHost senza isolamento OS.
- ~~**Microsoft.Diagnostics.Tracing.TraceEvent**~~ (JexusManager.Shared): rimosso in 1.1 (riferimento inutilizzato, vedi DEPENDENCY_AUDIT D-07).
- **Caricamenti dinamici di DLL**: nessun `Assembly.Load*` da percorsi esterni; IIS Express carica i moduli nativi dichiarati in `applicationhost.config` (`globalModules`) — rischio intrinseco di IIS Express.

## 5. Registro di Windows

| File | Chiave | Op. | Note |
|---|---|---|---|
| Features.Authentication (5 feature) | `HKLM\Software\Microsoft\InetStp\Components` | Read | rilevamento moduli IIS |
| BindingDiagDialog, SslDiagDialog | `HKLM\System\CurrentControlSet\Control\SecurityProviders\SCHANNEL` | Read | diagnostica TLS |
| `Microsoft.Web.Management/Client/PreferencesStore` | preferenze UI | Read/Write | HKCU (upstream) |
| MSI | nessuna chiave di registro propria | — | keypath = `uHost.exe` |
| *Rimosso* | `HKCU\Software\LeXtudio\JexusManager\LastUpdateCheck` | — | eliminato con l'update check |

## 6. Aggiunte dopo la verifica indipendente (1.1)

| # | Componente | Operazione | Percorso | Rischio | Nota |
|---|---|---|---|---|---|
| C22 | `HostsFile` (NetworkPolicy) | Read | `%windir%\System32\drivers\etc\hosts` | I | sola lettura, file modificabile solo da amministratori; riconosce nomi locali mappati solo a loopback, nessuna query DNS |
| C23 | `SecureDirectory.IsAdministrativelyProtected` | Read ACL/owner | policy aziendale e antenati sotto ProgramData | I | metadati di sicurezza |
| C24 | `RestrictedIisExpressFolders` (`Directory.CreateDirectory`, `SetAccessControl`) | Write ACL | cartelle dei siti, config IIS Express, log/temp IIS Express | I | solo con `RestrictIisExpressToken`; ACE `RESTRICTED` limitate a quanto autorizzato dallo SFAL (revisione 2026-12-09), vedi R-30 |
| C26 | `UHostAutoStart` (`Registry`, `Directory.GetFiles`, `File.Move`) | Write | `HKCU\…\Run\uHost` (solo su richiesta dell'utente, audit `AutoStart.Enable/Disable`); collegamenti `IIS Express - *.lnk` della cartella Esecuzione automatica spostati in `%LOCALAPPDATA%\UrbiStat\uHost\startup-shortcuts-backup` solo dopo conferma | I | per utente, reversibile, nessun privilegio; audit `AutoStart.LegacyShortcut` |
| C25 | `AspNetCoreHelper` (output del progetto) | Metadata | `bin\Debug\<tfm>` del sito | I | 1.1: `TargetFramework`/versioni validati, percorso confinato nella cartella del sito, esistenza verificata tramite SFAL |
| — | `SecureFileService.VerifyHandle` | — | — | — | 1.1: file con più hard link rifiutati anche in lettura |
| — | `ShellTarget` | — | `physicalPath` della configurazione | — | 1.1: verso Explorer/Proprietà solo cartelle locali esistenti |
