# Changelog

Formato basato su *Keep a Changelog*; versioni secondo SemVer.

## [Unreleased] — hardening 1.1

Versione del prodotto invariata (1.0.0) finché non è definito il perimetro della release.

### Added (CI/CD)
- Workflow **uHost Release**: su tag `vX.Y.Z` (o avvio manuale con la versione) build, test e pubblicazione di una GitHub Release con MSI, ZIP, SBOM e `SHA256SUMS.txt`. `build.ps1 -Version` imposta la versione di assembly, MSI e SBOM. La CI gira anche sul branch `main`; CodeQL solo su repository pubblici.

### Added (siti sempre attivi)
- **Start sites at sign-in** (menu File): uHost si avvia all'accesso a Windows nell'area di notifica (`--background`, voce HKCU Run del solo utente) e avvia i siti con *Start automatically* (`serverAutoStart`, impostabile per sito) tramite il normale percorso di avvio (controlli, audit `AutoStart.Sites`, Job Object). Con l'opzione attiva la chiusura della finestra la nasconde e i siti restano attivi; si esce da File → Exit o dall'icona. Istanza singola per sessione (un secondo avvio porta in primo piano quella attiva). Proposta di spostare i vecchi collegamenti `IIS Express - *.lnk` dell'Esecuzione automatica. Policy invariate; nessun servizio, nessuna elevazione.

### Changed (grafica e marchio)
- **Grafica bianco/verde** (pacchetto `docs/design/uhost-redesign-green/`): tema chiaro con barra del titolo verde scuro, accento verde, nuovo logo (segnaposto della mappa con server) e `uhost.ico`, icone aggiornate. Stesso layout e stessi comandi.
- **Rimosso il marchio aziendale**: prodotto "uHost — Host Manager"; Company/Manufacturer `uHost`; installazione in `C:\Program Files\uHost`, menu Start "uHost"; gruppo firewall `uHost`; copyright delle modifiche "uHost contributors". Policy e comportamento invariati: le cartelle `%ProgramData%\UrbiStat\uHost` e `%LOCALAPPDATA%\UrbiStat\uHost` e i namespace `UrbiStat.uHost.*` restano per compatibilità con policy, impostazioni e backup esistenti.

### Added
- **Redesign grafico** (pacchetto `docs/design/uhost-redesign/`): tema scuro nero/arancione su tutta l'applicazione, nuovo logo e icona `uhost.ico`, title bar con wordmark, breadcrumb con stato connessione e refresh, pannello Connections con filtro e albero ridisegnato, status bar con conteggi/scope/stato sito; pagina del sito con testata (Browse, Restart, dettagli), funzionalità a tile per categoria o A–Z con filtro, pannello Actions raggruppato. Nessuna funzionalità rimossa: i nuovi controlli richiamano i comandi originali. Stato e limiti: `docs/design/REDESIGN_STATUS.md`.
- **Restricted Token per IIS Express** (policy `RestrictIisExpressToken`, off di default; approvato dall'utente): IIS Express e l'applicazione ospitata non possono aprire i file concessi solo all'utente, imposto da Windows; uHost concede a `RESTRICTED` solo le cartelle autorizzate nello SFAL, i log di IIS Express e un TEMP privato; avvio rifiutato se Windows non conferma il token ristretto. Test E2E sul percorso di produzione.
- **Job Object** per ogni `iisexpress.exe` (kill-on-close, nessun breakaway, `DIE_ON_UNHANDLED_EXCEPTION`, restrizioni UI); processo creato sospeso e assegnato prima di essere ripreso. Chiudendo uHost i siti avviati da uHost vengono arrestati (ADR-0009). Stato mostrato nel Security Center.
- Laboratorio di isolamento Windows (`UrbiStat.uHost.IsolationLab`, probe) e suite **Operating System Enforcement Tests**: Restricted Token, Low IL, AppContainer, identità dedicata (VM) su file canary in `%TEMP%`; PoC IIS Express isolato con Restricted Token (anche codice Web Forms ospitato bloccato da Windows).
- E2E: HTTPS sul certificato di sviluppo IIS Express, autenticazione Windows configurata da uHost, progetti Web Forms precompilati C# e VB.NET.
- `SecureFileService.EnumerateDirectories`; script reversibili in `tools/windows-hardening` (ACL progetti, protezione policy, firewall, verifica installazione) e `tools/isolation-lab` (identità di laboratorio).
- Script di build, test e SBOM versionati (`.gitignore` corretto): build completa da un clone pulito senza submodule.

### Changed
- Diagnostica VS (`.csproj`, `launchSettings.json`) e ASP.NET Core (`runtimeconfig.json`): letture tramite Secure File Access Layer con contesto non interattivo (ex accessi residui C1/C2); parsing JSON con `System.Text.Json` al posto di `Newtonsoft.Json`.
- Encoding esadecimale degli hash dei certificati con `Convert.ToHexStringLower` (.NET) al posto di `Portable.BouncyCastle` (D-01).
- `Microsoft.Extensions.Logging(.Abstractions)` e `System.ServiceProcess.ServiceController` allineati a 10.0.0 (D-05).

### Removed
- Codice Jexus dormiente: `JexusHelper`, `JexusServerManager`, `JexusManager.Features.Jexus`, pagine Server/Credentials del wizard di connessione, rami Jexus in albero, server feature, certificati; dipendenza `Microsoft.AspNet.WebApi.Client` (e `Newtonsoft.Json` transitivo) (D-02).
- PHP Manager (`JexusManager.Features.PHPManager`, `.Server`, submodule `phpmanager`), PHP Diagnostics (ex accesso residuo C3) e `ini-parser` (D-04); test upstream `PHPManagerModuleTestFixture`, non più compilabile.
- Pacchetto `Microsoft.VisualBasic` 10.4.0-preview (API già nel framework .NET) (D-03).
- IIS completo (`IisServerManager`, nodo e opzione del wizard, `ServerManager.OpenRemote`), progetto `Tests.IIS` e binari non verificabili `lib/` (`Paraffin.exe`, `Mono.Posix.dll`, `xmldiffpatch.dll`, `XmlDiffPatch.View.dll`) (D-06).
- Modulo Server Certificates (`JexusManager.Features.Certificates`) con `Mono.Security` e `BouncyCastle.Cryptography`.
- Helper privilegiato: Serilog e file di log; verbo `appcmd` (esecuzione di un programma arbitrario), avvio/arresto siti, import/rimozione certificati con password su riga di comando; `System.Management`, `Serilog.Settings.Configuration`.
- CLI `appcmd`: inoltro all'`appcmd.exe` di IIS completo.

- Nomi di sviluppo locali (es. `http://ugeo/`) mappati solo a loopback nel file hosts trattati come binding locali; porte ≤ 1024 consentite quando esiste già una URL ACL per l'utente (prima: elevazione sempre richiesta). Script amministrativo reversibile `Set-UHostLocalHostName.ps1`.
- Verifica indipendente documentata in `docs/security/INDEPENDENT_VERIFICATION_1.1.md`.

### Fixed
- Creazione/modifica di un sito con binding non `localhost` o porta ≤ 1024: i dialog caricavano la funzionalità HTTP API con il modulo sbagliato (`InvalidCastException`) e il dialog "Add Site" lasciava nella configurazione il sito parzialmente creato, che al salvataggio successivo diventava un **sito duplicato** (IIS Express: "Cannot add duplicate collection entry of type 'site'"). Ora la prenotazione URL è solo verificata (avviso, non errore), i nomi di sito duplicati sono rifiutati e un sito non completato viene sempre rimosso. Test di regressione `UnsavedSiteTestFixture`.

### Security
- **Revisione di sicurezza completa 2026-12-09** (`docs/security/SECURITY_REVIEW_2026-12-09.md`): 1 rilievo alto e 11 medi corretti. Lockdown se la policy aziendale è presente ma non utilizzabile; percorsi fisici dei siti controllati a ogni avvio; valori del `.csproj` confinati nella cartella del sito; helper elevato limitato alle voci di IIS Express e all'installazione per-macchina; password mai salvate in chiaro se la cifratura fallisce; Restricted Token con permessi minimi; token di variabili d'ambiente limitati alle Known Folders; rimossa la dipendenza TraceEvent (DLL native); mascheramento esteso; firme NuGet obbligatorie; script di aggancio VS con verifica dei collegamenti. +85 test.
- (verifica indipendente) Policy aziendale accettata solo se file, cartella e antenati sotto ProgramData hanno owner amministrativo (gap High: policy falsificabile da utente standard).
- File con più hard link rifiutati anche in lettura; `Exists()` valuta il percorso reale.
- Percorsi della configurazione passati a Explorer/Proprietà solo come cartelle locali esistenti.
- Helper privilegiato: validazione lato elevato, nessun file di log; elevazione rifiutata se l'helper è in una cartella scrivibile; `AddReservedUrl` soggetto a `CheckBinding`.
- `SecretMasker`: JSON, variabili `*_PASSWORD`, appSettings, machineKey, `ClientSecret`.
- SSL Diagnostics: revoca dei certificati offline. Security Center: avviso "binding locali = filtro Host".
- Eliminata la possibile esposizione a CVE-2024-29857/30171/30172 della linea `Portable.BouncyCastle` (nessuna libreria BouncyCastle distribuita).
- CLI `appcmd`: avvio/arresto di IIS Express tramite `SecureProcessLauncher` (prima `Process.Start` diretto e kill per riga di comando) (F-25).
- Helper privilegiato limitato a SSL binding/URL ACL; URL ACL concessa al SID dell'utente invece che a Everyone (R-07); log mascherato in cartella privata (R-11) (F-26).
- Creazione della cartella di `web.config` solo dopo autorizzazione SFAL (F-27); rimosso il ramo ShellExecute di `Explore` (F-28); elenco cartelle del sito tramite SFAL (F-29); schema IIS Express letti con `SafeXml`.

## [1.0.0] — release candidate tecnico (non firmato) — 2026-12-08

Base: Jexus Manager `c169dbe` (dopo `v14.0.11.0`).

### Added
- `UrbiStat.uHost.Security`: Secure File Access Layer (Default Deny, permessi granulari, validazione percorsi con risoluzione della destinazione reale e verifica sull'handle), policy aziendale/utente, audit log mascherato con rotazione, backup DPAPI con scrittura atomica e ripristino, Network Policy, Elevation Gate, launcher IIS Express (Authenticode Microsoft, `CreateProcessW` senza ereditarietà di handle, env scrubbing), `SafeXml`, stato delle protezioni.
- Security Center (stato, percorsi autorizzati con revoca, log con ricerca/export, backup con confronto/ripristino/snapshot), dialog di richiesta accesso, About con attribuzione, report di errore locali mascherati.
- Test: 159 unit/security, 11 end-to-end con IIS Express reale (statico, Web Forms VB.NET e C#, Classic + virtual directory, x86, binding esposto, porta occupata, XXE, ripristino).
- Build indipendente (`build/build.ps1`), SBOM CycloneDX, SHA-256, MSI per-machine WiX v5, script di firma, CI GitHub Actions least-privilege, gate sui fallimenti dei test upstream, Dependabot, CODEOWNERS, template.
- Documentazione completa in `docs/` e `CLAUDE.md`.

### Changed
- Target .NET 10 LTS (da .NET 9, fuori supporto).
- Eseguibile `uHost.exe`, branding uHost, versione fissa 1.0.0, build deterministica, lock file NuGet, sorgente NuGet unica con source mapping.
- Salvataggio configurazioni: autorizzato, atomico, con backup; gli errori non sono più ignorati.
- Dati privati in `%LOCALAPPDATA%\UrbiStat\uHost` (ACL owner-only) invece di `Documents\Jexus Manager`.
- Diagnostica ASP.NET Core solo offline; report esportati mascherati.
- CLI `appcmd`: stessa policy di uHost.

### Removed
- Update check GitHub (Octokit) e chiave di registro relativa; gestione Jexus web server; nodo IIS completo; PHP Manager; Server Certificates; "Run as administrator"; modalità IIS della CLI; `dotnet restore/build` automatici all'avvio dei siti; override `JEXUSMANAGER_BROWSER`; script dist/sign/CI upstream; dipendenze Octokit e GitVersion.MsBuild.

### Security
- Corretti: elevation hijacking dell'helper dalla cartella corrente (Critical); command injection in comandi elevati via `cmd /c` (Critical); build automatica di progetti non fidati; avvio IIS Express via shell ed ereditarietà degli handle; URL ACL automatiche per Everyone (mitigato); credenziali Jexus in chiaro; traversal in `configSource`; schemi dalla cartella corrente; DTD nel parsing XML; `explorer.exe` risolto via PATH; log di debug non mascherati.
- Corretto bug funzionale: `SiteCollection.Add` pubblico non assegnava l'id del sito.

### Known limitations
- Build non firmata (certificato aziendale mancante); verifiche manuali in VM e approvazione IT pendenti; logo provvisorio; vedi `docs/security/RISK_REGISTER.md`.
