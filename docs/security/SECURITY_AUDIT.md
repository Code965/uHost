# Security Audit — Jexus Manager → uHost 1.0.0

| Campo | Valore |
|---|---|
| Data | 2026-12-08 |
| Base analizzata | `c169dbe29cb1211f560898e3a5257a7a78ea2eb3` (master, 5 commit dopo il tag `v14.0.11.0` del 2026-08-16) — branch `upstream-baseline` |
| Ultima release upstream | `v14.0.11.0` (2026-08-18), asset `JexusManager_x64.msi`, `JexusManager_arm64.msi` |
| Licenza | MIT (verificata in `LICENSE.md` e via API GitHub, SPDX `MIT`) |
| Codice | 1.122 file C#, ~141.000 righe (esclusi submodule) |
| Metodo | lettura del codice, ricerca di API sensibili + analisi dei flussi, build e test reali, test E2E con IIS Express reale, ricerca web su documentazione/release/advisory |

> L'audit **non** dichiara uHost "sicuro". Elenca cosa è stato verificato, cosa è stato corretto, cosa resta e i limiti dell'analisi.

## 1. Scelta della base

La release `v14.0.11.0` precede di 5 commit il master; quei commit (`9a8af48`..`c169dbe`) sono solo correzioni di bug (gestione eccezioni, risoluzione percorsi, `appcmd`). È stato scelto **HEAD `c169dbe`** perché include correzioni senza nuove funzionalità. Il riferimento è conservato nel branch `upstream-baseline`. Vedi [ADR-0001](../decisions/ADR-0001-baseline-and-branching.md).

## 2. Repository, submodule, binari

| Elemento | Esito |
|---|---|
| Solution | `JexusManager.slnx` (SDK `.slnx`); `release.ps1` upstream referenzia ancora `JexusManager.sln` inesistente (script rotto) |
| Target | `net9.0-windows10.0.17763.0` (WinForms). **.NET 9 fuori supporto dal 10/11/2026** → retarget a .NET 10 LTS ([ADR-0002](../decisions/ADR-0002-net10-retarget.md)) |
| Submodule | `LanguageServer.Framework` (CppCXY, usato solo da `IIS.LanguageServer`, fuori solution) e `phpmanager` (usato dal provider PHP, rimosso da uHost; resta per i test upstream) |
| Binari vendorizzati in `lib/` | `Paraffin.exe` (harvest WiX upstream), `Mono.Posix.dll`, `xmldiffpatch.dll`, `XmlDiffPatch.View.dll` — **provenienza non verificabile**; non usati dalla build uHost (solo `Tests.IIS`, fuori solution). Elencati nello SBOM con SHA-256 |
| Chiavi strong-name | `*.snk` committate (prassi OSS; lo strong naming non è una misura di sicurezza) |
| Codice generato | `Resources.Designer.cs`, `Settings.Designer.cs`, CsWin32 (source generator), JSON release .NET in `JexusManager/Resources` (scaricati a build-time upstream) |
| SECURITY.md / advisory | Assenti upstream ("This project has not set up a SECURITY.md"); nessun advisory pubblicato. **L'assenza di advisory non è prova di sicurezza** |
| Hash pubblicati | Release notes upstream: solo **SHA-1**. GitHub espone digest SHA-256 degli asset. |
| Firma Authenticode MSI upstream | **Non verificata**: gli MSI non sono stati scaricati/eseguiti; documentazione e release notes non dichiarano firma/firmatario. `sign.ps1` esiste ma uno script di firma **non** prova che i binari distribuiti siano firmati. Verifica manuale: vedi §9 |
| Relazione sorgente↔binari upstream | Non documentata (nessuna build riproducibile o attestazione). **Limite dell'analisi** |
| Documentazione vs repo | README rimanda a `docs.jexusmanager.com` (301 → `docs.lextudio.com/jexusmanager/`). La doc "install" indica prerequisito ".NET Framework 4.6.2" mentre il codice è .NET 9 self-contained: **doc obsoleta**. "Known issues" descrive IIS locale come read-only, il codice ha write support: obsoleto. |

## 3. Build e test baseline (prima di qualsiasi modifica)

- `dotnet build JexusManager.slnx -c Release` con SDK 10.0.403: **0 errori, 132 warning** (4 min).
- Test (runtime .NET 9 assente → `DOTNET_ROLL_FORWARD=Major` su .NET 10.0.14, limite dichiarato):
  - `Tests`: 80/83 superati — fallimenti preesistenti `DecryptPassword`, `Machine` (accesso negato a `machine.config` senza admin), `SchemaNonEmpty`.
  - `Tests.JexusManager`: 283/301 — 18 fallimenti preesistenti (AppCmd in modalità IIS senza `appcmd.exe`, `FormsAuthentication...TestBasic`).
- Elenco esatto in [`build/known-test-failures.txt`](../../build/known-test-failures.txt). Dopo le modifiche uHost i fallimenti sono **identici**; 1 test upstream è `Skip` perché verifica una funzionalità rimossa (modalità IIS di appcmd).

## 4. Risultati (finding)

Severità: Critical / High / Medium / Low / Informational. Stato: **Fixed** (corretto e testato), **Mitigated**, **Accepted** (rischio residuo dichiarato), **Open**.

| ID | Sev. | Finding | Evidenza (upstream) | Stato in uHost |
|---|---|---|---|---|
| F-01 | **Critical** | *Elevation hijacking*: `CertificateInstallerLocator` cercava `certificateinstaller.exe` nella **working directory** (e in cartelle relative di build) e lo eseguiva con `runas` | `Microsoft.Web.Administration/CertificateInstallerLocator.cs` | **Fixed**: solo `AppContext.BaseDirectory` (Program Files) |
| F-02 | **Critical** | *Command injection elevata*: comandi `cmd /c ""helper" /x:{binding.Host} ..."` costruiti concatenando valori del config (host **non quotato**) ed eseguiti con `runas` (BindingUtility, HttpApiService, CertificatesService) | `JexusManager.Shared/BindingUtility.cs` | **Fixed**: `PrivilegedHelper` — niente `cmd.exe`, switch in whitelist, valori validati e quotati, `ElevationGate` (disabilitato di default). Test: `IisExpressArgumentsRejectInjection` |
| F-03 | **High** | Avviando un sito con `.csproj` SDK, `AspNetCoreHelper` eseguiva automaticamente **`dotnet restore` + `dotnet build`** nella cartella del progetto (esecuzione di codice MSBuild arbitrario + rete) e `vswhere.exe` | `AspNetCoreHelper.RestoreAndBuild` | **Fixed**: rimosso; uHost non compila mai (coerente con "non sostituire MSBuild") |
| F-04 | **High** | IIS Express avviato tramite `cmd /c` con percorsi concatenati (espansione `%VAR%`, metacaratteri) e, con `Process.Start`, **ereditarietà di tutti gli handle** di uHost nel processo figlio | `IisExpressServerManager.StartInner` | **Fixed**: `SecureProcessLauncher` + `NativeProcess` (`CreateProcessW` con `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), eseguibile verificato (Program Files + Authenticode Microsoft), working dir fidata, env senza segreti. Test E2E |
| F-05 | **High** | Creando un sito con host ≠ localhost, upstream aggiungeva automaticamente una URL ACL con SDDL `D:(A;;GX;;;WD)` (**Everyone**) via elevazione | `NewSiteDialog`, `CertificateInstaller HandleReservedUrl` | **Mitigated**: binding esposti in rete rifiutati di default (`NetworkPolicy`), elevazione disabilitata. Residuo se IT abilita entrambe le opzioni (R-07) |
| F-06 | **High** | Gestione remota Jexus: credenziali salvate **in chiaro** in `Documents\Jexus Manager\lists\list`; client HTTP con callback di validazione certificato custom | `MainForm.actSave`, `JexusHelper` | **Fixed**: funzionalità rimossa dall'UI e dall'opzione `--jexus`; credenziali mai persistite; guard di rete nel client |
| F-07 | Medium | Update check giornaliero verso **GitHub API** (Octokit) all'avvio + scrittura `HKCU\Software\LeXtudio\JexusManager` | `UpdateHelper`, `MainForm_Load` | **Fixed**: rimossi codice e dipendenza Octokit |
| F-08 | Medium | Diagnostica ASP.NET Core scaricava `releases-index.json` e N `releases.json` da `builds.dotnet.microsoft.com` a ogni apertura | `KestrelDiagDialog` | **Fixed**: solo snapshot incorporato |
| F-09 | Medium | Variabile `JEXUSMANAGER_BROWSER` sceglieva l'eseguibile lanciato con ShellExecute per ogni link | `DialogHelper.ProcessStart` | **Fixed**: ignorata; link solo http/https secondo `NetworkPolicy` |
| F-10 | Medium | Salvataggio config non atomico (truncate+write), **errori ignorati** (catch-all), storico illimitato e non protetto in `Documents\Jexus Manager\history`; web.config senza backup | `FileContext.Save` | **Fixed**: `SecureFileService` (autorizzazione, backup cifrato, scrittura atomica, audit), errori propagati |
| F-11 | Medium | `configSource` risolto con `Path.Combine` senza controlli (assoluti/`..`) | `ConfigurationElement` | **Fixed**: `ResolveWithin` + lettura autorizzata |
| F-12 | Medium | Schemi caricati da `Environment.CurrentDirectory\schemas` (planting) | `IisExpressServerManager.GetSchemaFiles` | **Fixed**: cartella dell'applicazione |
| F-13 | Medium | Wizard certificati: chiavi private **PVK in chiaro** in `Documents\Jexus Manager\PrivateKey`; password PFX su command line dell'helper elevato | Features.Certificates | **Mitigated**: modulo non caricato in 1.0.0; cartella dati privata (ACL owner-only). Residuo R-10 |
| F-14 | Medium | `XDocument.Load` elabora DTD (entità interne → *billion laughs*); entità esterne non risolte solo perché il resolver è null di default | `FileContext`, `configSource`, `AspNetCoreHelper` | **Fixed**: `SafeXml` (`DtdProcessing.Prohibit`, no resolver, limite dimensione). Test unit + E2E |
| F-15 | Medium | Pipeline upstream: `release.ps1` installa `VSSetup` da PowerShell Gallery a build-time, `download.dotnet.releases.ps1` scarica JSON da Internet, workflow con `actions/*@v1/v2`, token con permessi di default | root, `.github/workflows` | **Fixed**: script rimossi; `build/build.ps1` + `uhost-ci.yml` (token read-only, lock file, sorgente NuGet unica) |
| F-16 | Low | `Process.Start("explorer.exe")` risolto via PATH/cwd | `DialogHelper.Explore` | **Fixed**: percorso assoluto `%windir%\explorer.exe` |
| F-17 | Low | Debug log con `ex.ToString()` non mascherato in Documents | `MainForm`, `ServerTreeNode` | **Fixed**: `CrashReporter` locale, mascherato, ACL privata |
| F-18 | Low | Report diagnostici esportati senza redazione | Diag dialogs | **Fixed**: `SecretMasker` prima del salvataggio |
| F-19 | Medium | Dipendenze non mantenute/obsolete: `Portable.BouncyCastle 1.9.0` (2021), `Mono.Security` (unlisted), `Microsoft.VisualBasic 10.4.0-preview` (2018), `Microsoft.AspNet.WebApi.Client` (EULA Microsoft), pacchetti .NET Framework-only (NU1701) | csproj | **Accepted/Planned**: nessuna CVE nota trovata; piano di rimozione/migrazione in [DEPENDENCY_AUDIT](DEPENDENCY_AUDIT.md) |
| F-20 | Low | `SiteCollection.Add(...)` pubblico non assegnava l'`id` obbligatorio (bug funzionale) | `SiteCollection` | **Fixed** |
| F-21 | Info | `ObjectStateFormatter` (deserializzazione) compilato fuori su .NET 8+ (`#if !NET8_0_OR_GREATER`) | `PropertyBag` | Verificato: codice morto |
| F-22 | Info | Caricamento dinamico: `Type.GetType`/`Activator.CreateInstance` solo su provider registrati staticamente in `MainForm`; **nessun caricamento di plugin da disco** | `InProcessConnectionFactory` | Verificato |
| F-23 | Info | DNS: `Dns.GetHostEntry` per host dei binding e adattatori locali (Binding Diagnostics, su richiesta) | `BindingDiagDialog` | Mantenuto, documentato |
| F-24 | Info | Registro: solo letture (`InetStp`, `SCHANNEL`) per diagnostica; nessuna scrittura dopo la rimozione dell'update check | vari | Verificato |
| F-25 | **High** | (1.1) La CLI `appcmd` avviava `iisexpress.exe` con `Process.Start` (nessuna verifica Authenticode, environment e handle ereditati) e terminava qualsiasi `iisexpress.exe` con riga di comando corrispondente: un percorso parallelo che aggirava `SecureProcessLauncher` | `JexusManager.CLI/AppCmdEngine.cs` | **Fixed**: `Site.Start/Stop/State` → `SecureProcessLauncher`; processi esterni mai arrestati dalla CLI |
| F-26 | Medium | (1.1) L'helper privilegiato accettava `/verb:appcmd /launcher:<exe> /input:<args>` ed eseguiva un programma arbitrario con gli argomenti forniti (se avviato elevato), oltre ad avvio/kill di siti e import PFX con password su riga di comando; registrava gli argomenti in chiaro | `CertificateInstaller/Program.cs` | **Fixed**: helper ridotto a SSL binding/URL ACL; log mascherato in cartella privata. In 1.0.0 non era raggiungibile da uHost (whitelist di `PrivilegedHelper`) |
| F-27 | Low | (1.1) `FileContext.EnsureDocumentExists` creava la cartella mancante dell'applicazione prima di consultare lo SFAL | `FileContext.cs` | **Fixed**: `Authorize(Create)` prima della creazione |
| F-28 | Low | (1.1) `DialogHelper.Explore` aveva un ramo (Mono) che eseguiva il percorso con ShellExecute | `DialogHelper.cs` | **Fixed**: rimosso; percorsi con virgolette rifiutati |
| F-29 | Info | (1.1) L'albero del sito enumerava le sottocartelle fuori dallo SFAL | `ManagerTreeNode` | **Fixed**: `EnumerateDirectories` non interattivo |

## 5. Funzionalità rimosse/disabilitate (perimetro 1.0.0)

Vedi [ADR-0003](../decisions/ADR-0003-attack-surface-reduction.md) e [FEATURE_MATRIX](../FEATURE_MATRIX.md): update check GitHub, Jexus web server, nodo IIS completo, PHP Manager, "Run as administrator", Server Certificates, modalità IIS dell'`appcmd`, download metadata .NET, override browser via env, script dist/sign/CI upstream.

## 6. Telemetria e crash reporting

- Nessuna telemetria/analytics/feedback automatico nel codice analizzato (ricerca di `Rollbar`, `ApplicationInsights`, `Telemetry`, `HttpClient`, `WebClient`, `Socket`). `ThirdPartyNotices.txt` upstream cita Rollbar.NET ma la dipendenza **non è presente** nei csproj (notice obsoleto).
- uHost salva gli errori solo localmente (`%LOCALAPPDATA%\UrbiStat\uHost\crash`, mascherati).
- Build/CI: `DOTNET_CLI_TELEMETRY_OPTOUT=1` nel workflow.

## 7. Verifiche dinamiche eseguite

| Verifica | Esito |
|---|---|
| Avvio `uHost.exe` da utente standard | OK; trovati e corretti 2 bug di avvio (ordine logger, `SetUnhandledExceptionMode`) |
| ACL cartella dati | `SYSTEM`, `Administrators`, utente: FullControl; ereditarietà disabilitata (verificato con `Get-Acl`) |
| IIS Express reale (x64 e x86) avviato/fermato come standard user | OK (11 test E2E) |
| Web Forms VB.NET e C# compilati da ASP.NET su CLR 4 | OK (`VB=42;CLR=4`, `CS=42;CLR=4`) |
| Firma Authenticode `iisexpress.exe` | `Valid`, `O=Microsoft Corporation` (x64 e x86) |
| Ereditarietà handle verso IIS Express | Riprodotta (blocco del test runner) e corretta |

## 8. Lacune e limiti dichiarati

- Nessuna analisi con Process Monitor / TCPView / Defender / VirusTotal / ILSpy in questa sessione (strumenti non disponibili nell'ambiente). Procedura manuale in [SECURITY_GUIDE](SECURITY_GUIDE.md#verifiche-manuali-richieste).
- CodeQL configurato in CI ma **non ancora eseguito** (richiede GitHub).
- MSI upstream non scaricati: firma e hash SHA-256 non verificati localmente.
- Analisi dei submodule limitata all'uso (non audit completo del loro codice).
- Le feature di configurazione (es. Rewrite, Handlers) sono state verificate tramite i test upstream, non con revisione riga per riga.
- Accessi residui diretti al file system (diagnostiche in sola lettura, export scelti dall'utente) elencati in [FILE_ACCESS_INVENTORY](FILE_ACCESS_INVENTORY.md#accessi-residui-non-centralizzati).

## 9. Verifica degli installer upstream (manuale)

```powershell
Get-FileHash .\JexusManager_x64.msi -Algorithm SHA256   # confrontare con il digest SHA-256 mostrato da GitHub
Get-AuthenticodeSignature .\JexusManager_x64.msi | Format-List Status, StatusMessage, SignerCertificate
```
Non usare l'SHA-1 delle release notes come unica garanzia. Eseguire in VM isolata.

## 10. Valutazione

uHost 1.0.0 riduce in modo sostanziale la superficie d'attacco rispetto all'upstream (2 Critical e 4 High corretti/mitigati, nessuna comunicazione esterna automatica, nessuna elevazione di default). Il Secure File Access Layer è un controllo **applicativo**: non protegge da codice malevolo in esecuzione con lo stesso utente, da dipendenze compromesse o dall'applicazione web ospitata (che gira con l'identità dello sviluppatore). Le protezioni a livello OS sono descritte in [WINDOWS_ISOLATION](WINDOWS_ISOLATION.md) e restano decisioni IT. Rischi residui: [RISK_REGISTER](RISK_REGISTER.md).
