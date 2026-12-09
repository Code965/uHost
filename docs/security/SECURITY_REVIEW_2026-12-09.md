# Revisione di sicurezza completa — 2026-12-09 (hardening 1.1, dopo il redesign)

Ambito: tutto il codice distribuito (progetti `UrbiStat.uHost.*`, moduli upstream `JexusManager.*`, `Microsoft.Web.*`, helper elevato `CertificateInstaller`), script in `tools/`, build e CI.
Metodo: quattro revisioni indipendenti per area (processi ed elevazione; file system e parsing; rete, segreti, log e residui upstream; policy, configurazione IIS Express e modifiche recenti), scansioni automatiche (pacchetti vulnerabili/deprecati, segreti e chiavi nel repository e nella cronologia, dati personali), verifica dei rilievi sul codice, correzione, test.

## Esito in sintesi

| Gravità | Trovati | Corretti | Accettati / aperti |
|---|---|---|---|
| Alta | 1 | 1 | — |
| Media | 11 | 11 | — |
| Bassa | ~25 | 20 | 5 (vedi fondo) |

Test dopo le correzioni: `Security.Tests` **269/269** (+85 nuovi), `IntegrationTests` **40/40**, `OsEnforcementTests` **24/24** (+1 saltato: solo VM), upstream solo i fallimenti già in `build/known-test-failures.txt`. Nessun pacchetto vulnerabile (`dotnet list package --vulnerable --include-transitive`); unico pacchetto deprecato: `xunit` 2.9.3 (solo test).

## Rilievi corretti

### Alta
| ID | Rilievo | Correzione |
|---|---|---|
| H-1 | Un utente standard poteva far ignorare la policy aziendale: tenendo aperto `policy.json` senza condivisione, creando per primo `%ProgramData%\UrbiStat\uHost` (owner non amministratore) o con un JSON non valido, uHost applicava i **default**, più permissivi della policy (regole utente abilitate, ReadWrite, deny aziendali persi). | Profilo **lockdown** quando la policy esiste ma non è utilizzabile (illeggibile, non attendibile, non valida, deny non applicabile): niente regole utente, massimo ReadOnly, tutti gli `Allow*` disattivati, audit e backup forzati; lettura con retry e condivisione; il Security Center e l'audit di avvio lo segnalano. L'MSI crea `%ProgramData%\UrbiStat\uHost` con owner Administrators e DACL protetta. |

### Media
| ID | Rilievo | Correzione |
|---|---|---|
| M-1 | `TargetFramework`/versione letti dal `.csproj` diventavano percorsi: un valore `\\host\share` o `..\..` faceva contattare una condivisione (NTLM) e far avviare a IIS Express un programma esterno alla cartella del sito. | Valori validati con pattern rigidi, percorso confinato nella cartella del sito, esistenza verificata tramite SFAL. |
| M-2 | L'helper elevato firmato poteva cancellare binding SSL/SNI e URL ACL di **qualunque** programma (es. WinRM) se avviato da un processo qualsiasi. | Prima di ogni cancellazione verifica che la voce esista e appartenga a IIS Express (AppId) / all'utente corrente; altrimenti rifiuta (-14/-15). |
| M-3 | "View log files"/"View trace logs" facevano `Directory.Exists` su un percorso di configurazione non validato (UNC → traffico SMB) e poi non funzionavano. | Percorso validato (locale, esistente) prima di qualsiasi accesso; apertura in Explorer. |
| M-4 | Cifratura fallita di un attributo protetto (password) → valore salvato **in chiaro**. | Fail secure: eccezione, nessun salvataggio, valore mai nei log. |
| M-5 | Il percorso fisico dei siti non era controllato (solo con Restricted Token): un sito poteva pubblicare `C:\`, il profilo, `.ssh`, AppData. | Controllo a ogni avvio, in ogni modalità: rifiutati percorsi di rete, troppo ampi, sensibili o coperti da regole deny (con audit). |
| M-6 | Con Restricted Token, l'autorizzazione di un singolo file di config concedeva lettura ricorsiva sull'intera cartella (potenzialmente il profilo); regole non ricorsive diventavano ricorsive; deny ignorati. | ACE solo sui file di config necessari; concessione ricorsiva solo con regola ricorsiva; cartelle con deny interni rifiutate; `IIS_USER_HOME` non più letto dall'ambiente. |
| M-7 | Le regole aziendali espandevano `%VARIABILI%` con l'ambiente del processo (`set APPDATA=...` spostava i deny). | Solo un insieme fisso di token risolti con le Known Folders; altri token rifiutati (deny aziendale non risolvibile → lockdown). |
| M-8 | Dipendenza inutilizzata `Microsoft.Diagnostics.Tracing.TraceEvent` con DLL native (`KernelTraceControl.dll`, `msdia140.dll`). | Rimossa (lettura PE con `System.Reflection.PortableExecutable`, solo file locali). |
| M-9 | Lo script di aggancio di Visual Studio avviava collegamenti `.lnk` senza verificarne la destinazione e accettava `-Site` con `..`. | Destinazione del collegamento verificata (solo `iisexpress.exe` in Program Files), `-Site` validato, fidati solo `devenv`/`iisexpress` installati in Program Files. |
| M-10 | Controllo di posizione di IIS Express disattivato per tutti i candidati se era configurato un percorso aggiuntivo. | Controllo per singolo candidato (Program Files o cartella protetta amministrativamente). |
| M-11 | Helper elevato: fiducia basata solo su exe e cartella; DLL/JSON adiacenti e cartelle antenate non verificati; startup hook .NET non disattivati. | Richiesta installazione per-macchina sotto Program Files con file e antenati protetti; `StartupHookSupport=false`. |

### Bassa (corretti)
Mascheramento esteso (pannello log, messaggi d'errore in `DialogHelper`, `AccountKey`/`SharedAccessSignature`, `<add value=… key="…Password">`, `-p:`/`/p:`/`--passphrase`, `pass:`); argomento config con `\` finale rifiutato; caratteri Unicode di formato (bidi) rifiutati nei percorsi; deny aggiunti per `UserSecrets`, `Vault`, `Credentials`, `%USERPROFILE%\AppData` troppo ampio; limiti numerici dell'utente solo in direzione protettiva; `SecureDirectory` fail-closed (DACL verificata/riapplicata, nessun fallback con ACL ereditate) e rilevamento di `DeleteSubdirectoriesAndFiles`/GENERIC_*; contesto di sicurezza di emergenza senza regole allow; diff dei backup limitato (niente allocazioni da 400 MB) e metadati verificati; crash report con retention (20 / 30 giorni) e limite 256 KB; `LanguageServerSchemaService` con `SafeXml`; renderer SVG robusto; `netsh`/hosts risolti senza `%windir%`; firme NuGet obbligatorie (`signatureValidationMode=require`, firmatario nuget.org); CI senza submodule di terze parti e controllo vulnerabilità su output JSON.

Pubblicazione: rimossi dal repository dominio e nome utente presenti in esempi e mockup (`CONTOSO\developer`).

## Rimasti aperti / accettati

| Rilievo | Motivo / azione |
|---|---|
| Moduli upstream FastCGI, CGI, ISAPI, Handler Mappings ancora disponibili | Funzionalità esistenti (vincolo: non rimuovere funzioni); i file indicati devono essere locali (lettura PE validata). Valutare con IT se disattivarli via policy. |
| ~~Screenshot del pacchetto di design con un nome utente reale~~ | **Risolto**: pacchetto sostituito dalla versione bianco/verde, senza screenshot dell'interfaccia e con account d'esempio. |
| Chiavi `.snk` upstream nel repository | Chiave pubblica upstream: lo strong name non è un controllo di sicurezza; nessuna decisione di fiducia dipende da essa. |
| GitHub Actions per tag e non per SHA (R-09) | Da fissare quando la CI verrà attivata (serve rete). |
| Known Folders ridirezionabili dall'utente (HKCU "User Shell Folders") | Coerente con il threat model (stesso utente). |
| Test E2E Restricted Token occasionalmente instabile (1 esecuzione su 3) | Dipendenza da tempi di avvio di IIS Express; da rendere deterministico. |
| Visualizzatore certificati di Windows può scaricare catene/CRL | Azione esplicita dell'utente; documentato. |

## Cambiamenti di comportamento visibili

- Un sito con percorso fisico su Desktop/Download/rete/radice del disco/profilo/AppData **non si avvia** (messaggio chiaro + audit).
- Se la policy aziendale è presente ma non utilizzabile, uHost parte in **lockdown** (Security Center in avviso).
- Le pagine HTTP API non cancellano più binding/prenotazioni non create per IIS Express.
- L'elevazione (già disattivata di default) richiede l'installazione MSI per-macchina.
- Il salvataggio di una password fallisce invece di scriverla in chiaro se la cifratura non è disponibile.
