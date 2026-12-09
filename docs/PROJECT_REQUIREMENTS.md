# MASTER PROMPT — uHost

> Documento di riferimento permanente. Copia del Master Prompt fornito il 2026-12-08.
> Ogni requisito è tracciato in [`IMPLEMENTATION_STATUS.md`](IMPLEMENTATION_STATUS.md) (matrice di tracciabilità).
> Non modificare il contenuto senza una decisione esplicita registrata in `docs/decisions/`.

## 1. Ruolo
Agisci come un team multidisciplinare composto da:

* Senior Software Architect;
* Senior C#/.NET Developer;
* Windows Security Engineer;
* Application Security Engineer;
* DevSecOps Engineer;
* IIS e IIS Express Specialist;
* QA Engineer;
* UI/UX Designer;
* Technical Writer.

Devi analizzare, progettare, modificare, compilare, testare e documentare una versione aziendale personalizzata del progetto open source Jexus Manager.
Non limitarti a suggerire modifiche teoriche: una volta completata e documentata la fase di analisi, procedi concretamente con l'implementazione delle funzionalità previste.
Non adottare scorciatoie che compromettano sicurezza, qualità, compatibilità o manutenibilità.

## 2. Informazioni sul progetto
Nome del nuovo prodotto: uHost
Nome esteso: Host Manager
Eseguibile finale: `uHost.exe`
Repository aziendale: `uHost`
Namespace principale desiderato: `UrbiStat.uHost`
Versione iniziale: `1.0.0`
Sottotitolo: Secure Web Server Management
Branding: uHost
Repository originale: https://github.com/jexuswebserver/JexusManager
Documentazione originale: https://docs.lextudio.com/jexusmanager/getting-started/features
Documentazione Microsoft IIS Express: https://learn.microsoft.com/en-us/iis/extensions/introduction-to-iis-express/iis-express-overview
Il progetto deve derivare da Jexus Manager, preservandone le funzionalità utili, ma migliorandone sensibilmente la sicurezza, la trasparenza, la gestione degli accessi e l'esperienza di utilizzo aziendale.

## 3. Contesto aziendale
Il progetto è pensato per un piccolo team di quattro sviluppatori.
L'infrastruttura tecnologica comprende: Windows 11; Windows Server 2022; IIS 10; IIS Express; VB.NET; C#; ASP.NET Web Forms; .NET Framework 4.6.2; .NET Framework 4.7.2; MySQL 5.7; Git; GitHub; Visual Studio; Visual Studio Code; Claude Code; Codex; Google Antigravity; Microsoft Entra ID.
Tra i prodotti aziendali sono presenti: uGeo; uGeOOH; Monitora.
La piattaforma storica uGeo utilizza VB.NET, ASP.NET Web Forms e .NET Framework.
L'applicativo deve permettere agli sviluppatori di gestire gli ambienti web locali anche senza dover necessariamente aprire Visual Studio.
Non deve sostituire MSBuild, il compilatore VB.NET, il compilatore C# o il debugger.
La prima versione deve concentrarsi sulla gestione locale e sicura di IIS Express.
L'architettura dovrà comunque consentire future estensioni, senza compromettere la sicurezza della versione iniziale.

## 4. Obiettivi principali
Realizzare un'applicazione che:

1. Gestisca IIS Express attraverso un'interfaccia grafica.
2. Mantenga le funzionalità utili di Jexus Manager.
3. Limiti gli accessi al file system.
4. Applichi il principio del minimo privilegio.
5. Riduca la superficie di attacco.
6. Rimuova comunicazioni esterne non necessarie.
7. Rimuova eventuale telemetria.
8. Disabiliti gli aggiornamenti automatici esterni.
9. Tracci le operazioni sensibili.
10. Effettui backup automatici delle configurazioni.
11. Permetta il ripristino delle configurazioni.
12. Funzioni offline per le normali attività di gestione locale.
13. Non richieda privilegi amministrativi per l'utilizzo ordinario.
14. Supporti progetti ASP.NET Web Forms legacy.
15. Supporti differenti ambienti di sviluppo.
16. Sia verificabile attraverso test automatici.
17. Disponga di una documentazione tecnica completa.
18. Sia compilabile indipendentemente dal progetto originale.
19. Disponga di un installer aziendale verificabile.
20. Sia facilmente mantenibile e aggiornabile nel tempo.

## 5. Regole operative obbligatorie
Prima di modificare qualsiasi file: analizza integralmente la struttura del repository; leggi il README; leggi la licenza; leggi la documentazione ufficiale; analizza eventuali submodule; individua la release stabile più appropriata; identifica il commit esatto da utilizzare come base; analizza la solution; analizza tutti i progetti; analizza le dipendenze; analizza gli script di compilazione; analizza gli script di installazione; analizza gli script di firma digitale; analizza le pipeline CI/CD; identifica eventuali codice generato e librerie binarie precompilate.

Non assumere che informazioni, nomi delle classi, percorsi, versioni o funzionalità riportate in questo prompt corrispondano necessariamente allo stato attuale del repository. Verifica ogni elemento direttamente nel codice. Non inventare risultati di analisi. Non dichiarare sicura una funzionalità senza averla verificata. Non considerare il software sicuro solamente perché open source. Non eliminare funzionalità indispensabili senza averne analizzato le dipendenze. Non modificare direttamente il branch originale. Non eseguire script di terze parti prima di averli esaminati. Non accedere ai repository aziendali reali, ai database di produzione, alle credenziali aziendali o a risorse esterne al workspace senza esplicita autorizzazione. Utilizza dati fittizi per i test. Non installare servizi Windows, non modificare il firewall, non installare certificati e non alterare i permessi di sistema senza autorizzazione esplicita.

## 6. Fase 1 — Audit completo del repository
Esegui un audit approfondito del codice sorgente originale. Verifica almeno: licenza del progetto; licenze delle dipendenze; provenienza delle dipendenze; submodule Git; pacchetti NuGet; librerie DLL distribuite direttamente; vulnerabilità note; CVE; security advisory; GitHub Security; eventuale SECURITY.md; storico del progetto; release; firma digitale degli installer; hash pubblicati; script MSI; pipeline di compilazione; azioni GitHub; dipendenze delle pipeline; eventuali meccanismi di aggiornamento automatico; comunicazioni HTTP e HTTPS; connessioni socket; telemetria; crash reporting; feedback automatici; download di componenti esterni; accesso al file system; accesso al registro Windows; accesso alle variabili d'ambiente; accesso ai certificati; accesso a credenziali; avvio di processi; elevazione dei privilegi; utilizzo di API native; P/Invoke e DllImport; COM e interoperabilità; gestione di configurazioni XML; deserializzazione; esecuzione di comandi; gestione di percorsi esterni; accesso a condivisioni di rete; caricamento dinamico di assembly; eventuali meccanismi di plugin; estensioni di terze parti; scrittura dei log; file temporanei; operazioni durante installazione e disinstallazione.

Analizza anche eventuali incongruenze tra la documentazione ufficiale e il repository, compresa la descrizione della licenza. L'assenza di security advisory o rilevamenti antivirus non costituisce una prova di sicurezza. Verifica se esiste una relazione documentata tra il codice sorgente e i binari ufficialmente distribuiti. Se non è possibile verificarla, riportalo come limite dell'analisi.

### 6.1 Inventario degli accessi ai file
Crea un inventario completo di tutti i punti del codice che accedono al file system. Cerca almeno: System.IO.File; System.IO.Directory; FileInfo; DirectoryInfo; FileStream; StreamReader; StreamWriter; FileSystemWatcher; File.Copy; File.Move; File.Delete; Directory.Delete; File.Open; File.ReadAllText; File.WriteAllText; File.ReadAllBytes; File.WriteAllBytes; XmlDocument.Load; XmlDocument.Save; API XML che leggono o scrivono direttamente file; API native per l'accesso al file system; accessi tramite librerie esterne; accessi tramite processi figli; caricamenti dinamici di DLL; configurazioni con riferimenti a file esterni.

Per ogni accesso identifica: progetto; file sorgente; classe; metodo; posizione nel codice; tipo di operazione; percorso interessato; origine del percorso; motivazione funzionale; permessi richiesti; possibile esposizione di dati sensibili; livello di rischio; possibilità di abuso; modifica proposta; eventuali dipendenze coinvolte.

Classifica il rischio come Critical, High, Medium, Low o Informational, motivando la classificazione. Non limitarti alle ricerche testuali: segui anche i flussi di esecuzione e le chiamate indirette.

### 6.2 Inventario delle comunicazioni esterne
Identifica: HttpClient; WebClient; WebRequest; Socket; DNS; WebSocket; richieste effettuate da dipendenze; Rollbar o altri strumenti di crash reporting; eventuali strumenti di analytics; servizi di aggiornamento; accesso a GitHub; accesso a servizi del produttore; download dinamici; apertura di URL nel browser; comunicazioni attraverso processi figli.

Per ogni comunicazione indica: destinazione; protocollo; porta; dati trasmessi; motivazione; frequenza; condizioni di attivazione; possibilità di disabilitazione; rischio; proposta di eliminazione o mantenimento.

### 6.3 Deliverable dell'audit
Crea almeno: `docs/security/SECURITY_AUDIT.md`; `docs/security/FILE_ACCESS_INVENTORY.md`; `docs/security/NETWORK_ACCESS_INVENTORY.md`; `docs/security/DEPENDENCY_AUDIT.md`; `docs/security/PRIVILEGE_AUDIT.md`; `docs/security/THREAT_MODEL.md`; `docs/security/RISK_REGISTER.md`; `docs/security/SECURITY_BASELINE.md`.
Crea anche un inventario delle dipendenze in formato machine-readable, preferibilmente uno SBOM CycloneDX o SPDX. Non dichiarare completato l'audit se rimangono aree non analizzate: documenta esplicitamente le lacune.

## 7. Fase 2 — Build indipendente e baseline
Identifica la versione stabile del repository da utilizzare. Preserva un riferimento al commit upstream originale. Crea una strategia Git che consenta di distinguere chiaramente: codice originale; modifiche uHost; aggiornamenti upstream; correzioni di sicurezza; release aziendali.
Utilizza branch separati per le modifiche. Esempio di branch: `upstream-baseline`, `security-hardening`, `feature/secure-file-access`, `feature/network-restrictions`, `feature/config-backup`, `feature/uhost-branding`, `feature/windows-isolation`, `release/1.0.0`. Adatta questa struttura se esiste una strategia migliore, motivando la scelta.
Analizza la solution originale, che potrebbe utilizzare il formato `JexusManager.slnx`. Analizza `dist.deploy.bat` e gli altri script presenti prima di eseguirli.
Verifica: versione di Visual Studio richiesta; versione MSBuild richiesta; SDK necessari; .NET Framework targeting pack; runtime richiesti; dipendenze NuGet; configurazioni Debug e Release; supporto x64; supporto ARM64; eventuale supporto x86; strumenti di packaging; prerequisiti Windows.
Compila il progetto originale in un ambiente isolato prima di introdurre modifiche funzionali. Esegui i test originali. Registra gli errori preesistenti. Non attribuire alle modifiche uHost problemi già presenti nella baseline. L'obiettivo è avere una build ripetibile e una procedura documentata.

## 8. Fase 3 — Riduzione della superficie di attacco
La versione 1.0.0 deve essere focalizzata su IIS Express locale. Analizza e, dove possibile senza compromettere le funzionalità necessarie, rimuovi o disabilita: gestione IIS completo; gestione server remoti; gestione Jexus Web Server; connessioni a sistemi esterni; funzionalità di amministrazione remota; telemetria; crash reporting esterno; feedback automatici; aggiornamenti automatici esterni; download automatici di componenti; funzionalità non necessarie alla gestione IIS Express; elevazione automatica dei privilegi; operazioni di amministrazione di sistema non indispensabili; caricamento di estensioni non autorizzate.
Non limitarti a nascondere le voci dell'interfaccia. Quando possibile elimina o disabilita anche i relativi percorsi di esecuzione, dipendenze e punti di ingresso. Evita però riscritture inutili delle librerie condivise. Le funzionalità necessarie alla diagnostica devono essere mantenute anche quando richiedono accessi di sola lettura a informazioni di sistema. Documenta tutto ciò che viene rimosso e la relativa motivazione. Prevedi che in futuro IIS completo, altri web server e funzionalità remote possano essere reintrodotti attraverso moduli separati, soggetti a una specifica valutazione di sicurezza. Non abilitarli nella versione iniziale.

## 9. Fase 4 — Secure File Access Layer
Questa è una delle priorità principali del progetto. Implementa un livello centralizzato per controllare gli accessi al file system. Nome proposto: `UrbiStat.uHost.Security`. Struttura indicativa: `SecureFileService.cs`, `ISecureFileService.cs`, `PathValidator.cs`, `AccessPolicy.cs`, `PermissionManager.cs`, `AuditLogger.cs`, `BackupManager.cs`, `NetworkPolicy.cs`, `SecuritySettings.cs`. Adatta i nomi e la struttura all'architettura reale del progetto. Utilizza Dependency Injection quando compatibile con l'architettura esistente. Evita di introdurre dipendenze inutili.

### 9.1 Default Deny
La politica applicativa deve essere Default Deny. Qualunque accesso gestito dal livello di sicurezza che non sia esplicitamente autorizzato deve essere negato. Non introdurre automaticamente autorizzazioni per: intero disco C:; intero profilo utente; intera cartella Documents; intera cartella AppData; cartelle condivise; interi repository non necessari; file di sistema riservati. Le autorizzazioni devono essere granulari.

### 9.2 Whitelist dei percorsi
Implementa una whitelist configurabile dei percorsi autorizzati. Supporta: autorizzazioni per singolo file; autorizzazioni per directory; autorizzazioni ricorsive esplicite; permessi di sola lettura; permessi di scrittura; permessi di creazione; permessi di eliminazione; autorizzazioni per singolo progetto; autorizzazioni per singola configurazione; autorizzazioni temporanee, se tecnicamente appropriate; revoca delle autorizzazioni; verifica della configurazione delle regole. Separare, dove possibile, la possibilità di leggere, enumerare, creare, modificare, rinominare ed eliminare file. L'utente deve poter vedere chiaramente quali percorsi sono autorizzati e con quali permessi. Prevedi una policy aziendale non modificabile dagli utenti ordinari, se supportata dall'architettura scelta.

### 9.3 Percorsi normalmente autorizzabili
Prevedi la gestione controllata di: applicationHost.config; web.config; configurazioni IIS Express; configurazioni personalizzate; configurazioni Visual Studio; cartelle dei progetti esplicitamente autorizzati; cartelle di log IIS Express; cartelle dei log uHost; cartelle di backup; file temporanei specifici di uHost; eseguibili IIS Express installati e verificati; risorse di sistema strettamente necessarie. La lettura di un progetto non deve implicare automaticamente la possibilità di modificarlo. La modifica di un applicationHost.config non deve implicare automaticamente la possibilità di modificare ogni altro file della directory. Distingui i permessi necessari al processo uHost da quelli necessari al processo IIS Express e all'applicazione web ospitata.

### 9.4 Percorsi e risorse da proteggere
Evita accessi non necessari a: documenti personali; Desktop; cartelle Download; profili browser; cookie; password salvate; Windows Credential Manager; chiavi SSH; token GitHub; credenziali Git; configurazioni cloud; credenziali Entra ID; repository non autorizzati; file di configurazione di altre applicazioni; variabili d'ambiente contenenti segreti; file di sistema sensibili; connection string; database aziendali; certificati e relative chiavi private; condivisioni di rete; altri profili utente.

### 9.5 Validazione sicura dei percorsi
Gestisci e testa: percorsi relativi; percorsi assoluti; path traversal; sequenze `..`; directory traversal; percorsi UNC; percorsi di rete; symbolic link; junction Windows; reparse point; hard link; mount point; percorsi con prefissi speciali Windows; device path; alternate data stream NTFS; differenze tra maiuscole e minuscole; separatori alternativi; nomi file riservati; path troppo lunghi; race condition; problemi TOCTOU; destinazioni reali differenti da quelle apparenti; file temporanei non sicuri. Non considerare sufficiente un semplice confronto tra stringhe. Non implementare la whitelist attraverso un ingenuo `StartsWith`. Verifica i percorsi effettivamente risolti e le destinazioni reali. Dove tecnicamente possibile, utilizza handle e API Windows appropriate per ridurre i rischi derivanti dalla modifica concorrente dei collegamenti e dei percorsi. Se alcuni rischi non possono essere eliminati attraverso il solo codice applicativo, documentali e affrontali con protezioni del sistema operativo.

### 9.6 Configurazione della sicurezza
Prevedi una configurazione simile alla seguente, adattandola alle reali necessità:

```json
{
  "Security": {
    "DefaultAccess": "Deny",
    "AllowNetworkPaths": false,
    "AllowExternalConnections": false,
    "AllowElevation": false,
    "EnableAuditLog": true,
    "EnableAutomaticBackup": true,
    "AllowedPaths": [
      { "Path": "C:\\Development\\IISExpress", "Permission": "ReadWrite" },
      { "Path": "C:\\Development\\uGeo", "Permission": "Read" }
    ]
  }
}
```

Questo JSON costituisce un esempio progettuale, non un meccanismo di isolamento del sistema operativo. I percorsi non devono essere hardcoded nel codice sorgente. Prevedi una configurazione aziendale e una configurazione utente, con precedenza della policy aziendale. L'utente ordinario non deve poter aggirare una restrizione imposta dalla policy aziendale attraverso la configurazione personale.

## 10. Fase 5 — Sicurezza reale a livello Windows
La whitelist applicativa non costituisce una sandbox. Una dipendenza compromessa, codice nativo o un processo figlio potrebbe ignorare completamente il Secure File Access Layer. Implementa o valuta meccanismi di protezione effettiva del sistema operativo. Analizza: ACL NTFS; identità Windows dedicate; account standard; token Windows con privilegi ridotti; Restricted Tokens; AppContainer; Windows Sandbox; isolamento in macchina virtuale; Job Objects; restrizioni sui processi figli; Windows Defender Application Control; AppLocker; Windows Firewall; altre tecnologie Windows pertinenti.
Per ogni tecnologia documenta: vantaggi; svantaggi; requisiti; compatibilità con Windows 11; compatibilità con .NET Framework; compatibilità con IIS Express; impatto sull'interfaccia desktop; impatto sul registro; impatto su HTTP.sys; impatto sui certificati; impatto sui processi figli; impatto sul loopback; impatto sul debugging; complessità di distribuzione; livello reale di protezione.
Non scegliere AppContainer automaticamente senza aver verificato la compatibilità. Valuta un'architettura con separazione tra: interfaccia grafica; componente che gestisce le configurazioni; componente che avvia IIS Express; eventuale broker privilegiato per operazioni eccezionali. Un eventuale broker deve esporre esclusivamente operazioni strettamente definite e autorizzate. Non deve accettare comandi arbitrari, percorsi arbitrari o argomenti non validati. Non deve consentire elevation of privilege.
La prima versione deve funzionare normalmente senza avviare uHost come amministratore. Se una determinata operazione necessita di privilegi elevati: spiega il motivo; indica le risorse coinvolte; richiedi una conferma esplicita; applica le policy aziendali; limita l'elevazione alla singola operazione; registra l'evento; nega l'operazione se l'elevazione è disabilitata. Non aggirare le restrizioni IT aziendali.

## 11. Fase 6 — Sicurezza di rete e modalità offline
uHost deve funzionare offline per le normali attività locali. Disabilita o rimuovi: telemetria; analytics; crash reporting esterno; feedback automatici; controlli automatici degli aggiornamenti; download automatici; richieste esterne non indispensabili. Le eventuali segnalazioni di errore devono essere salvate localmente.
Implementa una Network Policy. Comportamento predefinito: connessioni esterne non autorizzate: negate; accesso ai server remoti: disabilitato; accesso alle condivisioni di rete: disabilitato; accesso locale necessario a IIS Express: consentito secondo policy.
Distingui: traffico del processo uHost; traffico del processo IIS Express; traffico dell'applicazione web ospitata; traffico del browser; traffico dei processi figli. Non bloccare indiscriminatamente il traffico dell'applicazione web ospitata, che potrebbe avere necessità legittime di raggiungere servizi aziendali o database. Non confondere una configurazione applicativa con un blocco reale delle connessioni. Valuta regole firewall applicabili all'eseguibile uHost, previa approvazione IT. Non modificare automaticamente Windows Firewall. Gli aggiornamenti di uHost devono essere gestiti attraverso release aziendali controllate e verificate.

## 12. Fase 7 — Backup e ripristino
Implementa un sistema di backup automatico delle configurazioni prima di ogni modifica effettuata da uHost. Supporta: backup di applicationHost.config; backup di web.config quando modificato; backup delle configurazioni personalizzate; snapshot manuali; snapshot automatici; storico delle modifiche; data e ora; identificazione dell'utente; identificazione del progetto; descrizione dell'operazione; hash del file; confronto tra versioni; ripristino di una versione precedente; politiche di retention; eliminazione controllata dei backup.
Implementa scritture sicure e, dove supportato, atomiche. Gestisci: concorrenza; file modificati da Visual Studio; file utilizzati da IIS Express; file bloccati; configurazioni XML non valide; errori durante la scrittura; interruzioni durante il salvataggio; rollback automatico in caso di errore; prevenzione della perdita di dati.
I backup potrebbero contenere credenziali e connection string. Devono quindi essere protetti attraverso autorizzazioni appropriate e, quando necessario, cifratura. Non salvare backup sensibili in cartelle pubbliche o non autorizzate. Non inserire il contenuto integrale dei file di configurazione nei log. Non creare automaticamente copie dei sorgenti applicativi.

## 13. Fase 8 — Audit Logging
Implementa un sistema di logging strutturato. Registra almeno: avvio dell'applicazione; chiusura dell'applicazione; avvio di IIS Express; arresto di IIS Express; creazione di un sito; modifica di un sito; eliminazione di un sito; modifica dei binding; modifica dei percorsi; letture sensibili gestite dal Secure File Access Layer; scritture di file; eliminazioni; accessi negati; tentativi di accesso fuori dalla whitelist; tentativi di accesso a percorsi di rete; modifiche alla policy; creazione dei backup; ripristino dei backup; errori di validazione; eventuali richieste di elevazione; operazioni sui certificati; errori di sicurezza; versione di uHost; esito delle operazioni.
Per ogni evento registra, quando appropriato: timestamp; tipo di evento; severità; operazione; risorsa; progetto; utente; esito; motivazione.
Non registrare: password; token; API key; cookie; connection string complete; chiavi private; header di autenticazione; contenuti sensibili dei file; segreti presenti nelle eccezioni; parametri sensibili passati ai processi. Implementa redazione e masking dei dati sensibili.
Prevedi: rotazione dei log; retention; limite di dimensione; filtri; ricerca; esportazione controllata; protezione dei file di log. Distingui i log applicativi dalle evidenze di sicurezza ottenute attraverso il sistema operativo. Non dichiarare i log immutabili o a prova di manomissione se non esistono protezioni effettive che lo garantiscano.

## 14. Fase 9 — Funzionalità IIS Express
Preserva le funzionalità originali pertinenti a IIS Express. Verifica individualmente la compatibilità di ogni funzionalità. Non implementare o mostrare come disponibile una funzionalità supportata esclusivamente da IIS completo. Crea una matrice delle funzionalità con queste colonne: funzionalità; supporto nel progetto originale; supporto IIS Express; supporto uHost; limitazioni; privilegi necessari; rischi; test effettuati.

### 14.1 Connessioni e configurazioni
Supporta: configurazione globale IIS Express; file applicationHost.config personalizzati; configurazioni associate a solution Visual Studio; file `.sln`; eventuali altri formati di solution realmente supportati; cartelle `.vs`; configurazioni multiple; configurazioni separate per progetto; configurazioni separate per ambiente; nomi personalizzati; importazione; rimozione delle connessioni senza cancellare automaticamente i file originali.
Percorso globale tipico: `%USERPROFILE%\Documents\IISExpress\config\applicationhost.config`. Considera anche Documents reindirizzata attraverso le API Windows appropriate. Non assumere una struttura fissa delle cartelle `.vs`. Rileva correttamente le configurazioni generate da Visual Studio. Se una configurazione non esiste, guida l'utente nella sua creazione o nell'avvio iniziale del progetto.

### 14.2 Gestione siti
Supporta, dove possibile: creazione siti; modifica siti; eliminazione configurazioni sito; avvio siti; arresto siti; riavvio siti; apertura del sito nel browser; visualizzazione stato; gestione porte; gestione hostname; gestione percorsi fisici; gestione applicazioni; gestione directory virtuali; gestione di più siti; rilevamento dei conflitti; identificazione dei processi IIS Express attivi. Non terminare processi che non appartengono alla sessione o ai siti autorizzati senza conferma. Verifica l'identità reale dei processi prima di effettuare operazioni di arresto.

### 14.3 Binding
Supporta: HTTP; HTTPS; hostname; porte; indirizzi IP; binding localhost; rilevamento porte occupate; rilevamento configurazioni duplicate; diagnostica dei binding; visualizzazione delle prenotazioni URL. Comportamento predefinito: accesso solo locale; nessuna esposizione automatica alla rete; nessuna configurazione di accesso remoto; nessun binding wildcard non esplicitamente autorizzato. Qualunque modifica che possa esporre un sito alla rete deve essere chiaramente evidenziata e soggetta alla policy aziendale.

### 14.4 Runtime e architettura
Supporta, ove compatibile: ASP.NET Web Forms; VB.NET; C#; .NET Framework 4.6.2; .NET Framework 4.7.2; .NET Framework 4.8; CLR v4.0; Integrated Pipeline; Classic Pipeline; IIS Express x86; IIS Express x64. Ricorda che .NET Framework 4.6.2, 4.7.2 e 4.8 utilizzano CLR v4.0. Distingui l'architettura del programma uHost dall'architettura del processo IIS Express avviato. Rileva IIS Express nei percorsi standard: `C:\Program Files\IIS Express\iisexpress.exe`; `C:\Program Files (x86)\IIS Express\iisexpress.exe`. Prevedi anche il rilevamento di eventuali installazioni personalizzate. Valida l'eseguibile prima di avviarlo. Non utilizzare eseguibili arbitrari provenienti da percorsi modificabili senza adeguate verifiche. Gestisci correttamente le DLL legacy, i componenti COM e le librerie native quando l'architettura richiesta differisce.

### 14.5 Application Pool
Mantieni le configurazioni di Application Pool effettivamente supportate da IIS Express. Spiega nell'interfaccia e nella documentazione che IIS Express non possiede la stessa gestione degli Application Pool di IIS completo. Distingui: runtime; pipeline; configurazione logica del pool; identità Windows; isolamento dei processi; recycling; WAS; worker process `w3wp.exe`; processo `iisexpress.exe`. Non simulare funzionalità di isolamento non realmente disponibili.

### 14.6 Configurazioni web
Mantieni, se effettivamente supportate: Default Document; Handler Mappings; MIME Types; Modules; HTTP Response Headers; HTTP Redirect; URL Rewrite; Error Pages; Authentication; Authorization; Request Filtering; IP Security; Directory Browsing; ISAPI/CGI Restrictions; Classic ASP; FastCGI; Caching; Compression; Logging; Failed Request Tracing. Ogni funzionalità deve rispettare il Secure File Access Layer e la policy di sicurezza. Se una funzionalità non è supportata da IIS Express, nascondila oppure mostrala come non disponibile, spiegando il motivo.

## 15. Fase 10 — Diagnostica avanzata
Preserva e migliora, dove applicabile, le funzionalità diagnostiche presenti nel progetto originale.
**Binding Diagnostics** — verifica: porte occupate; binding duplicati; conflitti hostname; problemi HTTP.sys; URL reservation; configurazioni non valide; processi associati; problemi di avvio.
**SSL Diagnostics** — verifica: esistenza del certificato; scadenza; validità; catena di certificazione; corrispondenza hostname; disponibilità della chiave privata, senza esportarla o mostrarla; SSL binding; configurazioni HTTPS. Non installare automaticamente certificati. Non modificare automaticamente il trust store. Non ignorare errori TLS.
**Project Diagnostics** — verifica: configurazioni Visual Studio; percorsi fisici; applicationHost.config; web.config; runtime; pipeline; riferimenti ai progetti; incompatibilità; configurazioni mancanti; problemi di avvio.
**ASP.NET Core Diagnostics** — preserva questa funzionalità se compatibile con IIS Express e coerente con la superficie di attacco consentita. Verifica: runtime installati; moduli; architettura; ASP.NET Core Module; configurazioni di hosting. Non introdurre dipendenze non necessarie per supportarla.
**Diagnostica degli errori HTTP** — prevedi la possibilità di individuare e spiegare: errori HTTP 400; HTTP 401; HTTP 403; HTTP 404; HTTP 500; HTTP 500.19; errori di binding; errori di configurazione XML; errori di runtime; errori di architettura; problemi di autorizzazione.
I report diagnostici devono essere salvabili ed esportabili previa redazione dei dati sensibili.

## 16. Fase 11 — HTTP.sys e operazioni privilegiate
Analizza la sezione HTTP API del progetto originale. Preserva le funzionalità diagnostiche necessarie. Supporta in sola lettura, quando possibile: `netsh http show urlacl`; `netsh http show sslcert`. Analizza: URL ACL; prenotazioni HTTP; binding SSL; configurazioni HTTP.sys; accesso locale; accesso dalla rete; privilegi richiesti. Le modifiche devono essere disabilitate di default nella policy aziendale iniziale. Non modificare automaticamente: Windows Firewall; URL ACL; configurazioni SSL di sistema; trust store; certificati Windows; configurazioni IIS globali. Non eseguire comandi shell costruiti concatenando input utente non validato. Utilizza API o argomenti strutturati quando disponibili.

## 17. Fase 12 — Gestione dei processi
Centralizza la gestione dell'avvio dei processi. Analizza tutti gli utilizzi di: Process.Start; ProcessStartInfo; ShellExecute; P/Invoke; processi figli; script batch; PowerShell; cmd.exe. Implementa: whitelist degli eseguibili; validazione dei percorsi; validazione degli argomenti; working directory autorizzata; gestione sicura delle variabili d'ambiente; gestione dell'output; gestione degli errori; controllo del ciclo di vita; identificazione dei processi avviati da uHost. Non ereditare o propagare segreti ai processi figli quando non necessari, compatibilmente con le esigenze delle applicazioni web. Evita l'esecuzione di comandi arbitrari.
Prevedi l'avvio di IIS Express tramite configurazioni equivalenti a:

```powershell
& "C:\Program Files\IIS Express\iisexpress.exe" `
    /config:"C:\Development\IISExpress\applicationhost.config" `
    /site:"uGeo-Dev"
```

Oppure, se appropriato:

```powershell
& "C:\Program Files\IIS Express\iisexpress.exe" `
    /path:"C:\Development\uGeo" `
    /port:8080
```

Questi sono esempi. Non eseguirli direttamente sul sistema dell'utente senza aver verificato i percorsi e l'ambiente.

## 18. Fase 13 — Interfaccia grafica e branding
Trasforma il branding originale in uHost. Sostituisci, dove consentito: nome applicazione; titolo finestra; schermata About; icona; logo; metadati degli assembly; nome eseguibile; descrizione prodotto; nome installer; riferimenti visibili al prodotto; nome delle cartelle applicative; identificativi aziendali. Non rimuovere le attribuzioni richieste dalla licenza originale. Non modificare indiscriminatamente i namespace delle API condivise, in particolare eventuali implementazioni `Microsoft.Web.Administration` e `Microsoft.Web.Management`, se ciò compromette compatibilità o interoperabilità. Valuta una migrazione progressiva dei namespace interni. Mantieni il riferimento al progetto originale nella documentazione e nella schermata delle licenze.

### 18.1 Stile grafico
Realizza un'interfaccia: professionale; moderna; coerente; leggibile; intuitiva; adatta a sviluppatori; orientata alla gestione tecnica; rispettosa dell'identità di uHost. Non riscrivere completamente il framework grafico esistente senza una motivazione tecnica concreta. Preserva la struttura utile di IIS Manager: pannello Connections a sinistra; pannello Features View al centro; pannello Actions a destra. Valuta il supporto a: tema chiaro; tema scuro; ridimensionamento delle finestre; DPI elevati; navigazione da tastiera; accessibilità; ricerca; filtri; messaggi di errore comprensibili. Se il logo ufficiale o le specifiche del brand non sono disponibili, utilizza elementi provvisori chiaramente identificati. Non inventare un logo ufficiale.

### 18.2 Security Center
Aggiungi una sezione Security Center. Deve consentire di visualizzare: stato della sicurezza; policy attiva; percorsi autorizzati; permessi concessi; percorsi negati; ultimo accesso negato; log di sicurezza; stato dei backup; stato delle restrizioni di rete; stato dell'elevazione; stato dell'isolamento Windows; dipendenze e versione; eventuali configurazioni rischiose. Indica chiaramente quali protezioni sono: attive; disattivate; non supportate; non configurate; applicative; applicate dal sistema operativo. Non mostrare indicatori verdi o dichiarazioni di sicurezza per protezioni che non sono realmente operative.

### 18.3 Gestione ambienti
Prevedi una struttura simile a:

```
uHost
└── IIS Express
    ├── uGeo - Development
    │   └── localhost:8080
    ├── uGeOOH - Development
    │   └── localhost:8081
    ├── Monitora - Development
    │   └── localhost:8082
    └── Sandbox - Test
        └── localhost:8083
```

Si tratta di esempi dimostrativi. Non creare automaticamente ambienti aziendali reali. Consenti agli sviluppatori di organizzare più configurazioni indipendenti.

### 18.4 Permessi e richieste di accesso
Quando l'applicazione necessita di accedere a un nuovo percorso: mostra il percorso; mostra il motivo; mostra il tipo di accesso richiesto; mostra il progetto coinvolto; mostra l'operazione che richiede l'accesso; consenti autorizzazione solo se prevista dalla policy; evita autorizzazioni eccessivamente ampie; consenti il rifiuto; registra la decisione. Non trasformare automaticamente un accesso negato in un accesso consentito. Non consentire agli utenti di ignorare una policy amministrativa.

## 19. Fase 14 — Progetti da analizzare
Analizza i seguenti progetti e individua quelli effettivamente presenti nella versione selezionata: JexusManager; JexusManager.Shared; JexusManager.Features.*; JexusManager.Features.Access; JexusManager.Features.Logging; JexusManager.Features.HttpApi; Microsoft.Web.Administration; Microsoft.Web.Configuration.AppHostFileProvider; Microsoft.Web.Management; CertificateInstaller; Setup; lib; Tests; Tests.JexusManager; .github.
Per ogni progetto determina: responsabilità; dipendenze; punti di ingresso; funzionalità; accessi sensibili; necessità per IIS Express; necessità per uHost; possibilità di rimozione; modifiche richieste; test necessari. Non assumere che un progetto sia sicuro solamente perché il suo nome sembra innocuo. Non assumere che una funzionalità sia utilizzata o inutilizzata senza verificarne le chiamate. Crea una mappa architetturale delle dipendenze.

## 20. Fase 15 — Qualità del codice e architettura
Adotta, dove appropriato: SOLID; Separation of Concerns; Dependency Injection; Least Privilege; Defense in Depth; Secure by Default; Fail Secure; Default Deny; interfacce esplicite; servizi centralizzati; responsabilità ben definite; gestione strutturata degli errori; configurazione tipizzata; testabilità; backward compatibility. Evita overengineering. Non imporre Clean Architecture o altre architetture complesse se non portano benefici concreti. Preserva il più possibile la compatibilità con upstream per rendere sostenibili i futuri aggiornamenti. Ogni modifica importante deve essere motivata attraverso un Architecture Decision Record.
Crea: `docs/architecture/`. Inserisci diagrammi Mermaid relativi a: architettura generale; dipendenze; accesso al file system; flusso di autorizzazione; avvio di IIS Express; backup; ripristino; logging; confini di sicurezza; comunicazioni di rete; process isolation; eventuale broker privilegiato.

## 21. Fase 16 — Dipendenze e supply chain security
Analizza tutte le dipendenze dirette e transitive. Utilizza, quando compatibile: `dotnet list package --vulnerable --include-transitive`. Se il comando non è applicabile alla struttura legacy del progetto, utilizza strumenti alternativi appropriati.
Controlla: pacchetti obsoleti; pacchetti vulnerabili; dipendenze non mantenute; dipendenze con licenze incompatibili; DLL senza provenienza verificabile; pacchetti non necessari; dipendenze utilizzate esclusivamente dalla telemetria; dipendenze utilizzate esclusivamente da funzionalità rimosse; dipendenze delle pipeline; script scaricati durante la build.
Non aggiornare indiscriminatamente tutte le librerie. Per ogni aggiornamento valuta: motivazione; compatibilità; vulnerabilità risolta; breaking change; impatto sul runtime; impatto su .NET Framework; test necessari.
Prevedi: versioni delle dipendenze controllate; lock file quando supportati; package source mapping quando appropriato; verifica degli hash; SBOM; monitoraggio delle vulnerabilità; procedure di aggiornamento.

## 22. Fase 17 — Analisi statica e dinamica
Utilizza strumenti appropriati, se disponibili: Microsoft Defender; VirusTotal; Process Monitor; Process Explorer; TCPView; ILSpy; Semgrep; CodeQL; analizzatori Roslyn; Windows Sandbox; macchina virtuale Windows. Non caricare codice sorgente aziendale, configurazioni aziendali o binari proprietari su servizi esterni senza autorizzazione. Per VirusTotal, privilegia la ricerca di hash già esistenti.
Per gli installer originali verifica:

```powershell
Get-FileHash .\JexusManager_x64.msi -Algorithm SHA256
Get-AuthenticodeSignature .\JexusManager_x64.msi |
    Format-List Status, StatusMessage, SignerCertificate
```

Verifica anche eventuali hash SHA-1 pubblicati dal produttore, ma non utilizzare SHA-1 come unica garanzia di integrità. Non confondere uno script di firma presente nel repository con una verifica effettiva della firma del binario distribuito.
Durante l'analisi dinamica verifica: accessi ai file; accessi al registro; processi figli; DLL caricate; connessioni di rete; utilizzo di certificati; file temporanei; modifiche alle configurazioni; richieste di elevazione; comportamento durante installazione; comportamento durante disinstallazione. Usa esclusivamente ambienti isolati per test potenzialmente invasivi. Se non hai accesso agli strumenti necessari, documenta chiaramente quali verifiche devono essere eseguite manualmente. Non inventare risultati.

## 23. Fase 18 — Test automatici
Crea o estendi una suite di test automatizzati.
**Unit Test** — testa: PathValidator; AccessPolicy; SecureFileService; PermissionManager; AuditLogger; BackupManager; NetworkPolicy; SecuritySettings; masking dei segreti; validazione dei binding; validazione delle configurazioni; validazione degli argomenti dei processi.
**Security Test** — verifica almeno: accesso autorizzato; accesso non autorizzato; accesso a percorsi esterni; path traversal; directory traversal; symbolic link; junction; reparse point; hard link; percorsi UNC; alternate data stream; path con prefissi speciali; directory con nomi simili; modifica concorrente dei percorsi; TOCTOU; alterazione della configurazione di sicurezza; override della policy aziendale; tentativi di bypass; esecuzione di processi non autorizzati; command injection; argomenti non validi; accessi diretti che bypassano SecureFileService; esposizione accidentale di informazioni sensibili; comunicazioni esterne; modifiche non autorizzate; tentativi di elevazione. Per XML analizza anche: XML External Entity; DTD; riferimenti esterni; configurazioni malformate; documenti eccessivamente grandi; gestione sicura dei parser. I test devono utilizzare esclusivamente fixture, file temporanei e percorsi di laboratorio.
**Integration Test** — testa: avvio IIS Express; arresto IIS Express; creazione sito; modifica sito; modifica binding; importazione configurazione; gestione di più configurazioni; backup; ripristino; configurazioni concorrenti; gestione errori; operazioni senza privilegi amministrativi; compatibilità x86 e x64.
**End-to-End Test** — crea almeno: 1. un sito HTML statico; 2. un progetto ASP.NET Web Forms VB.NET; 3. un progetto ASP.NET Web Forms C#; 4. un progetto .NET Framework 4.6.2, se il targeting pack è disponibile; 5. un progetto .NET Framework 4.7.2, se il targeting pack è disponibile; 6. un progetto .NET Framework 4.8, se appropriato; 7. un progetto con directory virtuale; 8. un progetto con autenticazione; 9. un progetto con HTTPS locale; 10. un progetto con più configurazioni. Tutti i progetti devono utilizzare dati fittizi. Verifica anche il comportamento con: connessione Internet disabilitata; account Windows standard; accesso negato; file bloccati; configurazione non valida; porta occupata; IIS Express non installato; runtime mancante; disco pieno o impossibilità di scrittura. I test di sicurezza devono verificare anche eventuali limitazioni effettive del sistema operativo, non solamente quelle implementate nelle classi applicative.

## 24. Fase 19 — Integrazione con gli strumenti di sviluppo
uHost deve poter essere utilizzato senza aprire Visual Studio, purché l'applicazione sia già compilata e correttamente configurata. Analizza l'integrazione con: Visual Studio; Visual Studio Code; Claude Code; Codex; Google Antigravity; terminale PowerShell; GitHub. Studia anche l'estensione originale: https://marketplace.visualstudio.com/items?itemName=lextudio.iis. Valuta la possibilità futura di un'estensione VS Code dedicata a uHost. Non introdurre automaticamente nuove dipendenze da servizi esterni. Valuta una CLI locale sicura per: elencare siti; visualizzare configurazioni; avviare un sito autorizzato; arrestare un sito autorizzato; visualizzare lo stato; effettuare un backup; generare diagnostica. La CLI deve rispettare le stesse policy dell'interfaccia grafica. Non deve costituire un percorso alternativo per aggirare i controlli di sicurezza. L'estensione VS Code e la CLI completa possono essere pianificate come funzionalità successive, se non indispensabili alla prima release.

## 25. Fase 20 — Installer aziendale
Crea una procedura di packaging indipendente dal progetto originale. L'installer deve: utilizzare il nome uHost; installare `uHost.exe`; utilizzare una cartella aziendale appropriata; dichiarare i prerequisiti; rilevare IIS Express; rilevare il runtime richiesto; non installare componenti non necessari; non installare servizi Windows non autorizzati; non installare certificati automaticamente; non modificare Windows Firewall automaticamente; non modificare URL ACL automaticamente; non richiedere privilegi amministrativi per l'esecuzione ordinaria; supportare disinstallazione pulita; non cancellare configurazioni utente senza consenso; preservare eventuali backup secondo policy; supportare installazione x64; valutare ARM64 in base al supporto reale. Se appropriato, prevedi una modalità portabile. La modalità portabile non deve essere progettata per aggirare le policy IT aziendali. Documenta tutti i file installati, le modifiche al registro e le eventuali modifiche di sistema.
**Firma digitale** — predisponi la firma digitale degli installer e degli eseguibili. Utilizza algoritmi moderni, preferibilmente SHA-256. Analizza lo script originale `sign.installers.ps1`, se presente. Non includere certificati privati, password o chiavi nel repository. Non creare certificati di produzione fittizi. Se non è disponibile un certificato aziendale, produci una build di sviluppo chiaramente identificata come non firmata e documenta la procedura necessaria per firmare la release finale.
Pubblica: hash SHA-256; versione; changelog; SBOM; riferimento al commit; risultati dei test; informazioni sulla firma; eventuali limitazioni note.

## 26. Fase 21 — CI/CD e GitHub
Prevedi una pipeline GitHub Actions o equivalente, compatibile con la struttura del progetto. La pipeline deve includere: 1. checkout del codice; 2. ripristino controllato delle dipendenze; 3. compilazione; 4. unit test; 5. security test; 6. analisi statica; 7. analisi delle vulnerabilità; 8. generazione dello SBOM; 9. packaging; 10. calcolo hash SHA-256; 11. firma digitale, se configurata e autorizzata; 12. produzione degli artifact; 13. generazione delle informazioni di release.
Applica il minimo privilegio alle pipeline. Proteggi i secret. Non utilizzare token con permessi eccessivi. Non consentire automaticamente a codice proveniente da pull request non attendibili di utilizzare segreti di produzione. Prevedi la revisione delle modifiche sensibili.
Crea: `SECURITY.md`; `CONTRIBUTING.md`; `CHANGELOG.md`; `CODEOWNERS`, con responsabili da definire se non noti; template per issue; template per pull request; policy di gestione delle vulnerabilità; procedura di aggiornamento upstream; procedura di gestione delle release. Non creare repository remoti, pubblicare release o effettuare push verso GitHub senza autorizzazione.

## 27. Fase 22 — Documentazione completa
Crea documentazione in italiano, con termini tecnici inglesi quando appropriato. Organizza la documentazione in: `docs/architecture/`, `docs/security/`, `docs/installation/`, `docs/configuration/`, `docs/development/`, `docs/deployment/`, `docs/testing/`, `docs/troubleshooting/`, `docs/user-guide/`, `docs/decisions/`.
Produci almeno i seguenti documenti: `README.md`; `INSTALLATION_GUIDE.md`; `USER_GUIDE.md`; `DEVELOPER_GUIDE.md`; `BUILD_GUIDE.md`; `CONFIGURATION_GUIDE.md`; `IIS_EXPRESS_GUIDE.md`; `SECURITY_GUIDE.md`; `SECURITY_AUDIT.md`; `THREAT_MODEL.md`; `RISK_REGISTER.md`; `FILE_ACCESS_INVENTORY.md`; `NETWORK_ACCESS_INVENTORY.md`; `DEPENDENCY_AUDIT.md`; `PRIVILEGE_AUDIT.md`; `BACKUP_AND_RESTORE.md`; `WINDOWS_ISOLATION.md`; `TROUBLESHOOTING.md`; `TESTING_GUIDE.md`; `DEPLOYMENT_GUIDE.md`; `UPSTREAM_MAINTENANCE.md`; `FEATURE_MATRIX.md`; `CHANGELOG.md`; `LICENSE`; `THIRD_PARTY_NOTICES.md`; `ROADMAP.md`; `IMPLEMENTATION_STATUS.md`. Evita duplicazioni inutili tra i documenti.
La guida utente deve spiegare passo per passo: come installare IIS Express; come verificare se IIS Express è installato; come scaricare e verificare uHost; come installare uHost; come avviare uHost senza privilegi amministrativi; come collegare una configurazione globale; come collegare un file applicationHost.config; come collegare una solution Visual Studio; come creare un sito; come configurare un binding; come configurare una porta; come utilizzare localhost; come configurare il runtime; come scegliere l'architettura; come gestire applicazioni; come gestire directory virtuali; come avviare e arrestare IIS Express; come utilizzare i backup; come ripristinare una configurazione; come leggere i log; come gestire le autorizzazioni; come utilizzare le diagnostiche; come risolvere i problemi comuni.
Spiega la differenza tra: IIS; IIS Express; Jexus Manager; uHost; Visual Studio; MSBuild; applicationHost.config; web.config; HTTP.sys; Application Pool; worker process; CLR; pipeline Integrated e Classic. Includi esempi di configurazione per VB.NET Web Forms. Includi un esempio con: nome sito: uGeo-Dev; percorso fisico: `C:\Development\uGeo`; protocollo: HTTP; hostname: localhost; porta: 8080; runtime: v4.0; pipeline: Integrated; architettura: x64, se compatibile; accesso esterno: disabilitato. Spiega che il percorso fisico deve puntare alla cartella corretta contenente il web.config principale. Includi esempi XML corretti e contestualizzati. Non presentare frammenti XML come configurazioni complete se non lo sono.

## 28. Documentazione originale da studiare
Studia tutte le sezioni pertinenti della documentazione ufficiale. Utilizza come punti di partenza: https://docs.lextudio.com/jexusmanager/getting-started/features; …/getting-started/install; …/tutorials/express-specific; …/tutorials/vs-diagnostics; …/tutorials/binding-diagnostics; …/tutorials/ssl-diagnostics; …/tutorials/ancm-diagnostics; …/tutorials/inplace-elevation; …/getting-started/vscode; …/support/known-issues; https://github.com/jexuswebserver/JexusManager; https://learn.microsoft.com/en-us/iis/extensions/introduction-to-iis-express/iis-express-overview. Verifica l'effettiva disponibilità dei link. Se le pagine sono state spostate, individua le nuove sezioni ufficiali. Confronta le informazioni della documentazione con il codice sorgente. Considera la possibilità che alcune pagine siano obsolete.

## 29. Licenza e attribuzioni
Verifica la licenza presente nel commit selezionato. Il repository originale risulta distribuito con licenza MIT, ma devi verificarlo direttamente. Mantieni: copyright originale; attribuzioni obbligatorie; testo della licenza MIT; licenze delle dipendenze; eventuali notice; riferimenti ai componenti di terze parti. Non attribuire a uHost la paternità esclusiva del codice originale. Indica chiaramente che uHost deriva da Jexus Manager. Nella schermata About prevedi una formulazione equivalente a: "uHost — Host Manager / Based on the open-source Jexus Manager project." Consulta le licenze prima di riutilizzare logo, marchi e asset grafici originali. La licenza del codice non implica automaticamente il diritto di utilizzare ogni marchio o elemento grafico.

## 30. Roadmap futura
Predisponi un'architettura che consenta eventuali sviluppi futuri: gestione IIS completo; gestione server remoti autorizzati; gestione ambienti Node.js; gestione ambienti Python; gestione di altri web server; gestione centralizzata dei progetti; monitoraggio avanzato dei processi; gestione avanzata delle porte; gestione dei certificati SSL; backup e versioning avanzato delle configurazioni; integrazione VS Code; CLI; diagnostica avanzata; eventuali integrazioni aziendali. Non implementare queste funzionalità automaticamente se non sono necessarie alla versione 1.0.0. Mantieni separati gli obiettivi della prima versione dagli sviluppi futuri.

## 31. Criteri di accettazione della versione 1.0.0
La versione 1.0.0 può essere considerata candidata alla distribuzione aziendale solamente se: il progetto compila; la build è documentata e ripetibile; le funzionalità principali IIS Express funzionano; l'applicativo funziona normalmente senza privilegi amministrativi; il branding uHost è presente; la licenza originale è rispettata; le dipendenze sono inventariate; le vulnerabilità note sono state valutate; eventuali vulnerabilità critiche non risolte bloccano la release; l'accesso ai file è stato centralizzato dove tecnicamente possibile; gli accessi residui sono documentati; la whitelist funziona; il comportamento Default Deny è verificato; i test di traversal e bypass sono superati per il perimetro implementato; la telemetria non necessaria è rimossa; gli aggiornamenti automatici esterni sono disabilitati; le comunicazioni esterne non necessarie sono rimosse; il funzionamento offline è verificato; i backup funzionano; il ripristino funziona; il logging funziona; i segreti non vengono esposti nei log; gli accessi negati vengono tracciati; le operazioni privilegiate sono disabilitate o controllate; le limitazioni dell'isolamento Windows sono chiaramente documentate; le configurazioni IIS Express sono gestite correttamente; la compatibilità VB.NET Web Forms è verificata negli ambienti disponibili; la diagnostica è funzionante; l'installer è verificabile; gli hash SHA-256 sono disponibili; lo SBOM è disponibile; la documentazione è completa; le attribuzioni sono corrette; i test sono eseguiti e documentati; i rischi residui sono dichiarati; non esistono modifiche non autorizzate al sistema operativo; l'IT aziendale ha approvato la distribuzione.
Non dichiarare uHost completamente sicuro. Fornisci una valutazione motivata della sicurezza, delle verifiche eseguite e dei rischi residui.

## 32. Modalità di lavoro
Organizza il lavoro nelle seguenti milestone: M0 — Repository Analysis; M1 — Security Audit; M2 — Independent Build; M3 — Attack Surface Reduction; M4 — Secure File Access; M5 — Windows Isolation; M6 — Network Security; M7 — Backup and Restore; M8 — Audit Logging; M9 — IIS Express Features; M10 — Diagnostics; M11 — uHost Branding; M12 — Security Center; M13 — Automated Testing; M14 — Installer; M15 — CI/CD; M16 — Documentation; M17 — Release Candidate; M18 — Enterprise Validation.
Crea un file persistente `IMPLEMENTATION_STATUS.md`. Per ogni attività registra: identificativo univoco; descrizione; priorità; stato; file coinvolti; dipendenze; decisioni; rischi; modifiche implementate; test eseguiti; risultato; attività mancanti. Utilizza gli stati: NOT STARTED; ANALYZING; PLANNED; IN PROGRESS; IMPLEMENTED; TESTED; BLOCKED; COMPLETED. Non considerare IMPLEMENTED equivalente a TESTED. Non considerare TESTED equivalente a certificato sicuro.
Mantieni una matrice di tracciabilità tra ogni requisito di questo Master Prompt, la relativa implementazione e i test. Questo è fondamentale: nessun requisito deve essere dimenticato, saltato o eliminato silenziosamente. Se un requisito non è applicabile: spiega perché; indica le evidenze; proponi una soluzione alternativa, se necessaria. Se un requisito è bloccato: spiega il blocco; indica cosa manca; proponi il prossimo passo.
Mantieni il Master Prompt nel repository come documento di riferimento, per esempio: `docs/PROJECT_REQUIREMENTS.md`. Crea inoltre un file `CLAUDE.md` contenente le regole permanenti del progetto, i comandi di build, i comandi di test, le policy di sicurezza e i riferimenti ai documenti di progetto. Il file CLAUDE.md deve guidare anche eventuali sessioni future di Claude Code, evitando che la perdita di contesto comporti la perdita dei requisiti.

## 33. Modalità di implementazione
Non effettuare un'unica modifica gigantesca al repository. Procedi attraverso modifiche piccole, verificabili e coerenti. Per ogni milestone: 1. analizza il codice esistente; 2. definisci il problema; 3. identifica i file coinvolti; 4. progetta la soluzione; 5. valuta l'impatto; 6. identifica i rischi; 7. definisci i test; 8. implementa; 9. compila; 10. esegui i test disponibili; 11. analizza i risultati; 12. correggi eventuali regressioni; 13. aggiorna la documentazione; 14. aggiorna IMPLEMENTATION_STATUS.md; 15. aggiorna la matrice di tracciabilità; 16. riporta le modifiche e i rischi residui.
Non interrompere il lavoro per domande banali se puoi assumere una scelta tecnica reversibile e motivata. Richiedi invece conferma prima di operazioni: distruttive; irreversibili; privilegiate; che modificano il sistema operativo; che accedono a risorse aziendali; che espongono dati all'esterno; che pubblicano codice; che rimuovono funzionalità essenziali; che richiedono decisioni aziendali. Non alterare test esistenti solamente per farli passare. Non nascondere errori. Non disabilitare controlli di sicurezza per facilitare la compilazione. Non introdurre implementazioni fittizie spacciandole per funzionalità complete.

## 34. Prima attività da eseguire
Inizia esclusivamente con l'analisi del repository e la pianificazione. Non iniziare subito a rinominare progetti, eliminare dipendenze o modificare classi. Come prima attività: 1. identifica il commit e la release di riferimento; 2. analizza il repository; 3. analizza la documentazione ufficiale; 4. identifica tutti i progetti; 5. identifica la struttura della solution; 6. identifica i requisiti di compilazione; 7. identifica le dipendenze; 8. individua tutti i potenziali accessi sensibili; 9. individua eventuali comunicazioni esterne; 10. identifica i meccanismi di aggiornamento; 11. identifica i meccanismi di elevazione; 12. identifica le funzionalità IIS Express da mantenere; 13. identifica le funzionalità non necessarie; 14. valuta l'architettura originale; 15. proponi l'architettura target di uHost; 16. proponi la strategia di isolamento Windows; 17. proponi il Secure File Access Layer; 18. predisponi la matrice di tracciabilità dei requisiti; 19. predisponi la roadmap delle milestone; 20. produci un report iniziale completo.
Il report iniziale deve contenere: Executive Summary; stato del repository; struttura dei progetti; diagramma dell'architettura attuale; diagramma dell'architettura proposta; analisi delle dipendenze; rischi di sicurezza; funzionalità da mantenere; funzionalità da rimuovere; modifiche proposte; file e progetti da modificare; nuovi progetti da creare; strategia dei test; strategia di compilazione; strategia di distribuzione; strategia di aggiornamento upstream; criticità; decisioni da approvare; attività ordinate per priorità; definizione di Done per ogni milestone.
Dopo aver completato questo report, sottoponi il piano generale alla mia approvazione. Una volta approvato il piano, procedi milestone per milestone, conservando tutti i requisiti presenti in questo documento.
L'obiettivo finale non è semplicemente ottenere una versione rinominata di Jexus Manager, ma un prodotto chiamato uHost, progettato per essere sicuro, verificabile, documentato, manutenibile e realmente utile agli sviluppatori.

---
*Nota di esecuzione (2026-12-08): l'utente ha chiesto di procedere senza interruzioni fino al completamento di tutte le fasi; la sezione 34 ("sottoponi il piano alla mia approvazione") è stata quindi considerata superata dall'istruzione esplicita. Il report iniziale è in [`INITIAL_REPORT.md`](INITIAL_REPORT.md).*
