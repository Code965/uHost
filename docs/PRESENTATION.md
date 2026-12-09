# uHost — Host Manager

**Gestione sicura di IIS Express in locale, senza privilegi amministrativi.**
Documento di presentazione del progetto · branch `feature/hardening-1.1` · dicembre 2026

---

## 1. In una frase

uHost permette a ogni sviluppatore di creare, configurare, avviare e diagnosticare i siti IIS Express sul proprio PC, con un'interfaccia moderna, **senza diritti di amministratore** e con controlli di sicurezza che impediscono all'applicazione di toccare file, rete o configurazioni che non le competono.

## 2. Il problema che risolve

| Oggi, senza uHost | Con uHost |
|---|---|
| I siti IIS Express si configurano a mano in `applicationhost.config` o passando da Visual Studio | Interfaccia grafica per siti, binding, application pool, moduli, autenticazione, regole di rewrite… |
| Avviare un sito spesso richiede di aprire Visual Studio | Start/Stop/Restart/Browse dal pannello, siti avviati automaticamente all'accesso |
| Gli strumenti esistenti (IIS Manager, Jexus Manager) chiedono di essere eseguiti come amministratore, scaricano aggiornamenti, accedono a tutto il disco | Nessuna elevazione, nessuna comunicazione esterna, accesso ai file solo dove autorizzato |
| Un errore nella configurazione non lascia traccia e non si torna indietro | Backup cifrato automatico prima di ogni modifica, ripristino e confronto; audit log di ogni operazione |
| Collegare il debugger di Visual Studio al processo giusto è manuale | Script di aggancio automatico (anche "tutti i siti") come strumento esterno di VS |

## 3. Da dove viene: un fork controllato

uHost nasce da **[Jexus Manager](https://github.com/jexuswebserver/JexusManager)** (Lex Li / LeXtudio, licenza **MIT**), un clone open source di IIS Manager.

- **Tenuto:** il motore di lettura/scrittura delle configurazioni IIS (`Microsoft.Web.Administration` compatibile) e i moduli di gestione delle funzionalità (Default Document, MIME, Handlers, Authentication, URL Rewrite, …). I namespace upstream non sono rinominati, per poter integrare le correzioni future (ADR-0001/0004).
- **Rimosso fisicamente** (non solo nascosto): server Jexus, gestione IIS completo e server remoti, PHP Manager, Server Certificates, update check su GitHub, esecuzione come amministratore, `cmd.exe`/`runas`, build automatica dei progetti, binari non verificabili, dipendenze inutili.
- **Aggiunto** (codice nuovo in `UrbiStat.uHost.*`, circa 14.000 righe): livello di sicurezza, Security Center, backup, audit, avvio controllato di IIS Express, interfaccia ridisegnata, test.
- Copyright e licenze di terze parti mantenuti (`LICENSE.md`, `THIRD_PARTY_NOTICES.md`).

## 4. Cosa fa

- **Siti e applicazioni:** crea, modifica, elimina siti, applicazioni e directory virtuali; binding HTTP/HTTPS su localhost; application pool (runtime, pipeline, 32/64 bit).
- **Funzionalità IIS:** 22 pagine di configurazione (Default Document, Directory Browsing, Error Pages, HTTP Redirect, Response Headers, MIME Types, Authentication, Authorization, IP Restrictions, ISAPI/CGI, Request Filtering, SSL, Compression, Output Caching, Logging, Failed Request Tracing, ASP, CGI, Handler Mappings, ISAPI Filters, Modules, URL Rewrite, FastCGI, HTTP API).
- **Ciclo di vita:** Start/Stop/Restart/Browse, siti avviati all'accesso, chiusura pulita dei processi avviati da uHost (Job Object di Windows).
- **Diagnostica:** Binding, SSL, Visual Studio, ASP.NET Core (offline).
- **Sicurezza e governance:** Security Center (stato reale delle protezioni), richieste di accesso granulari ai file, backup cifrati e ripristino con confronto, audit log strutturato e mascherato, policy aziendale centralizzata.
- **Integrazione Visual Studio:** script `tools/vs/Attach-IisExpressSite.ps1` per agganciare il debugger a un sito o a tutti.
- **CLI** compatibile `appcmd` per IIS Express (start/stop, elenchi).

## 5. Interfaccia

Nuovo design chiaro bianco/verde con barra del titolo verde scuro e logo uHost (pacchetto in `docs/design/uhost-redesign-green/`):

- barra del titolo con logo, menu e ricerca;
- breadcrumb con stato della connessione e aggiornamento;
- pannello **Connections** con filtro e albero (porte dei siti, numero dei siti);
- **pagina del sito**: testata con stato Running/Stopped, Browse, Restart, binding, application pool, percorso e scope; funzionalità a riquadri raggruppate per categoria o in ordine A–Z, con filtro; pannello **Actions** raggruppato (Manage website, Edit site, Configure, Troubleshooting);
- status bar con numero di funzionalità, scope e stato del sito.

Il redesign è solo grafico: ogni comando richiama la funzione originale (nessuna funzionalità rimossa). Dettagli e limiti in `docs/design/REDESIGN_STATUS.md`.

## 6. Sicurezza: come è blindato

### Principi
1. **Default deny sul file system** — uHost legge e scrive solo i percorsi autorizzati (policy aziendale > regole utente); tutto il resto è negato. Cartelle sensibili (`.ssh`, credenziali, browser, UserSecrets, Vault…) sempre negate.
2. **Nessuna rete in uscita** — niente telemetria, update check, download; i link si aprono nel browser solo verso localhost; percorsi UNC rifiutati.
3. **Nessuna elevazione di default** — ogni operazione amministrativa passa da un unico cancello (disattivato di default, conferma per singola operazione, audit) e da un helper firmato che può toccare solo voci di IIS Express.
4. **Processi controllati** — IIS Express solo se firmato Microsoft e installato in Program Files; avviato senza shell, senza ereditare handle o segreti, dentro un Job Object; opzione Restricted Token che fa imporre l'isolamento a Windows.
5. **Fail secure** — se un controllo non può essere eseguito, l'operazione si blocca (es. policy aziendale illeggibile → lockdown; cifratura di una password non disponibile → nessun salvataggio).
6. **Tracciabilità senza fughe di dati** — audit di ogni operazione, password/token/connection string mascherati ovunque (log, crash report, messaggi).

### Architettura di sicurezza

```mermaid
flowchart LR
    UI[Interfaccia uHost<br/>moduli IIS upstream] --> SFAL[Secure File Access Layer<br/>default deny, policy, richieste di accesso]
    UI --> SPL[SecureProcessLauncher<br/>IIS Express firmato, Job Object, Restricted Token]
    UI --> GATE[ElevationGate<br/>off di default, conferma, audit]
    GATE --> HELPER[Helper firmato<br/>solo voci IIS Express]
    SFAL --> FILES[(applicationhost.config<br/>web.config, progetti)]
    SFAL --> BACKUP[(Backup cifrati DPAPI)]
    UI --> AUDIT[(Audit log mascherato)]
    POLICY[(Policy aziendale<br/>ProgramData, solo IT)] --> SFAL
    SPL --> IIS[iisexpress.exe]
```

### Verifiche fatte
| Verifica | Esito |
|---|---|
| Audit iniziale, inventari accessi file/rete/privilegi, threat model, registro rischi | `docs/security/` |
| Verifica indipendente 1.1 | rilievi chiusi o registrati (`INDEPENDENT_VERIFICATION_1.1.md`) |
| **Revisione completa 2026-12-09** (4 aree in parallelo + scansioni) | 1 alto e 11 medi trovati e **corretti** (`SECURITY_REVIEW_2026-12-09.md`) |
| Test automatici | **269** unit/security, **40** end-to-end con IIS Express reale da utente standard, **24** test di isolamento imposto dal sistema operativo; test upstream invariati |
| Dipendenze | nessun pacchetto vulnerabile; firme NuGet obbligatorie; SBOM CycloneDX; build riproducibile da clone pulito |
| Segreti nel repository e nella cronologia | nessuno; dati personali rimossi dagli esempi |

### Rischi residui principali (dettaglio in `RISK_REGISTER.md`)
- Build non ancora firmata con certificato aziendale (**bloccante per la distribuzione**, R-08).
- IIS Express e l'applicazione ospitata girano con l'identità dello sviluppatore: uHost non è una sandbox (opzione Restricted Token disponibile, R-23).
- I binding "solo locali" sono un filtro sull'header Host di HTTP.sys (R-25): serve il firewall gestito da IT.
- Script di hardening amministrativi e verifiche in VM non ancora eseguiti (R-24).
- Moduli upstream FastCGI/CGI/ISAPI/Handler Mappings disponibili (R-32): da decidere con IT.

## 7. Tecnologia

- .NET 10, WinForms, Windows 10 1809+ (x64); nessun servizio installato.
- Pacchetto: ZIP portabile e **MSI per-macchina** (WiX v5), SBOM, hash SHA-256 (`build\build.ps1 -Msi`).
- CI GitHub Actions pronta (non attiva): build, test, controllo vulnerabilità.
- Documentazione completa in italiano: guida utente, installazione, configurazione, sicurezza, architettura e ADR, sviluppo, test, rilascio, troubleshooting.

## 8. Stato

| Area | Stato |
|---|---|
| Funzionalità IIS Express | complete (vedi `FEATURE_MATRIX.md`) |
| Sicurezza applicativa | implementata, testata, revisionata (2026-12-09) |
| Interfaccia | redesign applicato e verificato a 125% DPI |
| Isolamento imposto da Windows | Job Object attivo; Restricted Token come opzione di policy (testato) |
| Distribuzione | **bloccata** su: firma, approvazione IT, verifiche in VM |

## 9. Per andare avanti (decisioni e passi)

1. **Repository** — pubblicare il branch `feature/hardening-1.1` su un repository (privato all'inizio); definire i maintainer in `.github/CODEOWNERS` e il canale di segnalazione in `SECURITY.md`; attivare la CI con le Actions fissate per SHA.
2. **Firma** — certificato di code signing per `uHost.exe`, helper e MSI (`build/Sign-Release.ps1`).
3. **IT** — policy aziendale in `%ProgramData%\UrbiStat\uHost\policy.json` (GPO/Intune), regole firewall, decisione sui moduli FastCGI/CGI/ISAPI.
4. **Validazione in VM** — installazione/disinstallazione MSI, script di hardening, test di isolamento con identità dedicata, verifica del traffico di rete (nessuna connessione in uscita).
5. **Pilota** con un gruppo di sviluppatori, poi rilascio.

## 10. Dove trovare tutto

| Argomento | Documento |
|---|---|
| Panoramica e avvio rapido | `README.md` |
| Guida utente e IIS Express | `docs/user-guide/` |
| Installazione e configurazione/policy | `docs/installation/`, `docs/configuration/` |
| Sicurezza (guida, audit, threat model, rischi, revisioni) | `docs/security/` |
| Architettura e decisioni | `docs/architecture/ARCHITECTURE.md`, `docs/decisions/` |
| Requisiti, stato, funzionalità, roadmap | `docs/PROJECT_REQUIREMENTS.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/FEATURE_MATRIX.md`, `docs/ROADMAP.md` |
| Redesign | `docs/design/REDESIGN_STATUS.md`, `docs/design/uhost-redesign-green/` |
| Modifiche | `CHANGELOG.md` |
