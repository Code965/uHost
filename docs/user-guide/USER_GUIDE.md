# Guida utente — uHost 1.0.0

uHost — Host Manager · *Secure Web Server Management*
Basato sul progetto open source Jexus Manager.

> Tutti gli esempi usano dati fittizi. I nomi `uGeo`, `uGeOOH`, `Monitora` sono esempi: uHost non crea mai ambienti aziendali automaticamente.

## 1. Concetti

| Termine | Che cos'è |
|---|---|
| **IIS** | Il web server completo di Windows (servizio, WAS, Application Pool con worker process `w3wp.exe`, identità dedicate). Richiede amministratore. **Non gestito** da uHost 1.0.0 |
| **IIS Express** | Versione per sviluppatori di IIS: processo `iisexpress.exe` avviato dall'utente, senza servizio né WAS, configurazione per-utente. È ciò che uHost gestisce |
| **Jexus Manager** | Il progetto open source da cui deriva uHost (gestore per IIS/IIS Express/Jexus) |
| **uHost** | Versione derivata e messa in sicurezza: solo IIS Express locale, sicurezza Default Deny, audit, backup, nessuna rete/elevazione |
| **Visual Studio** | IDE; crea configurazioni IIS Express in `.vs\<solution>\config\applicationhost.config`. uHost non lo sostituisce |
| **MSBuild** | Motore di compilazione. uHost **non compila**: compilare con Visual Studio/MSBuild prima di avviare il sito (Web Forms con code-behind) |
| **applicationHost.config** | Configurazione del server IIS Express: siti, binding, application pool, moduli |
| **web.config** | Configurazione della singola applicazione (nella cartella del sito) |
| **HTTP.sys** | Driver kernel HTTP di Windows; IIS Express lo usa per binding non-localhost (richiede URL ACL/admin) |
| **Application Pool** | In IIS Express è **solo configurazione logica** (runtime CLR e pipeline): non esistono worker process separati, identità, recycling né WAS. Tutti i siti girano in `iisexpress.exe` con l'identità dello sviluppatore |
| **Worker process** | In IIS è `w3wp.exe`; in IIS Express il "worker" è `iisexpress.exe` stesso |
| **CLR** | Runtime .NET Framework. .NET Framework 4.6.2, 4.7.2 e 4.8 usano tutti **CLR v4.0** (`managedRuntimeVersion="v4.0"`) |
| **Pipeline Integrated / Classic** | Integrated: ASP.NET integrato nella pipeline IIS (consigliata). Classic: compatibilità con applicazioni ASP.NET legacy (ISAPI) |

## 2. Prerequisiti e installazione di IIS Express

1. Scaricare **IIS Express 10** dal sito Microsoft (cercare "IIS 10.0 Express" su microsoft.com/download) e installare la versione x64 (che include anche x86).
2. Verificare l'installazione (PowerShell, nessun privilegio):
   ```powershell
   Test-Path "C:\Program Files\IIS Express\iisexpress.exe"
   Get-AuthenticodeSignature "C:\Program Files\IIS Express\iisexpress.exe" | Format-List Status, SignerCertificate
   ```
   Oppure eseguire `Test-uHostPrerequisites.ps1` (incluso nel pacchetto).
3. .NET Desktop Runtime 10 x64 deve essere installato (lo distribuisce IT).

## 3. Scaricare, verificare e installare uHost

1. Ottenere il pacchetto **solo** dalla release aziendale (canale indicato da IT).
2. Verificare l'hash SHA-256 con `SHA256SUMS.txt`:
   ```powershell
   Get-FileHash .\uHost-1.0.0-x64.msi -Algorithm SHA256
   ```
3. Verificare la firma (release firmate):
   ```powershell
   Get-AuthenticodeSignature .\uHost-1.0.0-x64.msi | Format-List Status, SignerCertificate
   ```
   Le build di sviluppo sono marcate **unsigned**.
4. L'installazione (`uHost-1.0.0-x64.msi`) è eseguita da IT (per-machine in `C:\Program Files\uHost`). Dettagli: [INSTALLATION_GUIDE](../installation/INSTALLATION_GUIDE.md).

## 4. Avviare uHost senza privilegi

Menu Start → *uHost* → **uHost**. Non usare "Esegui come amministratore": uHost funziona da utente standard; se avviato elevato il titolo mostra *(Administrator - not recommended)*.

L'interfaccia: **Connections** (sinistra), **Features View** (centro), **Actions** (destra). Menu **Help** → *Security Center*, *Configuration Backups*, *Security Log*, *About uHost*.

## 5. Collegare le configurazioni

### 5.1 Configurazione globale
All'avvio uHost carica automaticamente `Documents\IISExpress\config\applicationhost.config` se esiste (la cartella Documents è risolta tramite le API Windows, anche se reindirizzata). Compare sotto **IIS Express** come connessione globale.

### 5.2 File applicationHost.config personalizzato
1. **File → Connect to a Server...** (o *Create New Connection*).
2. *Server type*: **IIS Express Configuration File**.
3. Scegliere il file e un nome di connessione (es. `Sandbox - Test`).
4. Se il file è fuori dalle cartelle autorizzate compare la **richiesta di accesso** (§11): scegliere *Allow this file*.
5. **Save Connections** memorizza l'elenco (solo nome e percorso, mai credenziali).

### 5.3 Solution Visual Studio (`.sln`)
1. **Connect to a Server...** → **Visual Studio IIS Express Configuration File**.
2. Selezionare il `.sln`; scegliere *From Visual Studio .vs folder* (o *From Rider .idea folder*).
3. uHost individua `applicationhost.config` generato dall'IDE. Se manca, aprire una volta la solution in Visual Studio e avviare il progetto web (F5) per generarlo.

Rimuovere una connessione (*Disconnect*) **non** cancella i file.

## 6. Creare un sito — esempio `uGeo-Dev`

| Campo | Valore |
|---|---|
| Nome sito | `uGeo-Dev` |
| Percorso fisico | `C:\Development\uGeo` (cartella che contiene il **web.config principale** dell'applicazione, non la cartella della solution né `bin`) |
| Protocollo | http |
| Host name | `localhost` |
| Porta | 8080 |
| Application pool | `Clr4IntegratedAppPool` (runtime v4.0, pipeline Integrated) |
| Architettura | x64 (deselezionare *Enable 32-Bit Applications*) — usare x86 solo se l'app dipende da DLL/COM a 32 bit |
| Accesso esterno | disabilitato (binding solo localhost) |

Passi: selezionare la connessione → *Sites* → **Add Website...** → compilare → OK. Se il percorso del sito non è autorizzato, la richiesta di accesso propone *Allow this folder* (non ricorsivo) per creare/leggere `web.config`.

Frammento risultante in `applicationhost.config` (estratto della sezione `<sites>`, **non** un file completo):

```xml
<site name="uGeo-Dev" id="2">
  <application path="/" applicationPool="Clr4IntegratedAppPool">
    <virtualDirectory path="/" physicalPath="C:\Development\uGeo" />
  </application>
  <bindings>
    <binding protocol="http" bindingInformation="*:8080:localhost" />
  </bindings>
</site>
```

Esempio di `web.config` **completo** minimo per un progetto VB.NET Web Forms su .NET Framework 4.7.2:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="true" strict="false" explicit="true" targetFramework="4.7.2" />
    <httpRuntime targetFramework="4.7.2" />
    <pages>
      <namespaces>
        <clear />
        <add namespace="System" />
        <add namespace="System.Web" />
        <add namespace="System.Web.UI" />
        <add namespace="System.Web.UI.WebControls" />
      </namespaces>
    </pages>
  </system.web>
  <system.webServer>
    <defaultDocument>
      <files>
        <clear />
        <add value="Default.aspx" />
      </files>
    </defaultDocument>
  </system.webServer>
</configuration>
```

Pagina di prova VB.NET (verificata nei test end-to-end di uHost):
```aspx
<%@ Page Language="VB" %>
<html><body>VB=<%= (6 * 7).ToString() %>;CLR=<%= System.Environment.Version.Major %></body></html>
```

## 7. Binding, porte e localhost

- **Edit Bindings...** sul sito. Usare `*:<porta>:localhost` (consigliato) o `127.0.0.1:<porta>:`.
- Binding come `*:8080:` (tutti gli host), IP di LAN o nomi host pubblici **espongono il sito alla rete**: uHost li rifiuta, salvo policy aziendale contraria (e in quel caso richiedono comunque URL reservation, quindi IT).
- Porte occupate: usare **Binding Diagnostics** (§12) o scegliere un'altra porta (es. 8081 per uGeOOH, 8082 per Monitora, 8083 per Sandbox).
- HTTPS locale: binding https su `localhost` con il certificato di sviluppo IIS Express (porte 44300–44399). uHost non installa certificati né modifica il trust store.

## 8. Runtime e architettura

- **Application Pools**: scegliere `Clr4IntegratedAppPool` (v4.0 Integrated) o `Clr4ClassicAppPool` (v4.0 Classic) per Web Forms legacy.
- **Basic/Advanced Settings** del pool: *.NET CLR version* `v4.0`; *Managed pipeline mode*; *Enable 32-Bit Applications* = usa `C:\Program Files (x86)\IIS Express\iisexpress.exe` (x86).
- L'architettura di uHost (x64) è indipendente da quella del processo IIS Express avviato (x64 o x86).
- Le impostazioni di identità, recycling e process model mostrate dal pool **non hanno effetto** in IIS Express.

## 9. Applicazioni e directory virtuali

- **Add Application...**: sotto-applicazione con proprio `web.config` (es. `/api`).
- **Add Virtual Directory...**: mappa un percorso URL su una cartella (es. `/assets` → `C:\Development\Shared\assets`). La cartella deve essere autorizzata per la lettura da IIS Express (l'autorizzazione uHost riguarda solo ciò che uHost legge/scrive).

## 10. Avviare e arrestare IIS Express

- Selezionare il sito → **Start** / **Stop** / **Restart** (Actions).
- uHost avvia `iisexpress.exe /config:"…" /siteid:N` verificato (firma Microsoft), senza privilegi, solo localhost.
- **Browse** apre `http://localhost:<porta>/` nel browser predefinito.
- Se il sito è stato avviato da Visual Studio, *Stop* chiede conferma prima di terminare un processo non avviato da uHost.
- Errori di avvio (porta occupata, config non valida) sono mostrati con l'output di IIS Express (mascherato).

### 10.1 Siti sempre attivi (avvio all'accesso a Windows)

- **File → Start sites at sign-in** (si conferma una volta): uHost si registra per il **solo utente corrente** (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, valore `uHost` = `"<uHost.exe>" --background`). Nessun servizio, nessun task pianificato, nessun privilegio amministrativo.
- A ogni accesso uHost parte nell'**area di notifica** e avvia tutti i siti con **Start automatically** attivo (tutti per impostazione predefinita; si cambia per sito da *Manage Website → Start automatically*, attributo IIS `serverAutoStart`). Ogni avvio passa dagli stessi controlli del pulsante Start (percorsi, binding, firma di IIS Express, audit, Job Object). Un fumetto riepiloga i siti attivi e quelli non avviati con il motivo.
- Con l'opzione attiva, **chiudere la finestra la nasconde**: uHost resta nell'area di notifica e i siti restano attivi. Per uscire (e fermare i siti avviati da uHost): **File → Exit** oppure icona → *Exit (stop sites)*. Avviare di nuovo uHost riporta in primo piano l'istanza già attiva.
- I siti partono all'**accesso** dell'utente, non all'accensione prima del login: IIS Express gira con l'identità dello sviluppatore e un avvio senza login richiederebbe un servizio o credenziali salvate, esclusi per sicurezza. L'application pool di un sito IIS Express vive nel processo del sito, quindi è attivo finché il sito è attivo.
- Se nella cartella *Esecuzione automatica* esistono collegamenti `IIS Express - <sito>.lnk` (che avviano IIS Express fuori da uHost), all'attivazione uHost propone di spostarli nella sua cartella privata (`%LOCALAPPDATA%\UrbiStat\uHost\startup-shortcuts-backup`), per non avere due avvii sulla stessa porta; si possono rimettere a mano.
- Disattivazione: di nuovo **File → Start sites at sign-in** (rimuove il valore dal registro).

## 11. Autorizzazioni (Default Deny)

uHost legge/scrive solo percorsi autorizzati. Quando serve un nuovo percorso compare **Access request** con: percorso, destinazione reale (se diversa), tipo di accesso, operazione, motivo, progetto. Scelte:
- **Allow for 10 minutes** (solo sessione), **Allow this file**, **Allow this folder (not subfolders)**, **Deny** (predefinito).

Gestione: **Help → Security Center → Authorized paths**: vedere le regole (built-in, aziendali, utente, sessione), aggiungere una cartella progetto in sola lettura o lettura/scrittura (ricorsione solo su conferma), **revocare** regole utente, **validare** le regole. Le regole aziendali e le cartelle sensibili (Desktop, Downloads, `.ssh`, profili browser, ...) non sono modificabili.

## 12. Diagnostica

Dal sito o dall'applicazione (Actions → *Troubleshooting*):
- **Binding Diagnostics**: porte, binding duplicati, host, URL reservation, intervalli di porte esclusi.
- **SSL Diagnostics** (a livello server): certificati, scadenza, catena, hostname, presenza della chiave privata (mai esportata).
- **Visual Studio Diagnostics**: coerenza tra `.csproj`, `launchSettings.json` e `applicationhost.config`.
- **ASP.NET Core Diagnostics**: ANCM, runtime (snapshot offline), bitness.
I report possono essere salvati: il contenuto viene **mascherato** prima del salvataggio. Per gli errori HTTP comuni vedi [TROUBLESHOOTING](../troubleshooting/TROUBLESHOOTING.md).

## 13. Backup e ripristino

Ogni modifica a `applicationhost.config`/`web.config` fatta da uHost crea prima un **backup cifrato**. **Help → Configuration Backups**: confrontare una versione con il file attuale, **ripristinare** (con backup dello stato corrente), creare **snapshot manuali**, eliminare backup (con conferma). Dettagli: [BACKUP_AND_RESTORE](BACKUP_AND_RESTORE.md).

## 14. Log

**Help → Security Log**: eventi strutturati (avvio/chiusura, start/stop IIS Express, scritture, accessi negati, backup, richieste di elevazione...). Filtri: ricerca testuale e *Only denied*. **Export (masked)** produce un file JSON lines. I file sono in `%LOCALAPPDATA%\UrbiStat\uHost\logs`.

## 15. Organizzare più ambienti

Esempio di organizzazione (connessioni distinte, un file di configurazione per ambiente):

```
uHost
└── IIS Express
    ├── uGeo - Development      → localhost:8080
    ├── uGeOOH - Development    → localhost:8081
    ├── Monitora - Development  → localhost:8082
    └── Sandbox - Test          → localhost:8083
```

Ogni connessione punta a un proprio `applicationhost.config` (es. `C:\Development\IISExpress\uGeo\applicationhost.config`), così modifiche e backup restano separati.

## 16. Problemi comuni

Vedi [TROUBLESHOOTING](../troubleshooting/TROUBLESHOOTING.md) e [IIS_EXPRESS_GUIDE](IIS_EXPRESS_GUIDE.md).
