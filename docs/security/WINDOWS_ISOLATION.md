# Isolamento a livello Windows

Il Secure File Access Layer (SFAL) è un controllo **applicativo**: codice nativo, una dipendenza compromessa, IIS Express o l'applicazione web ospitata possono ignorarlo. Questo documento descrive le protezioni **imposte dal sistema operativo**: quelle già applicate da uHost, quelle misurate nel laboratorio di isolamento (PoC 1.1) e la progettazione per la distribuzione. Decisioni: [ADR-0005](../decisions/ADR-0005-windows-isolation.md), [ADR-0009](../decisions/ADR-0009-os-enforced-containment.md).

Legenda: **OS** = imposto dal kernel/Windows (vale anche contro codice che non passa da uHost); **App** = controllo di uHost.

## 1. Protezioni già applicate

| Misura | Livello | Effetto reale | Evidenza |
|---|---|---|---|
| Esecuzione `asInvoker` da utente standard | OS | nessun diritto amministrativo nel processo uHost | manifest; Security Center "Current process" |
| Installazione per-machine in Program Files | OS | binari non sostituibili dagli utenti standard | MSI; `tools/windows-hardening/Test-UHostInstallation.ps1` |
| Cartelle dati con DACL owner-only (`SecureDirectory`) | OS | log, backup, audit e log dell'helper non leggibili da altri utenti non amministratori | `AuditLogger`, `BackupManager`, helper (1.1) |
| DPAPI CurrentUser sui backup | OS | backup copiati altrove o letti da altri account non decifrabili | `EncryptedBackupDoesNotContainPlainSecrets` |
| `CreateProcessW` con handle list | OS | IIS Express/app non ereditano handle di uHost | `NativeProcess` |
| **Job Object per ogni IIS Express (1.1)** | **OS** | kill-on-close (niente web server orfani alla chiusura o al crash di uHost), nessun breakaway dei figli (`csc.exe`, `vbc.exe`, host ANCM restano nel job), `DIE_ON_UNHANDLED_EXCEPTION`, restrizioni UI (appunti, atom globali, handle USER di altri processi, desktop, parametri di sistema, ExitWindows) | `JobObjectTests` (limiti riletti dal kernel, kill-on-close, contenimento figli, limite processi), `IisExpressRunsInAKillOnCloseJobObject`; Security Center "IIS Express containment" |
| Working directory = cartella IIS Express, environment scrubbing | App | niente DLL planting dalla cwd; segreti d'ambiente non propagati | `SecureProcessLauncher` |
| URL ACL concessa al SID dell'utente invece che a Everyone (1.1) | OS (se IT abilita l'elevazione) | la prenotazione HTTP.sys non è utilizzabile da altri account | `CertificateInstaller` |

Il Job Object **non** limita file e rete: IIS Express e l'applicazione ospitata girano ancora con tutti i diritti dell'utente. Per questo serve l'isolamento dell'identità (§2–§4).

## 2. Laboratorio di isolamento (PoC 1.1)

Progetti (solo laboratorio, mai distribuiti): `UrbiStat.uHost.IsolationLab` (launcher con Restricted Token, Low Integrity, AppContainer, identità dedicata; sempre dentro un Job Object), `UrbiStat.uHost.IsolationLab.Probe` (`uhost-probe.exe`: legge/scrive/elenca un percorso con `System.IO` **o** `CreateFileW`, oppure si connette a una porta loopback; il risultato è l'exit code) e la suite **`UrbiStat.uHost.OsEnforcementTests`**.

Il laboratorio crea in `%TEMP%\uhost-os\<guid>` una cartella con DACL protetta (solo utente e SYSTEM), un **file canary** fittizio non concesso a nessun'altra identità, una cartella "allowed" concessa esplicitamente alle identità isolate (e con etichetta Low) e una copia del probe. Nessuna ACL viene modificata fuori da `%TEMP%`; i profili AppContainer creati sono per-utente e vengono eliminati al termine.

### 2.1 Risultati sul file system e sulla rete (probe, accesso diretto senza SFAL)

Exit code: 0 = consentito, 5 = negato da Windows (`ERROR_ACCESS_DENIED`), 10 = connessione bloccata.

| Operazione sul canary | Nessun isolamento (controllo) | Restricted Token | Low Integrity | AppContainer | Identità dedicata |
|---|---|---|---|---|---|
| lettura `System.IO` | 0 | **5** | 0 | **5** | **5** (VM) |
| lettura `CreateFileW` | 0 | **5** | 0 | **5** | **5** (VM) |
| scrittura `System.IO` / `CreateFileW` | 0 | **5** | **5** | **5** | **5** (VM) |
| elenco cartella canary | 0 | **5** | — | — | — |
| cartella concessa (lettura/scrittura) | 0 | 0 | 0 | 0 | 0 (VM) |
| connessione TCP a loopback | 0 | 0 (la rete non è limitata) | — | **10** (anche con capability `internetClient`/`privateNetworkClientServer`) | — |

"(VM)": `DedicatedIdentityTests` richiedono un account di laboratorio creato con `tools/isolation-lab/New-UHostLabIdentity.ps1` in una VM autorizzata; senza account il test risulta **Skipped** (mai "passato") — risultato **atteso, non ancora misurato**. Il gruppo di controllo garantisce che il diniego dipende dal token e non dal file.

### 2.2 Risultati con IIS Express (`IisExpressIsolationPocTests`)

| Meccanismo | IIS Express serve un sito su localhost? | Causa misurata |
|---|---|---|
| Nessuno | sì | — |
| Restricted Token, SID restrittivi {RESTRICTED, Everyone, Users} | **no** | HTTP.sys: `UlInitialize` → `E_ACCESSDENIED` |
| **Restricted Token "profilo IIS Express"**: {RESTRICTED, Everyone, Users, Authenticated Users, Interactive} + SID di logon; `TEMP`/`IIS_USER_HOME` nel laboratorio; DACL di default e DACL del token che includono RESTRICTED | **sì**, anche pagine Web Forms compilate dinamicamente | — |
| Low Integrity | no | lettura di `applicationhost.config` negata dal config system |
| AppContainer (con o senza capability di rete) | no | lettura di `redirection.config` negata; inoltre il loopback verso/da AppContainer richiede `CheckNetIsolation` (amministratore) |

Test decisivo (`HostedApplicationCodeInRestrictedIisExpressCannotReadTheCanary`): una pagina ASPX che usa `System.IO.File.ReadAllText` direttamente, ospitata da IIS Express. Con il token normale legge il canary (`OK;OK;`); con il profilo Restricted Token **Windows nega il canary** e consente la cartella concessa (`DENIED;OK;`). È la prima evidenza in uHost di un confine che vale anche per il codice dell'applicazione ospitata.

### 2.3 Cosa i test **non** dimostrano

- Il Restricted Token protegge solo ciò che è concesso **esclusivamente** all'utente (profilo, Documents, `.ssh`, profili browser, Credential Manager su file). Tutto ciò che concede accesso a Users/Authenticated Users/Everyone resta accessibile: in particolare le cartelle create alla radice di un'unità (`C:\Development` eredita *Authenticated Users: Modify*) → vanno ristrette (§4.1).
- Non limita registro HKCU (leggibile da RESTRICTED per default), rete, oggetti di sessione concessi al SID di logon, né i dati a cui l'app accede via rete (database).
- Il debugger di Visual Studio, `Temporary ASP.NET Files` fuori da `TEMP` e moduli nativi di terze parti non sono stati provati.
- Low IL protegge solo dalla scrittura ("no-write-up"); AppContainer, pur essendo il più forte, non è compatibile con IIS Express senza modifiche non supportate.

## 3. Confronto delle tecnologie

| Tecnologia | Vantaggi | Svantaggi / requisiti | Compatibilità W11 / .NET Fx / IIS Express (misurata) | Impatti (UI, registro, HTTP.sys, certificati, figli, loopback, debug) | Complessità | Protezione reale | Raccomandazione |
|---|---|---|---|---|---|---|---|
| ACL NTFS | granulare, nativa, verificabile | gestione delle ACL dei progetti | piena | nessuno | bassa | alta sui file coperti; **prerequisito** degli altri meccanismi | **Sì** (§4.1, script reversibile) |
| Account standard | elimina i vettori amministrativi | alcuni strumenti chiedono admin | piena | URL ACL/cert richiedono IT | bassa | alta | **Sì, prerequisito** |
| Job Object | ciclo di vita, contenimento figli, UI | nessun limite su file/rete | **piena (applicato in 1.1)**; Web Forms compila nel job | nessuno; i figli restano nel job | bassa | bassa per riservatezza, alta per ciclo di vita | **Applicato** |
| Restricted Token per IIS Express | confine OS sui file dell'utente anche per l'app ospitata; nessun privilegio né modifica di sistema | profilo SID corretto, TEMP dedicato, ACE `RESTRICTED` sulle cartelle autorizzate; non protegge cartelle concesse a Users/AU | **funziona** (statico + Web Forms dinamico, PoC e percorso di produzione) | HTTP.sys ok con AU/Interactive; debug VS non provato | media | media-alta (dipende dalle ACL) | **Implementato** come opzione `RestrictIisExpressToken` (off di default) |
| Low Integrity | semplice | solo no-write-up; IIS Express non parte | **incompatibile** (config) | — | bassa | bassa | No |
| AppContainer | isolamento più forte (file, rete, registro, oggetti) | capability, ACL per package SID, loopback exemption (admin) | **incompatibile** con IIS Express (config, HTTP.sys, loopback) | loopback bloccato (misurato) | alta | molto alta | No per IIS Express; valutabile per processi ausiliari senza rete |
| Identità Windows dedicata | confine forte e comprensibile (altro SID) | creazione account (IT), password/gMSA, profilo separato, debug cross-utente, URL ACL per l'account | probe: test pronto, da eseguire in VM; IIS Express sotto altro utente da provare in VM | HTTP.sys richiede URL ACL per l'account; certificati; debug VS complicato | alta | alta | Per postazioni condivise o progetti non fidati, gestita da IT |
| Windows Sandbox / VM | isolamento completo | non persistente / risorse | piena | ambiente separato | media | molto alta | Per repo non fidati e test di sicurezza |
| WDAC | allow-list del codice a livello kernel | firma obbligatoria, gestione policy | piena | build locali da includere | alta | molto alta | IT, in audit mode dopo la firma |
| AppLocker | più semplice | aggirabile da admin; edizioni Enterprise | piena | regole per percorsi di sviluppo | media | media | IT: regole publisher per uHost firmato |
| Windows Firewall (per programma) | blocco reale per `uHost.exe` | gestione IT | piena | nessuno su IIS Express/app; il loopback non è filtrato | bassa | alta per esfiltrazione da uHost | **Sì (IT)**, script reversibile |

## 4. Progettazione della sicurezza effettiva

### 4.1 ACL NTFS
- Progetti in `C:\Development\<Progetto>` con DACL **protetta**: proprietario, SYSTEM, Administrators (+ eventuale gruppo "uHost Developers"). Script: `tools/windows-hardening/Set-UHostDevelopmentAcl.ps1` (`-WhatIf`, backup SDDL, `-Undo`; verificato su `%TEMP%`: applicazione e ripristino con SDDL identica).
- Con il futuro profilo Restricted Token, uHost dovrà aggiungere un'ACE `RESTRICTED` (lettura, o modifica per `App_Data`) **solo** sulle cartelle dei siti autorizzati nello SFAL: l'autorizzazione applicativa diventa così anche un permesso del sistema operativo.

### 4.2 Protezione della Corporate Policy
- `%ProgramData%\UrbiStat\uHost\policy.json`: DACL protetta (SYSTEM/Administrators Full, Users Read), proprietario Administrators. `SecurityPolicyLoader` rifiuta la policy se scrivibile da non amministratori (`PolicyLoaderTests`). Script: `Set-UHostPolicyProtection.ps1` (amministratore; backup e `-Undo`; non eseguito sul sistema di sviluppo). Distribuzione consigliata: GPO/Intune.

### 4.3 Protezione di eseguibili e DLL
- Installazione per-machine in Program Files; verifica read-only con `Test-UHostInstallation.ps1` (scrivibilità per non amministratori, Authenticode). Dopo la firma aziendale: regola publisher AppLocker/WDAC in audit mode.
- `iisexpress.exe` avviato solo da Program Files con firma Microsoft verificata (`AuthenticodeVerifier`).

### 4.4 Identità e token
- Oggi: utente standard + Job Object.
- **Implementato (approvato dall'utente, 2026-12-09)**: policy `RestrictIisExpressToken` (default `false`). `SecureProcessLauncher` crea IIS Express con `CreateProcessAsUserW` e il token di `RestrictedToken.CreateForIisExpress()` (profilo SID del PoC, DACL di default e del token con RESTRICTED), sospeso e dentro il Job Object; verifica con `IsTokenRestricted` e arresta il sito se Windows non conferma. `RestrictedIisExpressFolders` concede a RESTRICTED solo: lettura su cartella di config e cartelle di siti/applicazioni/directory virtuali **autorizzate nello SFAL** (altrimenti avvio rifiutato), modifica su `IIS_USER_HOME\Logs`/`TraceLogFiles` e su `%LOCALAPPDATA%\UrbiStat\uHost\iisexpress\temp` (TEMP del processo). Evidenza: `RestrictedIisExpressEndToEndTests` (percorso di produzione: pagina Web Forms ospitata → `OK;OK;` senza policy, `DENIED;OK;` con policy). Limiti invariati (§2.3).
- Identità dedicata: solo gestita da IT (account o gMSA, URL ACL per quell'account); procedura in VM con gli script di laboratorio.

### 4.5 Isolamento dei processi e di IIS Express

```mermaid
flowchart LR
  GUI["uHost.exe\nutente standard"] -->|CreateProcessW, handle list,\nenv scrubbing| JOB
  subgraph JOB["Job Object per sito (OS)"]
    IIS["iisexpress.exe\n(token utente, oppure Restricted Token\ncon RestrictIisExpressToken)"] --> APP["App ospitata (in-process)"]
    IIS --> CSC["csc.exe / vbc.exe"]
  end
  GUI -. "ElevationGate (off di default)\nUAC per singola operazione" .-> HELPER["CertificateInstaller.exe\nsolo SSL binding / URL ACL"]
```

### 4.6 Sicurezza IPC
- uHost non espone IPC (nessuna named pipe, socket, COM server). L'helper privilegiato riceve solo argomenti da riga di comando: switch whitelisted, valori validati e quotati (`PrivilegedHelper.BuildArguments`), nessuna password (1.1: rimossi import PFX e `appcmd`), log mascherato in cartella privata.
- Broker futuro (servizio installato da IT): named pipe con DACL limitata al SID dell'utente interattivo, `PIPE_REJECT_REMOTE_CLIENTS`, verifica del client con `GetNamedPipeClientProcessId` + firma dell'eseguibile, contratto a operazioni enumerate (aggiungi/rimuovi URL ACL e SSL binding per `localhost:<porta>` dell'utente chiamante), audit su Event Log.

### 4.7 Restrizioni di rete imposte dal sistema
- `uHost.exe` e helper: regola firewall outbound block (`Set-UHostFirewallRules.ps1`, gruppo dedicato, `-Remove`). IIS Express e l'app **non** vengono filtrati.
- Componenti ausiliari senza rete possono girare in AppContainer senza capability: il PoC dimostra che Windows blocca anche il loopback.
- IIS Express include `Microsoft.VisualStudio.Telemetry.dll`/`RemoteControl.dll`: traffico del processo IIS Express da verificare in VM (NETWORK_ACCESS_INVENTORY).

## 5. Procedure per VM autorizzata

| Passo | Script | Annullamento |
|---|---|---|
| 1. Verifica installazione (sola lettura) | `tools/windows-hardening/Test-UHostInstallation.ps1` | — |
| 2. Policy aziendale protetta | `Set-UHostPolicyProtection.ps1 -PolicyFile policy.json` | `-Undo` |
| 3. ACL cartella progetti | `Set-UHostDevelopmentAcl.ps1 -Path C:\Development` | `-Undo` |
| 4. Firewall per uHost | `Set-UHostFirewallRules.ps1` | `-Remove` |
| 5. Identità di laboratorio | `tools/isolation-lab/New-UHostLabIdentity.ps1`, poi `dotnet test UrbiStat.uHost.OsEnforcementTests --filter DedicatedIdentity` | `Remove-UHostLabIdentity.ps1` |
| 6. Analisi dinamica | Process Monitor/TCPView su uHost e IIS Express (incluso traffico di telemetria di IIS Express) | — |

Tutti gli script supportano `-WhatIf` e chiedono conferma. Sul sistema di sviluppo sono stati eseguiti solo `Test-UHostInstallation.ps1` (sola lettura) e `Set-UHostDevelopmentAcl.ps1` su una cartella fittizia in `%TEMP%` (applicato e annullato).
