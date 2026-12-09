# Security guide

Guida operativa per sviluppatori e IT. Riferimenti: [SECURITY_BASELINE](SECURITY_BASELINE.md), [THREAT_MODEL](THREAT_MODEL.md), [RISK_REGISTER](RISK_REGISTER.md).

## 1. Modello di sicurezza in breve

- **Default Deny**: uHost legge/scrive configurazioni solo in percorsi autorizzati da regole esplicite (built-in, aziendali, utente, sessione).
- **Policy aziendale** (`%ProgramData%\UrbiStat\uHost\policy.json`) prevale; l'utente può solo restringere. Il nome di cartella `UrbiStat` è mantenuto per compatibilità con policy e dati esistenti.
- **Nessuna rete, nessuna elevazione, nessuna build automatica** di default.
- **Audit** di ogni operazione sensibile, **backup cifrato** prima di ogni modifica.
- Ciò che uHost **non** fa: non isola IIS Express né l'applicazione ospitata (girano con l'identità dello sviluppatore).

## 2. Regole built-in

| Percorso | Permesso | Motivo |
|---|---|---|
| `%LOCALAPPDATA%\UrbiStat\uHost` (ricorsivo) | Full | dati privati di uHost |
| `Documents\IISExpress\config` (solo file diretti) | ReadWrite | configurazione IIS Express utente |
| `Documents\IISExpress\Logs`, `TraceLogFiles` | ReadOnly | log IIS Express |
| `Program Files[ (x86)]\IIS Express` | ReadOnly | schemi e template |
| `%windir%\Microsoft.NET\Framework*\v4.0.30319\Config` (e v2.0) | ReadOnly | `machine.config`, root `web.config` |
| cartella d'installazione uHost | ReadOnly | schemi inclusi |

Deny built-in (prevalgono su tutto): Desktop, Downloads, `.ssh`, `.aws`, `.azure`, `.kube`, `.docker`, `.gnupg`, `.config`, `.git-credentials`, `.gitconfig`, `.npmrc`, `.nuget`, Credentials/Protect/SystemCertificates/Crypto, profili browser (Edge, Chrome, Brave, Firefox), GitHub CLI, NuGet, IdentityCache, TokenBroker, `Packages`, `System32\config`.

## 3. Policy aziendale

Esempio completo: [`docs/configuration/policy.example.json`](../configuration/policy.example.json). Dettagli dei campi: [CONFIGURATION_GUIDE](../configuration/CONFIGURATION_GUIDE.md).

Distribuzione (IT, con privilegi):
```powershell
New-Item -ItemType Directory -Force "$env:ProgramData\UrbiStat\uHost" | Out-Null
Copy-Item .\policy.json "$env:ProgramData\UrbiStat\uHost\policy.json"
# ACL: Administrators/SYSTEM FullControl, Users Read; nessuna ereditarietà
icacls "$env:ProgramData\UrbiStat\uHost" /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)RX"
```
Se la policy o la cartella sono scrivibili da utenti standard, uHost **ignora** la policy e applica i default sicuri (Security Center lo segnala).

## 4. Buone pratiche per sviluppatori

- Tenere i progetti in `C:\Development\<Progetto>`, non su Desktop/OneDrive.
- Concedere il permesso più stretto: *Allow this file* invece di *folder*; *Read* se non serve scrivere.
- Non inserire segreti nei `web.config` versionati; usare file esclusi da Git o Credential Manager.
- Aprire repository non fidati solo in VM/Windows Sandbox: l'app ospitata esegue codice.
- Usare binding `*:<porta>:localhost`.

## 5. Gestione incidenti

1. Esportare il log (Security Center → Security log → Export, già mascherato).
2. Raccogliere `%LOCALAPPDATA%\UrbiStat\uHost\crash\*.txt` (mascherati).
3. Ripristinare la configurazione dal backup (Security Center → Backups).
4. Segnalare secondo [SECURITY.md](../../SECURITY.md).

## Verifiche manuali richieste

Non eseguibili nell'ambiente di sviluppo di questa fase; da completare in VM isolata prima della validazione aziendale (M18):

| Verifica | Strumento | Atteso |
|---|---|---|
| Nessuna connessione di rete da `uHost.exe` (uso normale, 30 min) | TCPView / Resource Monitor, rete disconnessa | 0 connessioni (escluso loopback verso i siti) |
| Accessi a file/registro all'avvio e durante modifica/avvio sito | Process Monitor (filtro `uHost.exe`, `iisexpress.exe`) | nessun accesso a `.ssh`, browser, Credential Manager |
| DLL caricate | Process Explorer | solo cartella installazione, .NET, System32 |
| Installazione/disinstallazione MSI | VM pulita + `msiexec /i ... /l*v` e snapshot registro | solo file in `Program Files\uHost`, shortcut, cartella policy `%ProgramData%\UrbiStat\uHost` |
| Scansione antivirus | Microsoft Defender | nessuna rilevazione |
| Hash su VirusTotal | ricerca per **hash** (non upload) | — |
| Analisi statica | CodeQL (CI), analizzatori Roslyn | nessun alert alto non valutato |
