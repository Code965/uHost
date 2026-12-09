# Guida alla configurazione

## File

| File | Chi lo modifica | Precedenza |
|---|---|---|
| `%ProgramData%\UrbiStat\uHost\policy.json` | IT (admin) | prevale; se presente ma non utilizzabile (es. scrivibile da utenti standard, JSON non valido) → lockdown |
| `%LOCALAPPDATA%\UrbiStat\uHost\settings.json` | utente (anche via Security Center) | può solo restringere |

I percorsi **non** sono hardcoded: le uniche regole incorporate sono le cartelle tecniche descritte in [SECURITY_GUIDE](../security/SECURITY_GUIDE.md#2-regole-built-in). Nei percorsi delle regole sono ammessi solo i token `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`/`%ALLUSERSPROFILE%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%SYSTEMROOT%`/`%WINDIR%`, `%SYSTEMDRIVE%`. Sono risolti con le Known Folders di Windows, non con l'ambiente del processo, che l'utente può modificare. Altri token (incluso `%TEMP%`) rendono la regola non valida; una regola **deny** aziendale non valida porta al lockdown. JSON con commenti `//` e virgole finali accettati; dimensione massima 1 MB.

**Lockdown.** Se la policy aziendale esiste ma non è utilizzabile (file bloccato o illeggibile, ACL/owner non attendibili, JSON non valido, deny non applicabile), uHost non usa i default ma un profilo bloccato: nessuna regola utente, permesso massimo ReadOnly, tutte le opzioni `Allow*` disattivate, audit e backup attivi. Lo stato è indicato nel Security Center e nell'audit `App.Start`. L'MSI crea `%ProgramData%\UrbiStat\uHost` con owner Administrators, così un utente non può occuparla prima di IT. Il nome di cartella `UrbiStat` è mantenuto per compatibilità con policy e dati esistenti.

**Limiti numerici** (`AuditRetentionDays`, `AuditMaxFileSizeBytes`, `BackupRetentionCount`, `BackupRetentionDays`, `MaxConfigurationFileBytes`): se la policy aziendale non li fissa, l'utente può modificarli solo in senso protettivo (più retention, limite di dimensione più basso).

## Sezione `Security`

| Campo | Tipo | Default | Regola di merge |
|---|---|---|---|
| `DefaultAccess` | `"Deny"` | Deny | sempre Deny (altri valori → warning) |
| `AllowNetworkPaths` | bool | false | enterprise AND utente |
| `AllowExternalConnections` | bool | false | idem |
| `AllowExternalLinks` | bool | false | idem (link di documentazione nel browser) |
| `AllowElevation` | bool | false | idem (l'utente non può abilitarla) |
| `AllowUserPathRules` | bool | true | idem (false = solo regole aziendali, nessuna richiesta di accesso) |
| `AllowNonLocalBindings` | bool | false | idem |
| `AllowReparsePoints` | bool | false | idem (la destinazione reale deve comunque essere autorizzata) |
| `EnableAuditLog` / `EnableAutomaticBackup` / `EncryptBackups` | bool | true | enterprise forza; altrimenti l'utente può solo attivarli |
| `RestrictIisExpressToken` | bool | false | (1.1) avvia IIS Express con un **Restricted Token**: IIS Express e l'applicazione ospitata non possono aprire i file concessi solo all'utente (profilo, Documents, `.ssh`, browser). uHost concede a `RESTRICTED` lettura sulle cartelle di config e dei siti **già autorizzate** nello SFAL (altrimenti l'avvio è rifiutato), modifica su `IIS_USER_HOME\Logs`/`TraceLogFiles` e su un TEMP privato. L'enterprise può forzarlo o vietarlo; altrimenti l'utente può attivarlo. Le cartelle leggibili da Users/Authenticated Users restano leggibili: restringerle con `Set-UHostDevelopmentAcl.ps1`. Rimozione delle ACE: `icacls <cartella> /remove *S-1-5-12 /t` |
| `BackupRetentionCount` (1–10000), `BackupRetentionDays` (1–3650) | int | 50 / 90 | enterprise, poi utente |
| `AuditRetentionDays` | int | 90 | idem |
| `AuditMaxFileSizeBytes` | long | 5 MB | idem (min 64 KB) |
| `MaxConfigurationFileBytes` | long | 16 MB | idem |
| `MaxUserPermission` | permessi | `ReadWrite` | solo enterprise; limite massimo delle regole utente |
| `AdditionalIisExpressInstallPaths` | string[] | [] | solo enterprise (installazioni non standard; firma Microsoft comunque richiesta) |
| `PassThroughEnvironmentVariables` | string[] | [] | solo enterprise (variabili "segrete" necessarie all'app ospitata) |
| `AllowedPaths` | regole | [] | enterprise + utente (se consentito, limitate) |
| `DeniedPaths` | regole | [] | built-in ∪ enterprise ∪ utente (prevalgono) |

### Regola di percorso

```json
{ "Path": "C:\\Development\\uGeo", "Permission": "Read", "Kind": "Directory", "Recursive": true,
  "Project": "uGeo", "Reason": "web.config in sola lettura", "ExpiresUtc": "2027-01-31T00:00:00Z" }
```

- `Permission`: combinazione di `Read`, `Enumerate`, `Create`, `Write`, `Rename`, `Delete`, oppure `ReadOnly` (Read+Enumerate), `ReadWrite` (tutto tranne Delete), `Full`.
- `Kind`: `File` (solo quel file) o `Directory` (la cartella e i figli diretti; i discendenti solo con `Recursive: true`).
- Le regole utente su cartelle troppo ampie (radice disco, profilo, Documents, AppData, Program Files, Windows, Temp) vengono ignorate.

Esempio aziendale completo: [`policy.example.json`](policy.example.json).

## Esempio `settings.json` utente

```json
{
  "Security": {
    "AllowExternalLinks": false,
    "AllowedPaths": [
      { "Path": "C:\\Development\\IISExpress\\uGeo\\applicationhost.config", "Permission": "ReadWrite", "Kind": "File", "Project": "uGeo" },
      { "Path": "C:\\Development\\uGeo", "Permission": "ReadOnly", "Kind": "Directory", "Recursive": true, "Project": "uGeo" },
      { "Path": "C:\\Development\\uGeo\\web.config", "Permission": "Read,Write", "Kind": "File", "Project": "uGeo" }
    ]
  }
}
```

## Cosa le regole NON controllano

I permessi di **IIS Express** e dell'**applicazione ospitata** (che leggono/scrivono con l'identità dell'utente). Per limitarli servono ACL NTFS o isolamento OS ([WINDOWS_ISOLATION](../security/WINDOWS_ISOLATION.md)).
