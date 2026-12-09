# IIS Express con uHost

## Dove sono le configurazioni

| Origine | Percorso tipico |
|---|---|
| Globale (per utente) | `Documents\IISExpress\config\applicationhost.config` (+ `aspnet.config`, `redirection.config`) |
| Visual Studio 2015+ | `<solution>\.vs\<NomeSolution>\config\applicationhost.config` (la struttura di `.vs` varia per versione: uHost la rileva, non la assume) |
| JetBrains Rider | `<solution>\.idea\config\applicationhost.config` |
| Personalizzata | qualsiasi file autorizzato (es. `C:\Development\IISExpress\<progetto>\applicationhost.config`) |

Variabili usate da IIS Express nei percorsi: `%IIS_USER_HOME%` (Documents\IISExpress), `%IIS_SITES_HOME%` (Documents\My Web Sites), `%IIS_BIN%` (cartella di IIS Express).

## Come uHost avvia IIS Express

Equivalente a (eseguito da uHost con argomenti strutturati, **non** tramite shell):

```powershell
& "C:\Program Files\IIS Express\iisexpress.exe" /config:"C:\Development\IISExpress\applicationhost.config" /siteid:2 /systray:false /trace:error
```

- uHost usa `/siteid` (ID numerico del sito) invece di `/site:"nome"`: non dipende da caratteri speciali nel nome.
- Non usa `/path` + `/port` (sito temporaneo senza configurazione): una configurazione dedicata è verificabile, salvata e sottoposta a backup.
- Per x86: `C:\Program Files (x86)\IIS Express\iisexpress.exe` (pool con *Enable 32-Bit Applications*).

## Cosa IIS Express supporta (e cosa no)

| Area | IIS Express | Nota uHost |
|---|---|---|
| HTTP / HTTPS su localhost | Sì, senza admin | default |
| Binding su IP/host di rete | Solo con URL reservation (admin) | rifiutato di default |
| Application Pool | Solo runtime + pipeline | identità/recycling ignorati |
| Più siti | Sì (un processo per sito avviato) | — |
| WAS, servizi, w3wp | No | — |
| URL Rewrite, FastCGI | Inclusi | — |
| Windows Authentication | Sì (abilitabile in config) | — |
| Failed Request Tracing | Sì (log in `Documents\IISExpress\TraceLogFiles`) | — |

Matrice completa: [FEATURE_MATRIX](../FEATURE_MATRIX.md).

## Progetti .NET Framework (Web Forms)

- `managedRuntimeVersion="v4.0"` per 4.6.2 / 4.7.2 / 4.8.
- Il `targetFramework` è in `web.config` (`<compilation targetFramework="4.7.2" />`, `<httpRuntime targetFramework="4.7.2" />`).
- Il codice code-behind deve essere compilato (Visual Studio/MSBuild) in `bin\`; le pagine con codice inline sono compilate da ASP.NET al primo accesso.
- DLL native/COM a 32 bit → usare IIS Express x86.

## Progetti ASP.NET Core

uHost imposta le variabili per ANCM (`ANCM_LAUNCHER_PATH`/`LAUNCHER_PATH`) **solo se il progetto è già compilato** in `bin\Debug\<tfm>`. uHost non esegue `dotnet restore/build`.
