# ADR-0003 — Riduzione della superficie d'attacco per la 1.0.0

- Stato: Accettata (2026-12-08)

## Decisione
Rimosse o disabilitate nella 1.0.0 (codice e punti di ingresso, non solo UI):

| Funzionalità | Motivo | Come |
|---|---|---|
| Update check GitHub (Octokit) + chiave HKCU | comunicazione esterna; offline richiesto | file e dipendenza rimossi |
| Jexus web server | gestione remota, credenziali in chiaro | opzione `--jexus` rimossa, nodo non creato, lista non persistita, guard di rete |
| Nodo IIS completo | fuori perimetro, richiede admin | non caricato; `RunElevated` dietro gate |
| PHP Manager | fuori perimetro (ASP.NET) | provider e riferimento rimossi (PHP Diagnostics in sola lettura resta) |
| Server Certificates | richiede elevazione; scriveva chiavi private su disco | provider non caricato |
| Run as administrator | least privilege | azione nascosta e neutralizzata |
| Download metadata .NET | rete | solo snapshot locale |
| `JEXUSMANAGER_BROWSER` | esecuzione arbitraria | ignorata |
| `appcmd` modalità IIS | fuori perimetro | errore esplicito; test upstream `IisModeRelaysRealAppCmdOutput` in Skip motivato |
| Build automatica `dotnet restore/build` | esecuzione di codice arbitrario | rimossa |
| Script dist/sign/CI upstream | download a build-time, script rotti | sostituiti da `build/` e `uhost-ci.yml` |

Il codice dei moduli disabilitati restava nel repository nella 1.0.0. **Aggiornamento 1.1 (2026-12-09, approvato dall'utente):** rimossi fisicamente Jexus, PHP Manager/Diagnostics, IIS completo (`IisServerManager`, `Tests.IIS`, binari `lib/`) e Server Certificates, con le dipendenze dedicate e le operazioni corrispondenti dell'helper privilegiato; i test upstream non più compilabili (`PHPManagerModuleTestFixture`) sono stati rimossi senza modificare le asserzioni degli altri. Vedi [ADR-0009](ADR-0009-os-enforced-containment.md).

## Reintroduzione futura
Solo come moduli separati, disabilitati di default, con security review dedicata e flag di policy enterprise.
