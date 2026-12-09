# Inventario delle comunicazioni di rete

Distinzione obbligatoria dei flussi: **uHost** (processo `uHost.exe`), **IIS Express** (`iisexpress.exe`), **applicazione ospitata**, **browser**, **processi figli** (helper, CLI). La `NetworkPolicy` è un controllo **applicativo** del solo processo uHost: non è un firewall.

## 1. Upstream (prima delle modifiche) e decisione

| # | Componente | Destinazione | Prot./porta | Dati | Frequenza / attivazione | Disattivabile | Rischio | Decisione uHost |
|---|---|---|---|---|---|---|---|---|
| N1 | `UpdateHelper` (Octokit) | `api.github.com` (repo jexuswebserver/JexusManager) | HTTPS/443 | IP, User-Agent `JexusManager`, versione implicita | 1 volta/giorno all'avvio + Start Page | No | M (privacy, dipendenza esterna, contenuti esterni) | **Rimosso** |
| N2 | `KestrelDiagDialog` (WebClient) | `builds.dotnet.microsoft.com` (index + N file) | HTTPS/443 | IP | a ogni apertura della diagnostica | No | M | **Rimosso** (snapshot locale) |
| N3 | `JexusHelper` (HttpClient) | server Jexus remoto configurato dall'utente | HTTP(S) | credenziali in header `X-HTTP-Authorization` | uso del nodo Jexus | `--jexus` | H | **Rimosso** (UI/opzione) + guard `NetworkPolicy` |
| N4 | `DialogHelper.ProcessStart` | ~70 link `go.microsoft.com`, docs lextudio, github, sponsor, php.net | browser | URL | click dell'utente | No | L (traffico del browser, non di uHost) | **Policy**: loopback sempre; esterni solo con `AllowExternalLinks` (default: copia negli appunti) |
| N5 | `BindingDiagDialog` | DNS (resolver locale) | DNS/53 | host dei binding, nome macchina | su richiesta | — | I | Mantenuto |
| N6 | `SitesFeature` / Browse | `http(s)://localhost:<porta>` | loopback | — | click | — | I | Mantenuto (loopback) |
| N7 | Build: `download.dotnet.releases.ps1`, `release.ps1` (`Install-Module VSSetup`) | builds.dotnet.microsoft.com, PowerShell Gallery | HTTPS | — | ogni build | — | M (supply chain) | **Rimossi** |
| N8 | `sign*.ps1` | `timestamp.digicert.com` | HTTP | hash da timestampare | firma | — | L | Sostituito da `Sign-Release.ps1` con URL **parametro** approvato da IT |

Nessun Socket raw, WebSocket, analytics, crash reporting o feedback automatico trovato.

## 2. uHost 1.0.0 — flussi attesi

| Flusso | Processo | Destinazione | Quando | Controllo |
|---|---|---|---|---|
| Nessuna connessione automatica in uscita | uHost | — | — | assenza di codice + `NetworkPolicy.CanConnect` (loopback-only di default) |
| Revoca certificati (WinVerifyTrust) | uHost | — | verifica di `iisexpress.exe` | `WTD_CACHE_ONLY_URL_RETRIEVAL`: solo cache, **nessun fetch di rete** |
| Link di documentazione | browser | Internet | click | `AllowExternalLinks` (default false) |
| Browse del sito | browser | `localhost:<porta>` | click | sempre consentito |
| DNS (Binding Diagnostics) | uHost | resolver locale | su richiesta | documentato |
| Ascolto HTTP/HTTPS | IIS Express | loopback (binding `*:<porta>:localhost`) | sito avviato | `NetworkPolicy.CheckBinding` rifiuta binding esposti (default) |
| Traffico dell'applicazione | app ospitata | DB, servizi aziendali (es. MySQL 5.7) | runtime | **Non bloccato** (requisito); eventuali regole firewall solo da IT |
| Telemetria di IIS Express (da verificare) | IIS Express (Microsoft) | servizi di telemetria Visual Studio | sconosciuta | l'installazione di IIS Express contiene `Microsoft.VisualStudio.Telemetry.dll` e `Microsoft.VisualStudio.RemoteControl.dll`; uHost non li carica. **Non verificato** se `iisexpress.exe` li usi: analisi TCPView/ProcMon in VM (R-22) |
| Helper privilegiato | CertificateInstaller | nessuna rete | solo con elevazione | `ElevationGate` |
| CLI `appcmd` | JexusManager.AppCmd | nessuna rete | — | stessa policy; 1.1: avvio di IIS Express tramite `SecureProcessLauncher` |

## 3. Verifica offline

- Test E2E eseguiti su loopback; nessuna dipendenza da Internet in uHost.
- **Da verificare manualmente** (non eseguito qui): avvio con adattatori di rete disabilitati + TCPView/Resource Monitor per confermare zero connessioni di `uHost.exe`. Procedura in [SECURITY_GUIDE](SECURITY_GUIDE.md#verifiche-manuali-richieste).

## 4. Firewall (proposta, approvazione IT)

Regola **opzionale** in uscita per `uHost.exe` (non per `iisexpress.exe` né per l'app ospitata):

Script reversibile (1.1): `tools/windows-hardening/Set-UHostFirewallRules.ps1` (`-WhatIf`, gruppo "uHost", `-Remove`), da eseguire **solo da IT** previa approvazione (uHost non modifica mai il firewall). Restrizione di rete imposta dal sistema verificata nel laboratorio: un processo in AppContainer non raggiunge nemmeno il loopback (`AppContainerBlocksLoopbackConnectionsRestrictedTokenDoesNot`).
