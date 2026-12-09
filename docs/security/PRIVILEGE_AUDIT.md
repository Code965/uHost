# Privilege audit

## 1. Manifest ed esecuzione

| Eseguibile | `requestedExecutionLevel` | Note |
|---|---|---|
| `uHost.exe` | `asInvoker` | Funziona da utente standard (verificato). Se avviato elevato lo segnala nel titolo e nell'audit (`App.Elevated`) |
| `CertificateInstaller.exe` | `asInvoker` (elevato solo tramite `runas` dal chiamante) | Helper per HTTP.sys: solo SSL binding e URL ACL (1.1) |
| `JexusManager.AppCmd.exe` | `asInvoker` | CLI |
| `iisexpress.exe` | — | avviato come utente standard, **mai elevato** da uHost |

## 2. Punti di elevazione upstream e stato

| # | Punto (upstream) | Operazione privilegiata | Problema | uHost |
|---|---|---|---|---|
| P1 | `MainForm.actRunAsAdmin` | rilancio dell'intera app con `runas` | elevazione dell'intera GUI | **Rimosso** (messaggio informativo) |
| P2 | `IisExpressServerManager.Start/Stop/GetSiteState` | `runas cmd /c CertificateInstaller ...` se il binding richiede elevazione | IIS Express (e l'app ospitata) elevati; comando via cmd | **Rimosso**: avvio sempre non elevato; binding che richiedono admin → errore esplicativo |
| P3 | `BindingUtility` (mapping SSL, URL ACL) | `runas cmd /c` con valori concatenati | command injection elevata (F-02) | `PrivilegedHelper` + `ElevationGate` |
| P4 | `HttpApiService` (delete URL ACL / SSL mapping) | idem | idem | idem |
| P5 | `CertificatesService` (import/remove certificato LocalMachine) | idem, password PFX su command line | esposizione password | **Rimosso** (1.1): modulo e operazioni dell'helper eliminati |
| P6 | `IisServerManager.RunElevated` (appcmd IIS) | `runas` appcmd; l'helper eseguiva un `launcher` arbitrario | esecuzione arbitraria elevata se l'helper veniva avviato con `/verb:appcmd` | **Rimosso** (1.1): IIS completo e verbo `appcmd` eliminati |
| P7 | `CertificateInstallerLocator` | ricerca helper nella cwd | elevation hijacking (F-01) | solo cartella app |
| P8 | `NewSiteDialog` | URL ACL `D:(A;;GX;;;WD)` automatica | Everyone | binding esposti rifiutati; gate; 1.1: l'helper concede la URL ACL solo al SID dell'utente |

## 3. ElevationGate (comportamento)

1. Policy `AllowElevation` (enterprise; l'utente non può abilitarla) — default **false** → operazione negata con messaggio "chiedi a IT", evento `Elevation.Requested/Denied`.
2. Se abilitata: dialog con operazione, motivo, risorse; conferma esplicita per **singola** operazione; poi UAC.
3. Esecuzione solo di `CertificateInstaller.exe` dalla cartella d'installazione, switch in whitelist (`h s i a o x u d`; 1.1: rimossi `f p n`), valori senza `"`, caratteri di controllo, backslash finale; niente `cmd.exe`. L'helper stesso accetta solo le operazioni HTTP.sys (test `PrivilegedHelperTests`).
4. Audit `Elevation.Executed` con esito ed exit code.

Limiti (1.1): l'helper resta un eseguibile a riga di comando (non un broker con IPC autenticata), ma accetta solo SSL binding/URL ACL, nessuna password e scrive un log mascherato in una cartella owner-only. Broker dedicato: ROADMAP, WINDOWS_ISOLATION §4.6.

## 4. Operazioni che non richiedono privilegi (verificate)

Lettura/scrittura config IIS Express utente, avvio/arresto IIS Express su binding localhost, letture HTTP.sys (`HttpQueryServiceConfiguration`), lettura store certificati, letture registro diagnostiche, backup/audit nel profilo.

## 5. Operazioni che richiedono privilegi (disabilitate di default)

URL ACL (netsh http add urlacl), SSL binding HTTP.sys (sslcert), binding su IP/hostname non localhost. Import/rimozione certificati LocalMachine e IIS completo: **rimossi** in 1.1.
