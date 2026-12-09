# Verifica indipendente — hardening 1.1

- Data: 2026-12-09. Esecutore: agente di verifica separato, istruito a **non** usare i documenti di stato come evidenza, a verificare il codice, eseguire i test e tentare bypass (solo `%TEMP%`, nessuna modifica al repository o al sistema).
- Base verificata: `feature/hardening-1.1` @ `8a0c269`. Report completo (con riferimenti file:riga) conservato nelle note di sessione; qui sintesi e **stato di risoluzione**.
- Esito test al momento della verifica: build 0 errori; `Security.Tests` 166/166; `IntegrationTests` 30/30; `OsEnforcementTests` 24/24 + 1 Skipped (identità dedicata, solo VM). Output TRX dei PoC IIS Express controllato (eseguiti davvero).

## Verificato senza rilievi
Validazione sintattica dei percorsi (UNC, device path, ADS, nomi riservati, punti/spazi finali), rilevamento link/junction, verifica sull'handle in lettura, Default Deny con precedenza dei deny, avvio di IIS Express solo tramite `SecureProcessLauncher` (niente shell, handle list, creazione sospesa + Job Object fail-secure, environment scrubbing, verifica dell'identità prima dello stop), `ElevationGate` disabilitato di default con conferma e audit, `PrivilegedHelper.BuildArguments`, nessun client di rete nel processo uHost, filtro dei link del browser, DTD proibiti in tutte le letture di configurazione, validità dei gruppi di controllo dei test OS.

## Rilievi e risoluzione

| # | Sev. | Rilievo | Risoluzione | Evidenza |
|---|---|---|---|---|
| 1 | **High** | Policy aziendale falsificabile: controllo ACL senza owner; un utente standard può creare `%ProgramData%\UrbiStat\uHost\policy.json`, lasciare ACE solo admin e restare owner | **Risolto** — `SecureDirectory.IsAdministrativelyProtected`: owner SYSTEM/Administrators/TrustedInstaller e nessuna scrittura per altri su file, cartella e antenati sotto ProgramData; lo script di policy rifiuta cartelle di policy non di proprietà admin | `f53b19d`; `PolicyOwnedByAStandardUserIsRejectedEvenWithAnAdminOnlyDacl` |
| 2 | Medium | Hard link in cartella autorizzata legge un file in cartella negata | **Risolto** — file con più link rifiutati anche in lettura | `34dcb45`; `HardLinkCannotBeUsedToReadAFileInADeniedFolder` |
| 3 | Medium | `Explore`/Proprietà/BrowseFile su `physicalPath` della config: esecuzione file, SMB/NTLM, URL | **Risolto** — `ShellTarget`: solo cartelle/file locali esistenti, no UNC/URL/virgolette | `6521e1b` |
| 4 | Medium | Binding "LocalOnly" `*:port:localhost` risponde dall'IP LAN con `Host: localhost` | **Dichiarato** — limite di HTTP.sys (filtro Host, ascolto su tutte le interfacce): avviso nel Security Center e nella documentazione; mitigazione reale = firewall inbound (IT), R-25 | `1a3b582` |
| 5 | Medium | Helper privilegiato non valida i parametri lato elevato; `AddReservedUrl` senza `CheckBinding` | **Risolto** — validazione nell'helper (URL singolo host, niente wildcard/percorsi, store `MY`/`WebHosting`, thumbprint, AppId IIS Express, IP/porte/DNS) e `CheckBinding` nel client | `de61bb9`; `PrivilegedHelperProcessTests` (helper reale) |
| 6 | Low | Helper elevato risolto senza verifica della cartella | **Risolto** — elevazione rifiutata se helper o cartella scrivibili da non amministratori | `de61bb9` |
| 7 | Medium | `SecretMasker`: JSON, `*_PASSWORD`, appSettings, machineKey, `ClientSecret`, `Pass Word` | **Risolto** — nuovi pattern + test di regressione | `2cdd8e5` |
| 8 | Low | Traffico non governato: revoca online in SSL diag, DNS in Binding diag, `File.Exists` su UNC | **Parziale** — revoca offline; DNS su richiesta dell'utente in Binding diag e metadati UNC restano (R-26) | `1a3b582` |
| 9 | Low | TOCTOU residuo in scrittura/creazione/cancellazione (operazioni per nome) | **Accettato/pianificato** — rinomina relativa all'handle (`SetFileInformationByHandle`) in roadmap; R-14 | — |
| 10 | Low | Regola built-in Full sulla cartella dati: lo SFAL può riscrivere settings/audit/backup | **Pianificato** — separare le regole per sottocartella (R-27) | — |
| 11 | Low | Errori di scrittura dell'audit inghiottiti | **Pianificato** — indicatore nel Security Center; fail per eventi Critical (R-27) | — |
| 12 | Low | Verifica dell'eseguibile IIS Express: `Contains("O=Microsoft Corporation")`, cache per percorso, percorsi aggiuntivi che disattivano il controllo di posizione | **Pianificato** (R-28) | — |
| 13 | Info | `Exists()` valutava solo il percorso apparente | **Risolto** | `34dcb45` |
| 14 | Info | Nessun isolamento OS di IIS Express in produzione (solo Job Object) | **Dichiarato** — decisione Restricted Token 1.2 in attesa (ADR-0009) | — |
| 15 | Low | Log dell'helper elevato in cartella controllata dall'utente | **Risolto** — l'helper non scrive più file di log | `de61bb9` |
| 16 | Info | Test OS: PoC che "passano" se IIS Express manca; `Blocked` = qualunque `SocketException` | **Pianificato** — skip esplicito e codici socket distinti | — |
| 17 | Info | `LanguageServerSchemaService` con DTD abilitato (non distribuito) | **Accettato** — non raggiungibile da uHost | — |

## Cosa i test OS non dimostrano (dal report)
File concessi a Users/Authenticated Users/Everyone, HKCU, DPAPI, Credential Manager, named pipe/COM verso processi a media integrità, uscita di rete, fuga dal Job Object (WMI `Win32_Process.Create`, Task Scheduler, COM out-of-proc), identità dedicata (skip). Nessuna di queste protezioni è attiva nel prodotto: vedi [WINDOWS_ISOLATION](WINDOWS_ISOLATION.md) §2.3.
