# Threat model — uHost 1.0.0 (STRIDE)

## 1. Asset

- Codice e configurazioni dei progetti (uGeo, uGeOOH, Monitora): `web.config`, `applicationhost.config` con **connection string** (es. MySQL 5.7) e credenziali.
- Credenziali dello sviluppatore presenti nel profilo (SSH, token Git/GitHub, Entra ID, browser).
- Integrità della workstation (nessuna elevazione/modifica di sistema indesiderata).
- Backup e log di uHost.
- Disponibilità dell'ambiente di sviluppo locale.

## 2. Attori

| Attore | Capacità |
|---|---|
| Sviluppatore (utente standard) | utente legittimo; può commettere errori |
| Repository/progetto non fidato (clonato, PR esterna) | file di config o `.csproj` malevoli |
| Malware con i diritti dell'utente | legge/scrive tutto ciò che l'utente può |
| Attaccante in LAN | raggiunge porte esposte |
| Supply chain (pacchetto/azione compromessi) | codice nel processo o nella build |
| Amministratore IT | gestisce policy, installazione, firma |

## 3. Confini di fiducia

```mermaid
flowchart LR
  subgraph User["Sessione utente standard"]
    UI["uHost.exe (GUI)"] -->|SFAL / policy| CFG[("config IIS Express\nweb.config")]
    UI -->|SecureProcessLauncher| IIS["iisexpress.exe"]
    IIS --> APP["App ospitata (CLR 4 / ANCM)"]
    UI --> DATA[("%LOCALAPPDATA%\\UrbiStat\\uHost\nlog, backup cifrati")]
  end
  subgraph Admin["Contesto amministrativo (solo se IT abilita)"]
    HELP["CertificateInstaller.exe (runas)"] --> HTTPSYS["HTTP.sys / Cert store LM"]
  end
  POL[("%ProgramData%\\UrbiStat\\uHost\\policy.json\n(scrivibile solo da admin)")] --> UI
  UI -. ElevationGate .-> HELP
  LAN(("LAN")) -. bloccato di default .-> IIS
  APP --> DB[("DB / servizi aziendali")]
```

## 4. Minacce e controlli

| # | STRIDE | Minaccia | Controllo | Residuo |
|---|---|---|---|---|
| T1 | E | Helper piantato nella cwd eseguito con `runas` | locator solo cartella app (Program Files) | — |
| T2 | E/T | Config malevolo inietta comandi nell'helper elevato | `PrivilegedHelper` (no cmd, whitelist, quoting), gate disabilitato | helper con API ampia (R-10) |
| T3 | T/E | `.csproj` malevolo eseguito all'avvio del sito (build automatica) | build automatica rimossa | l'app ospitata stessa resta codice arbitrario (by design) |
| T4 | I | Config con XXE/DTD legge file locali | `SafeXml` (DTD proibite) | — |
| T5 | I | `configSource="..\..\secret"` o percorsi UNC | `ResolveWithin`, UNC negati | — |
| T6 | I/T | Junction/symlink nel progetto verso cartelle sensibili | validazione link + destinazione reale + verifica handle | TOCTOU residuo tra validazione e open (mitigato da verifica post-open) |
| T7 | T | Hard link verso file esterno sovrascritto | link count > 1 → scrittura negata | — |
| T8 | I | Lettura di `.ssh`, browser, Credential Manager | Default Deny + deny list built-in | malware con stessi diritti non è fermato (R-01) |
| T9 | T | Utente bypassa la policy aziendale con `settings.json` | merge restrittivo; policy enterprise rifiutata se scrivibile da utenti | utente admin locale può tutto (R-02) |
| T10 | I | Segreti nei log/report/crash | `SecretMasker` su tutti i campi | masking pattern-based (R-05) |
| T11 | I | Backup leggibili da altri | ACL owner-only + DPAPI | malware stesso utente può decifrare (R-04) |
| T12 | D/T | Salvataggio interrotto corrompe la config | scrittura atomica + backup + rollback | — |
| T13 | S/E | Stop di processi altrui / spoofing di iisexpress | verifica eseguibile, command line, **owner via token**, conferma per processi non avviati da uHost | — |
| T14 | I | Sito esposto in LAN | binding esposti rifiutati; nessuna URL ACL | IT può abilitare (R-07) |
| T15 | I | Esfiltrazione da uHost verso Internet | nessuna connessione; policy loopback | firewall non configurato (R-06) |
| T16 | T | Handle di uHost ereditati da IIS Express/app | `CreateProcessW` con handle list | — |
| T17 | T | Segreti d'ambiente propagati all'app | scrubbing variabili (TOKEN, SECRET, PASSWORD, AWS_, GH_ ...) | pattern-based; pass-through configurabile |
| T18 | T | Binari uHost sostituiti | installazione per-machine in Program Files; firma (procedura) | build non firmata finché IT non firma (R-08) |
| T19 | T | Supply chain build | lock file, source mapping, SBOM, CI least-privilege, Dependabot review | azioni non ancora pinnate a SHA (R-09) |
| T20 | R | Negazione di operazioni | audit strutturato | log applicativi non tamper-proof (R-03) |

## 5. Fuori perimetro (dichiarato)

- Protezione da un amministratore locale o da malware già in esecuzione con i diritti dell'utente.
- Sandbox dell'applicazione web ospitata (gira con l'identità dello sviluppatore, come in Visual Studio).
- Sicurezza di IIS Express stesso e dei moduli nativi caricati.
