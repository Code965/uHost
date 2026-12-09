# ADR-0005 — Isolamento Windows

- Stato: Accettata per la 1.0.0; **aggiornata dalla [ADR-0009](ADR-0009-os-enforced-containment.md)** (Job Object applicato, PoC Restricted Token/AppContainer misurato) — 2026-12-09

## Decisione
- uHost applica solo misure che non richiedono privilegi né modifiche di sistema: esecuzione da utente standard, installazione per-machine, cartelle con ACL owner-only, DPAPI, `CreateProcessW` senza ereditarietà di handle, working dir fidata, env scrubbing, eseguibile IIS Express verificato.
- **Non** si adotta AppContainer/restricted token per IIS Express: compatibilità non verificata (IIS Express/ASP.NET scrivono nel profilo e in `Temporary ASP.NET Files`; il loopback in AppContainer richiede esenzioni amministrative). *1.1: verificata nel laboratorio — AppContainer e Low IL incompatibili, Restricted Token compatibile con un profilo SID preciso; adozione in attesa di decisione (ADR-0009).*
- Nessun broker privilegiato (richiederebbe un servizio Windows).
- Le protezioni OS (firewall per `uHost.exe`, ACL dei progetti, AppLocker/WDAC, VM/Sandbox per repo non fidati) sono **raccomandate a IT** in [WINDOWS_ISOLATION](../security/WINDOWS_ISOLATION.md).

## Conseguenze
Il Secure File Access Layer resta un controllo applicativo: dichiarato in Security Center (layer "Application") e nel risk register (R-01).
