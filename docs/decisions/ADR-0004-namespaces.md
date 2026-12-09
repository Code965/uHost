# ADR-0004 — Namespace e nomi degli assembly

- Stato: Accettata (2026-12-08)

## Decisione
- Il **nuovo** codice usa `UrbiStat.uHost.*` (es. `UrbiStat.uHost.Security`).
- L'eseguibile è `uHost.exe` (`AssemblyName`); Company `uHost`; versione 1.0.0.
- I namespace upstream (`JexusManager.*`, `Microsoft.Web.Administration`, `Microsoft.Web.Management`) **non** vengono rinominati: sono API compatibili con quelle Microsoft; rinominarle romperebbe compatibilità, test upstream e merge futuri.
- Agli `InternalsVisibleTo("JexusManager, ...")` è stato affiancato `InternalsVisibleTo("uHost, ...")` (stessa chiave strong-name).

## Migrazione progressiva
Nuove funzionalità in `UrbiStat.uHost.*`; eventuale rinomina interna dopo la rimozione fisica dei moduli non usati.
