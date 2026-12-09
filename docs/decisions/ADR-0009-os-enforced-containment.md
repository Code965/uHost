# ADR-0009 — Contenimento imposto dal sistema operativo (1.1)

- Stato: Accettata (Job Object, rimozioni; Restricted Token come opzione di policy approvato dall'utente) — 2026-12-09
- Contesto: [WINDOWS_ISOLATION](../security/WINDOWS_ISOLATION.md) §2–§4; requisito "passare da controlli applicativi volontari a restrizioni imposte dal sistema operativo".

## Decisioni
1. **Job Object per ogni IIS Express** (approvato dall'utente): processo creato sospeso, assegnato al job e solo poi ripreso; se l'assegnazione fallisce il processo è terminato. Limiti: `KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`, nessun breakaway, restrizioni UI. Conseguenza visibile: **chiudendo uHost i siti avviati da uHost vengono arrestati** (prima restavano in esecuzione).
2. **Rimozione fisica** (approvata): IIS completo (`IisServerManager`, `Tests.IIS`, binari `lib/`), modulo Server Certificates (con `Mono.Security` e BouncyCastle), operazioni `appcmd`/avvio siti/import PFX dell'helper privilegiato.
3. **PoC comparativo** Restricted Token / Low IL / AppContainer / identità dedicata in progetti di laboratorio non distribuiti, con suite `OsEnforcementTests`.
4. Restricted Token per IIS Express: **implementato come opzione** `RestrictIisExpressToken`, disattivata di default (l'enterprise può forzarla o vietarla). uHost gestisce le ACE `RESTRICTED` solo sulle cartelle autorizzate nello SFAL; rifiuta l'avvio se un'altra cartella è necessaria o se Windows non conferma il token ristretto. Restano a carico di utente/IT: ACL ristrette delle cartelle progetto (R-23) e verifica del debug di Visual Studio.
5. AppContainer e Low IL: **scartati per IIS Express** (incompatibilità misurate).

## Conseguenze
- Security Center mostra il contenimento Job Object come protezione OS attiva e lo stato reale dell'isolamento file di IIS Express (attivo solo con `RestrictIisExpressToken` e se Windows conferma il token ristretto).
- Con *Start sites at sign-in* (2026-12-09) uHost resta in esecuzione nell'area di notifica e la chiusura della finestra la nasconde: il Job Object resta aperto e i siti attivi; l'uscita esplicita (File → Exit, icona) chiude il Job Object e ferma i siti come prima.
- La suite OS va eseguita su ogni build con `-IntegrationTests`; un cambio di comportamento di Windows/IIS Express fa fallire le asserzioni del PoC.
