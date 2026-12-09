# ADR-0006 — Packaging: framework-dependent, MSI per-machine WiX v5

- Stato: Accettata (2026-12-08)

## Decisione
- Publish **framework-dependent** x64 (upstream: self-contained). Il .NET Desktop Runtime 10 viene aggiornato centralmente (Microsoft Update/IT): niente runtime non patchato incluso nel pacchetto, dimensione minore.
- **MSI per-machine** in `C:\Program Files\uHost` (binari non modificabili dagli utenti), con soli file + shortcut Start; installazione da IT, uso senza privilegi.
- Nessun servizio, firewall, certificato, URL ACL o policy installati dall'MSI. Dati utente e policy enterprise **non** rimossi alla disinstallazione.
- WiX Toolset **v5** (MS-RL, senza OSMF). WiX v6+ introduce l'Open Source Maintenance Fee per organizzazioni con ricavi > 10.000 USD → decisione IT prima dell'aggiornamento (R-16).
- ZIP portabile (non firmato in sviluppo) per test; non progettato per aggirare le policy IT (la policy enterprise si applica comunque).
- ARM64: non prodotto in 1.0.0 (nessuna postazione ARM64 dichiarata; IIS Express ARM64 non verificato).
