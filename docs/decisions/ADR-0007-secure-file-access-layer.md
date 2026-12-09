# ADR-0007 — Secure File Access Layer

- Stato: Accettata (2026-12-08)

## Decisione
Nuovo assembly `UrbiStat.uHost.Security` (nessuna dipendenza dalla UI), referenziato da `Microsoft.Web.Administration`. Accesso tramite `SecurityContext.Current` (composition root impostato all'avvio di GUI, CLI e test). Nelle librerie upstream (statiche, non progettate per DI) non è stato introdotto un container: il contesto è un singleton esplicito e sostituibile nei test; i servizi interni ricevono le dipendenze via costruttore.

Principi: Default Deny; permessi granulari (Read, Enumerate, Create, Write, Rename, Delete); regole file/cartella/ricorsive esplicite/temporanee; deny prevalente; verifica del percorso apparente **e** reale (link, SUBST, 8.3) e ri-verifica sull'handle aperto; rifiuto di UNC/device/ADS/nomi riservati/punti finali; link count per le scritture; scrittura atomica con backup cifrato; audit di ogni decisione.

Un contesto non inizializzato nega tutto (fail secure) tranne le cartelle built-in.
