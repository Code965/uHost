# Security policy — uHost

## Versioni supportate

| Versione | Supporto |
|---|---|
| 1.0.x | ✅ correzioni di sicurezza |
| < 1.0 | ❌ |

## Segnalare una vulnerabilità

**Non aprire issue pubbliche.** Segnalare in privato al maintainer del progetto (indirizzo/canale da definire), oppure tramite *GitHub Private vulnerability reporting* del repository quando attivato.

Includere: versione (Help → About), passi di riproduzione con **dati fittizi**, impatto, eventuale log mascherato (Security Center → Export). Non inviare configurazioni reali, connection string o credenziali.

## Gestione

| Fase | Tempo obiettivo |
|---|---|
| Presa in carico | 2 giorni lavorativi |
| Triage e severità (CVSS 3.1/4.0) | 5 giorni lavorativi |
| Correzione Critical/High | 14 / 30 giorni |
| Release patch firmata + nota di sicurezza interna | con la correzione |

- Le correzioni sono sviluppate su branch privato, revisionate dai maintainer della sicurezza (CODEOWNERS), testate (`build/build.ps1 -IntegrationTests`) e rilasciate come MSI firmato con SHA-256 e SBOM aggiornati.
- Una vulnerabilità **Critical** non risolta blocca qualsiasi release.
- Le vulnerabilità che riguardano il codice di Jexus Manager possono essere comunicate responsabilmente anche all'upstream, previa approvazione del maintainer e senza dati reali.
- Dipendenze: monitoraggio con NuGet audit in CI e Dependabot (vedi `docs/security/DEPENDENCY_AUDIT.md`).

## Perimetro

uHost è un controllo applicativo: non protegge da malware già in esecuzione con i diritti dell'utente né isola IIS Express/l'applicazione ospitata. Vedi `docs/security/THREAT_MODEL.md`.
