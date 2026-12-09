# ADR-0001 — Baseline upstream e strategia Git

- Stato: Accettata (2026-12-08)

## Contesto
Il clone di lavoro punta a `jexuswebserver/JexusManager`. L'ultima release è `v14.0.11.0`; il master (`c169dbe`) contiene 5 commit successivi di sole correzioni di bug.

## Decisione
- Base: **`c169dbe29cb1211f560898e3a5257a7a78ea2eb3`**, conservata nel branch `upstream-baseline` (mai modificato).
- Branch di lavoro in sequenza (ogni branch parte dalla punta del precedente, per una storia lineare e verificabile):
  `security-hardening` → `feature/secure-file-access` → `feature/network-restrictions` → `feature/uhost-branding` → `feature/config-backup` → `release/1.0.0`.
  I nomi riflettono la milestone prevalente; i commit sono piccoli e tematici.
- `master` resta identico all'upstream per facilitare gli aggiornamenti (vedi [UPSTREAM_MAINTENANCE](../development/UPSTREAM_MAINTENANCE.md)).
- Nessun push né remote creato: richiede autorizzazione esplicita.

## Alternative
Branch paralleli per feature con merge finale: scartato perché tutte le feature dipendono dal livello di sicurezza (merge continui senza beneficio per un team di 4 persone).

## Conseguenze
Gli aggiornamenti upstream si integrano facendo avanzare `master` su `origin/master`, poi merge in `upstream-sync/<data>` e nel branch di release, con revisione delle aree sensibili.
