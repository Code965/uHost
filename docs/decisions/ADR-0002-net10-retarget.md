# ADR-0002 — Retarget da .NET 9 a .NET 10 LTS

- Stato: Accettata (2026-12-08)

## Contesto
Upstream usa `net9.0-windows10.0.17763.0`. .NET 9 (STS) è **fuori supporto dal 10/11/2026** (policy Microsoft): nessuna patch di sicurezza. .NET 10 è LTS (supporto fino al 14/11/2028). Sulla macchina di build è installato solo l'SDK 10.

## Decisione
Retarget di tutti i progetti della solution a `net10.0-windows10.0.17763.0`. Build e test verificati prima (net9, baseline) e dopo (net10) con risultati identici.

## Conseguenze
- Prerequisito: **.NET Desktop Runtime 10 x64** (publish framework-dependent, ADR-0006).
- Nessun impatto sulle applicazioni ospitate (.NET Framework 4.x in IIS Express, CLR v4).
