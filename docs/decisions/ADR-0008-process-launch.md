# ADR-0008 — Avvio dei processi

- Stato: Accettata (2026-12-08)

## Decisione
- IIS Express avviato **direttamente** (non tramite `CertificateInstaller` né `cmd.exe`) con `CreateProcessW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (ereditati solo la pipe di output e `NUL`).
- Eseguibile ammesso solo se: nome `iisexpress.exe`; in `Program Files[ (x86)]\IIS Express` o in un percorso aggiuntivo dichiarato nella policy enterprise; nessun link; firma Authenticode valida con `O=Microsoft Corporation` (revoca solo da cache, nessuna rete).
- Argomenti strutturati: `/config:"<percorso validato, senza virgolette>" /siteid:<n> /systray:false /trace:error`. `/path` + `/port` non usati (una configurazione dedicata è più controllabile e verificabile).
- Identificazione dei processi: eseguibile, command line, owner via token; arresto di processi non avviati dalla sessione solo con conferma.
- Elevazione solo tramite `PrivilegedHelper` + `ElevationGate`.

## Conseguenze
I test end-to-end hanno rivelato che `Process.Start` faceva ereditare a IIS Express gli handle di uHost (bloccando anche il test runner): corretto.
