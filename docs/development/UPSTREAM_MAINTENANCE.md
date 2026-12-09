# Manutenzione rispetto all'upstream (Jexus Manager)

## Riferimenti

- Upstream: https://github.com/jexuswebserver/JexusManager (remote `origin` del clone di lavoro).
- Baseline: `upstream-baseline` = `c169dbe` (non modificare mai).
- `master` locale: specchio di `origin/master`.

## Procedura di aggiornamento (trimestrale o su advisory)

1. `git fetch origin` e leggere i commit nuovi (`git log upstream-baseline..origin/master`). **Non eseguire** script nuovi prima di averli letti.
2. Classificare ogni commit: correzione di bug / sicurezza / nuova funzionalità / area rimossa in uHost (Jexus, IIS, PHP, update, certificati).
3. Creare `upstream-sync/<AAAA-MM-GG>` dal branch di release corrente e fare `git merge origin/master`.
4. Conflitti tipici e regola:
   - `FileContext`, `IisExpressServerManager`, `CertificateInstallerLocator`, `AspNetCoreHelper`, `BindingUtility`, `HttpApiService`, `CertificatesService`, `DialogHelper`, `MainForm`, `Program`: mantenere **sempre** le versioni uHost dei punti di sicurezza e riapplicare la logica upstream sopra di esse.
   - Nuove chiamate `File.*`, `Process.Start`, `HttpClient`, `runas`, `cmd`: devono essere migrate ai servizi uHost o documentate.
   - Nuove dipendenze: [DEPENDENCY_AUDIT](../security/DEPENDENCY_AUDIT.md#5-procedura-di-aggiornamento).
5. Ripetere la ricerca degli accessi sensibili (comandi in [SECURITY_AUDIT](../security/SECURITY_AUDIT.md)) sul diff.
6. `build/build.ps1 -IntegrationTests -Msi`; aggiornare `build/known-test-failures.txt` solo se un **nuovo test upstream** fallisce già sulla baseline aggiornata (documentandolo).
7. Aggiornare `upstream-baseline`? **No**: creare un nuovo tag/branch `upstream-baseline-<data>` per tracciabilità.
8. PR con review dei maintainer della sicurezza (CODEOWNERS), CHANGELOG, IMPLEMENTATION_STATUS.

## Contributi verso upstream

Le correzioni generiche (es. `SiteCollection.Add` senza id, ereditarietà handle, DTD) possono essere proposte upstream **solo** dopo approvazione del maintainer e senza codice/dati reali.
