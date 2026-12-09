# Security baseline — uHost 1.0.0

Requisiti minimi che ogni build/release deve rispettare. Ogni punto indica dove è verificato.

| ID | Requisito | Verifica |
|---|---|---|
| SB-01 | Esecuzione come utente standard (`asInvoker`), nessun rilancio elevato | manifest; smoke test; `App.Elevated` in audit |
| SB-02 | Default Deny sul file system gestito; nessun permesso ampio (drive, profilo, Documents, AppData) | `PolicyLoaderTests`, `AccessPolicyTests`, `SensitivePaths.IsTooBroad` |
| SB-03 | Validazione percorsi: relativi, UNC, device, ADS, nomi riservati, punti/spazi finali, link, hard link | `PathValidatorTests`, `SecureFileServiceTests` |
| SB-04 | Policy aziendale prevalente e non aggirabile dall'utente; policy scrivibile da non-admin rifiutata | `PolicyLoaderTests` |
| SB-05 | Nessuna connessione di rete in uscita da uHost; link esterni solo con policy | `NetworkProcessElevationTests`, inventario rete |
| SB-06 | Nessuna telemetria, update check, download automatico | codice (Octokit/WebClient rimossi), SBOM |
| SB-07 | Elevazione disabilitata di default; se abilitata: conferma per singola operazione + audit; nessun `cmd.exe` | `ElevationDeniedByDefaultAndAudited`, `PrivilegedHelper` |
| SB-08 | IIS Express: eseguibile in Program Files firmato Microsoft, argomenti strutturati, nessuna ereditarietà di handle, env senza segreti, mai elevato | `SecureProcessLauncher`, test E2E |
| SB-09 | Binding esposti in rete rifiutati di default | `ClassifiesBindings`, `NetworkExposedBindingIsRefused` |
| SB-10 | Backup cifrato (DPAPI) prima di ogni modifica; scrittura atomica; ripristino verificato con SHA-256 | `SecureFileServiceTests`, E2E restore |
| SB-11 | Audit strutturato e mascherato; nessun segreto nei log/report/crash | `AuditAndMaskingTests` |
| SB-12 | XML: DTD proibite, nessun resolver, dimensione limitata | `SafeXmlTests`, E2E XXE |
| SB-13 | Dati privati in `%LOCALAPPDATA%\UrbiStat\uHost` con ACL owner-only | smoke test `Get-Acl` |
| SB-14 | Build ripetibile: lock file, source mapping, versione fissa, deterministic | `build/build.ps1`, `Directory.Build.props`, `NuGet.config` |
| SB-15 | SBOM CycloneDX + SHA-256 per ogni artifact | `artifacts/sbom`, `SHA256SUMS.txt` |
| SB-16 | Release firmate (Authenticode SHA-256 + timestamp RFC 3161) | `build/Sign-Release.ps1` — **da eseguire da IT** |
| SB-17 | Nessuna vulnerabilità nota Critical/High non valutata nelle dipendenze | `dotnet list package --vulnerable` in CI |
| SB-18 | CI con token read-only, nessun secret, nessun codice di PR non fidate con segreti | `.github/workflows/uhost-ci.yml` |
| SB-19 | Nessuna modifica di sistema non autorizzata (firewall, URL ACL, certificati, servizi) da app o installer | `Package.wxs`, codice |
| SB-20 | Attribuzione MIT a Jexus Manager presente (About, LICENSE, notices) | `AboutDialog`, `LICENSE.md` |
