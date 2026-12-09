# Contribuire a uHost

1. Leggere [`CLAUDE.md`](CLAUDE.md) (regole permanenti) e [`docs/development/DEVELOPER_GUIDE.md`](docs/development/DEVELOPER_GUIDE.md).
2. Creare un branch da quello di integrazione: `feature/<tema>`, `fix/<tema>`, `security/<tema>`.
3. Modifiche piccole e tematiche; ogni modifica importante con un ADR in `docs/decisions/`.
4. Prima della PR:
   ```powershell
   powershell -ExecutionPolicy Bypass -File build\build.ps1 -IntegrationTests
   ```
   Nessun nuovo fallimento di test; nessun nuovo warning nel progetto `UrbiStat.uHost.Security` (warning = errori).
5. Compilare la checklist di sicurezza del template di PR; aggiornare `CHANGELOG.md` e `docs/IMPLEMENTATION_STATUS.md`.
6. Le modifiche a `UrbiStat.uHost.Security`, `PrivilegedHelper`, `CertificateInstaller`, `build/`, `.github/`, `Setup.uHost/`, `NuGet.config`, `Directory.Build.props`, `docs/security/` richiedono la review dei maintainer della sicurezza indicati in CODEOWNERS.
7. Mai codice, configurazioni, dati o credenziali reali nei test o negli esempi.
8. Nuove dipendenze: motivazione, licenza, manutenzione, vulnerabilità, lock file, SBOM.
