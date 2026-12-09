# Deployment e release

## Processo di release

1. Branch `release/<versione>` dal branch di integrazione; aggiornare `Version` in `Directory.Build.props` e `CHANGELOG.md`.
2. CI verde (build, test, gate, vulnerabilità, CodeQL).
3. Build pulita su agente controllato:
   ```powershell
   git clean -xdf
   powershell -ExecutionPolicy Bypass -File build\build.ps1 -Msi -IntegrationTests
   ```
4. **Firma** (release manager, certificato aziendale su smart card/HSM o store protetto):
   ```powershell
   powershell -File build\Sign-Release.ps1 -Thumbprint <SHA1 thumbprint> -TimestampUrl <URL TSA approvata>
   ```
   Firmare prima i binari del publish, poi ricostruire MSI/ZIP (`build.ps1 -SkipTests -Msi` dopo aver ripristinato i binari firmati, oppure firmare durante una build dedicata) e firmare l'MSI. Verificare: `signtool verify /pa /all`.
5. Rigenerare `SHA256SUMS.txt`; pubblicare nel canale interno: MSI, ZIP, `SHA256SUMS.txt`, SBOM, `BUILD_INFO.txt` (commit), risultati test (`artifacts/test-results`), CHANGELOG, limitazioni note.
6. Approvazione IT (M18) → distribuzione (Intune/GPO/SCCM).

**Senza certificato aziendale** la build resta *development, unsigned* (nome ZIP `-unsigned`, `BUILD_INFO.txt` "Signed: NO"). Non creare certificati di produzione fittizi; un certificato self-signed è ammesso solo in laboratorio e non va distribuito.

## Release automatica su GitHub

Il workflow `.github/workflows/uhost-release.yml` costruisce, testa (stessi test e gate della CI) e pubblica una
**GitHub Release** con MSI, ZIP portabile, SBOM, `SHA256SUMS.txt` e `BUILD_INFO.txt`, scaricabili da
`https://github.com/<owner>/<repo>/releases`.

- Da terminale: aggiornare `CHANGELOG.md`, poi `git tag v1.0.1` e `git push <remote> v1.0.1`.
- Da GitHub: *Actions → uHost Release → Run workflow*, inserire la versione (`1.0.1`): il tag viene creato dal workflow.
- La versione del tag (`X.Y.Z`) viene passata a `build.ps1 -Version` (assembly, MSI, SBOM, nomi file); non serve modificare `Directory.Build.props`.
- Una versione già rilasciata non viene sovrascritta (il workflow fallisce): rilasciare un numero nuovo.
- Permessi: solo `contents: write` sul job di release, nessun altro secret. I pacchetti **non sono firmati** (Authenticode): la firma resta il passo manuale sopra.

## Firma — requisiti

- Algoritmo file digest **SHA-256**, timestamp **RFC 3161 SHA-256**.
- Certificato con EKU Code Signing; chiave non esportabile; mai nel repository o nei secret CI non protetti.
- Se in futuro si firma in CI: environment GitHub protetto (`release`) con approvazione manuale, solo su tag di branch protetti, mai su `pull_request`, preferibilmente Azure Trusted Signing / Key Vault con identità federata (OIDC) e permessi minimi.

## Distribuzione

- MSI per-machine (silenzioso: `/qn`). Prerequisiti: .NET Desktop Runtime 10 x64, IIS Express 10.
- Policy aziendale: GPO/Intune file deployment in `%ProgramData%\UrbiStat\uHost\policy.json` con ACL admin-only.
- Firewall (opzionale): regola outbound per `uHost.exe` (vedi NETWORK_ACCESS_INVENTORY).

## Gestione vulnerabilità

Vedi [SECURITY.md](../../SECURITY.md): ricezione privata, triage entro 5 giorni lavorativi, CVSS, fix su branch privato, release patch firmata, advisory interno. Le vulnerabilità **Critical** non risolte bloccano la release.

## Rollback

Reinstallare l'MSI precedente (`msiexec /i <vecchio>.msi` dopo `/x`). Dati utente e backup restano compatibili (formato JSON versionato v1).
