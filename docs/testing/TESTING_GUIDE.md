# Testing guide

## Suite

| Progetto | Tipo | Test | Esito (2026-12-09, hardening 1.1, Windows 11, utente standard) |
|---|---|---|---|
| `UrbiStat.uHost.Security.Tests` | unit + security (incl. Job Object a livello kernel) | 166 | **166/166** |
| `UrbiStat.uHost.IntegrationTests` | integration + end-to-end con IIS Express reale (incl. HTTPS, autenticazione Windows, Web Forms precompilati, Job Object, helper privilegiato) | 30 | **30/30** |
| `UrbiStat.uHost.OsEnforcementTests` | **Operating System Enforcement Tests** (Restricted Token, Low IL, AppContainer, identità dedicata su file canary; PoC IIS Express isolato) | 25 | **24/24**, 1 Skipped (identità dedicata: solo in VM) |
| `Tests` (upstream) | unit | 83 | 80/83 — 3 fallimenti preesistenti (baseline) |
| `Tests.JexusManager` (upstream) | unit/UI service | 297 | 278 superati, 18 fallimenti preesistenti, 1 skip motivato (1.1: rimosso `PHPManagerModuleTestFixture`, 4 test, non compilabile senza PHP Manager) |

Comandi: vedi [BUILD_GUIDE](../development/BUILD_GUIDE.md). I test usano solo `%TEMP%\uhost-tests`, `%TEMP%\uhost-it` e dati fittizi.

## Copertura dei requisiti di test

| Requisito | Test |
|---|---|
| PathValidator: relativi, assoluti, `..`, UNC, `//`, `\\?\`, `\\.\`, `\??\`, GLOBALROOT, ADS, nomi riservati (CON, NUL, COM1, LPT9, COM¹), punti/spazi finali, caratteri non validi, troppo lunghi, normalizzazione separatori/maiuscole | `PathValidatorTests.RejectsDangerousForms`, `NormalizesTraversalAndSeparators`, `RejectsTooLongPath` |
| Directory con nomi simili (`uGeo` vs `uGeo2`, `uGeo-Backup`) | `ContainmentIsComponentWiseNotStartsWith`, `SimilarlyNamedDirectoryIsNotCovered` |
| Junction / reparse point / destinazione reale | `DetectsJunctionAndResolvesRealTarget`, `DetectsJunctionForNotYetExistingFile`, `JunctionInsideAuthorizedFolderCannotReachOutside`, `JunctionDeniedEvenWhenReparsePointsAllowedIfRealTargetUnauthorized` |
| Symbolic link | `DetectsSymbolicLinkWhenPlatformAllowsCreatingOne` (eseguito solo con Developer Mode; logica coperta dai test junction) |
| Hard link | `HardLinkTargetIsNotWritten` |
| ADS, UNC in SFAL | `AlternateDataStreamIsDenied`, `UncPathIsDenied` |
| Default Deny, read≠write, file rule, non ricorsivo, ricorsivo esplicito, deny prevale, regole scadute, unione permessi | `AccessPolicyTests` |
| Override policy aziendale, alterazione config, policy corrotta, policy scrivibile, ceiling, regole troppo ampie, deny `.ssh` | `PolicyLoaderTests` |
| Access request: solo file, mai su deny, disabilitata da IT; grant/revoke; refuse broad | `SecureFileServiceTests` |
| TOCTOU | verifica sull'handle (`VerifyHandle`) coperta dai test junction; la race reale non è deterministicamente riproducibile (limite dichiarato) |
| Backup: creazione, cifratura, segreti non in chiaro, ripristino, corruzione, retention, concorrenza, atomicità (nessun `.tmp` residuo) | `SecureFileServiceTests` |
| Masking (password, pwd, connectionString, attributi XML, Bearer/JWT, Cookie, URL con credenziali, `/p:`, ghp_, AKIA, api_key, PEM, AccountKey) | `AuditAndMaskingTests.MasksSecrets` |
| Audit strutturato, rotazione, export mascherato, LastDenied, ACL | `AuditAndMaskingTests` |
| Binding (locali, wildcard, IP, IPv6, porte non valide) | `ClassifiesBindings`, `NetworkBindingRefusedByDefault` |
| Comunicazioni esterne / link (http, https, file:, javascript:, ms-settings:, credenziali, exe) | `BrowserLinksFollowPolicy`, `ExternalConnectionsDeniedByDefault` |
| Elevazione | `ElevationDeniedByDefaultAndAudited`, `ElevationRequiresConfirmationWhenEnabled` |
| Command injection / argomenti non validi | `IisExpressArgumentsRejectInjection`, `IisExpressArgumentsAreStructured` |
| Processi non autorizzati | `ArbitraryExecutableIsRejected`, `InstalledIisExpressIsTrustedWhenPresent` (Authenticode reale) |
| Segreti nell'ambiente dei figli | `EnvironmentSecretsAreScrubbed` |
| XML: XXE, DTD, entity bomb, malformato | `SafeXmlTests`, `XmlExternalEntitiesAndDtdAreNotProcessed`, `InvalidXmlIsReportedAndFileIsNotModified` |
| Avvio/arresto IIS Express, sito statico | `StaticHtmlSiteStartsServesAndStops` |
| Web Forms VB.NET e C# su CLR 4 Integrated | `WebFormsPageCompilesOnClr4Integrated` (x2) |
| Pipeline Classic + directory virtuale | `ClassicPipelineAndVirtualDirectoryWork` |
| x86 | `X86IisExpressCanBeSelected` |
| Porta occupata | `PortAlreadyInUseIsReportedNotHidden` |
| Configurazione non autorizzata | `ConfigurationOutsideAuthorizedFoldersCannotBeOpened` |
| Ripristino dopo modifica | `RestoreRecoversConfigurationAfterBadChange` |
| HTTPS locale sul certificato di sviluppo IIS Express (TLS verificato sul thumbprint) | `HttpsSiteOnTheDevelopmentCertificateIsServedWithoutElevation` |
| Autenticazione Windows configurata da uHost (401 anonimo, 200 integrato con l'utente corrente) | `WindowsAuthenticationConfiguredByUHostAuthenticatesTheCurrentUser` |
| Progetti Web Forms precompilati C# e VB.NET (code-behind in `bin\`) | `PrecompiledWebFormsProjectRunsFromBin` (x2) |
| Job Object: limiti letti dal kernel, kill-on-close, figli contenuti, limite processi | `JobObjectTests`, `IisExpressRunsInAKillOnCloseJobObject` |
| Helper privilegiato: switch rimossi e injection rifiutati | `PrivilegedHelperTests` |
| Enumerazione cartelle via SFAL (autorizzazione, junction saltate, Read ≠ Enumerate) | `SecureFileServiceTests.EnumerateDirectories*`, `ReadPermissionDoesNotImplyEnumerateDirectories` |
| **Windows nega i canary anche con System.IO/CreateFileW diretti** (gruppo di controllo incluso) | `FileSystemEnforcementTests` |
| AppContainer blocca il loopback; Restricted Token no | `AppContainerBlocksLoopbackConnectionsRestrictedTokenDoesNot` |
| Compatibilità di IIS Express con ciascun meccanismo | `IisExpressIsolationPocTests.CompareMechanismsWithIisExpress` |
| Codice dell'app ospitata in IIS Express con Restricted Token non legge il canary | `HostedApplicationCodeInRestrictedIisExpressCannotReadTheCanary` |
| Identità dedicata (VM) | `DedicatedIdentityTests` (Skipped senza account di laboratorio) |
| Upstream (feature IIS: Authentication, Authorization, Caching, Default Document, Handlers, HTTP Errors, IP Security, ISAPI/CGI, MIME, Modules, Request Filtering, Response Headers, FRT, AppCmd, Site) | `Tests.JexusManager` |

## Non ancora coperto (pianificato)

| Scenario | Motivo / piano |
|---|---|
| E2E .NET Framework 4.6.2/4.8 con targeting pack distinti | i progetti precompilati usano il compilatore di .NET Framework 4.x (CLR v4); targeting pack/MSBuild non presenti sull'agente |
| Più configurazioni contemporanee | pianificato |
| Identità dedicata, script di hardening che richiedono amministratore | da eseguire in VM autorizzata (WINDOWS_ISOLATION §5) |
| HTTPS senza certificato di sviluppo IIS Express | il test non si applica (nessuna modifica al trust store) |
| Connessione Internet disabilitata | da eseguire in VM (SECURITY_GUIDE §Verifiche manuali) |
| Disco pieno, IIS Express non installato | simulabili in VM; i test E2E si auto-saltano senza IIS Express |
| UI automation (dialog, Security Center) | smoke test manuale eseguito (avvio, titolo, menu); automazione UI in roadmap |

## Baseline e gate

`build/known-test-failures.txt` elenca i nomi dei test upstream che fallivano **prima** di qualsiasi modifica (baseline net9). `build/Assert-NoNewTestFailures.ps1` fa fallire build e CI se compare un fallimento non in elenco (o se manca un file di risultati). I test upstream non sono stati modificati nelle asserzioni; eccezioni documentate: `IisModeRelaysRealAppCmdOutput` in Skip (funzionalità rimossa, ADR-0003) e, in 1.1, la rimozione di `PHPManagerModuleTestFixture` insieme al modulo PHP Manager (non più compilabile). Per i test upstream è stata aggiunta solo una policy di laboratorio (`SecurityTestSetup.cs`) che autorizza la cartella delle fixture.
